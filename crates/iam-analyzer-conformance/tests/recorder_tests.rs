//! Checks what the recorder sends and how it reads answers, against a local
//! server that replies with fixed text. The success reply is the sample response
//! in the AWS documentation:
//! <https://docs.aws.amazon.com/IAM/latest/APIReference/API_SimulateCustomPolicy.html>

#![expect(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "a test helper that panics fails the test"
)]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread::JoinHandle;

use aws_sdk_iam::config::{BehaviorVersion, Credentials, Region, retry::RetryConfig};
use iam_analyzer_conformance::{Answer, Error, SimulatedDecision, Simulation, Simulator};
use serde_json::json;

const SAMPLE_RESPONSE: &str = r#"<SimulateCustomPolicyResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/">
<SimulateCustomPolicyResult><IsTruncated>false</IsTruncated><EvaluationResults><member>
<MatchedStatements><member><SourcePolicyId>PolicyInputList.1</SourcePolicyId>
<EndPosition><Column>4</Column><Line>11</Line></EndPosition>
<StartPosition><Column>16</Column><Line>4</Line></StartPosition></member></MatchedStatements>
<MissingContextValues/><EvalResourceName>arn:aws:s3:::teambucket</EvalResourceName>
<EvalDecision>allowed</EvalDecision><EvalActionName>s3:ListBucket</EvalActionName>
</member></EvaluationResults></SimulateCustomPolicyResult>
<ResponseMetadata><RequestId>1cdb5b0a-4c15-11e5-b121-bd8c7EXAMPLE</RequestId></ResponseMetadata>
</SimulateCustomPolicyResponse>"#;

/// A server that answers one request and returns its body.
struct OneReply {
    endpoint: String,
    request: JoinHandle<String>,
}

impl OneReply {
    fn start(status: u16, body: String) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let request = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut received = Vec::new();
            let mut buffer = [0; 4096];
            let body_start = loop {
                let n = stream.read(&mut buffer).unwrap();
                received.extend_from_slice(&buffer[..n]);
                if let Some(end) = received.windows(4).position(|w| w == b"\r\n\r\n") {
                    break end + 4;
                }
            };
            let head = String::from_utf8_lossy(&received[..body_start]).to_lowercase();
            let length: usize = head
                .lines()
                .find_map(|line| line.strip_prefix("content-length:"))
                .map(|value| value.trim().parse().unwrap())
                .unwrap();
            while received.len() < body_start + length {
                let n = stream.read(&mut buffer).unwrap();
                received.extend_from_slice(&buffer[..n]);
            }
            write!(
                stream,
                "HTTP/1.1 {status} X\r\ncontent-type: text/xml\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
            String::from_utf8(received[body_start..].to_vec()).unwrap()
        });
        Self { endpoint, request }
    }

    fn error(status: u16, code: &str, message: &str) -> Self {
        Self::start(
            status,
            format!(
                "<ErrorResponse xmlns=\"https://iam.amazonaws.com/doc/2010-05-08/\"><Error>\
                 <Type>Sender</Type><Code>{code}</Code><Message>{message}</Message></Error>\
                 <RequestId>r</RequestId></ErrorResponse>"
            ),
        )
    }

    fn simulator(&self, account: Option<&str>) -> Simulator {
        let config = aws_sdk_iam::Config::builder()
            .behavior_version(BehaviorVersion::latest())
            .region(Region::new("us-east-1"))
            .credentials_provider(Credentials::new(
                "AKIDEXAMPLE",
                "secret",
                None,
                None,
                "test",
            ))
            .retry_config(RetryConfig::disabled())
            .endpoint_url(&self.endpoint)
            .build();
        Simulator::new(
            aws_sdk_iam::Client::from_conf(config),
            account.map(str::to_string),
        )
    }
}

fn simulation() -> Simulation {
    let allow = json!({"Statement": {"Effect": "Allow", "Action": "*", "Resource": "*"}});
    serde_json::from_value(json!({
        "caller": "arn:aws:iam::111122223333:user/alice",
        "action": "s3:ListBucket",
        "resource": "arn:aws:s3:::teambucket",
        "resource_owner": "444455556666",
        "context": [{"key": "aws:MultiFactorAuthPresent", "type": "boolean", "values": ["true"]}],
        "identity": [allow],
        "resource_policy": allow,
        "boundary": allow,
        "scps": [[allow], [allow, allow]],
    }))
    .unwrap()
}

#[tokio::test]
async fn sends_the_whole_case_and_reads_the_decision() {
    let server = OneReply::start(200, SAMPLE_RESPONSE.to_string());
    let answer = server
        .simulator(Some("999988887777"))
        .ask(&simulation())
        .await
        .unwrap();
    assert_eq!(
        answer,
        Answer::Decided {
            decision: SimulatedDecision::Allowed,
            missing_context: vec![],
        }
    );

    let request = server.request.join().unwrap();
    for expected in [
        "Action=SimulateCustomPolicy",
        "ActionNames.member.1=s3%3AListBucket",
        "ResourceArns.member.1=arn%3Aaws%3As3%3A%3A%3Ateambucket",
        "CallerArn=arn%3Aaws%3Aiam%3A%3A999988887777%3Auser%2Falice",
        "ResourceOwner=arn%3Aaws%3Aiam%3A%3A444455556666%3Aroot",
        "ContextEntries.member.1.ContextKeyName=aws%3AMultiFactorAuthPresent",
        "ContextEntries.member.1.ContextKeyType=boolean",
        "ContextEntries.member.1.ContextKeyValues.member.1=true",
        "PolicyInputList.member.1=%7B",
        "ResourcePolicy=%7B",
        "PermissionsBoundaryPolicyInputList.member.1=%7B",
        "OrderedOrganizationPolicyInputList.member.1.ServiceControlPolicyInputList.member.1=%7B",
        "OrderedOrganizationPolicyInputList.member.2.ServiceControlPolicyInputList.member.2=%7B",
    ] {
        assert!(request.contains(expected), "{expected} not in {request}");
    }
    assert!(!request.contains("111122223333"));
}

#[tokio::test]
async fn a_refused_policy_is_an_answer_and_hides_the_account() {
    let server = OneReply::error(400, "InvalidInput", "bad policy for 999988887777");
    let answer = server
        .simulator(Some("999988887777"))
        .ask(&simulation())
        .await
        .unwrap();
    assert_eq!(
        answer,
        Answer::Rejected {
            code: "InvalidInput".to_string(),
            message: "bad policy for 111122223333".to_string(),
        }
    );
}

#[tokio::test]
async fn a_failed_call_is_not_an_answer() {
    let server = OneReply::error(403, "AccessDenied", "not authorized");
    let error = server.simulator(None).ask(&simulation()).await.unwrap_err();
    assert!(matches!(error, Error::Aws(_)), "{error}");
}
