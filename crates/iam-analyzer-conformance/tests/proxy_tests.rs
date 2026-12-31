//! Sends the live cases' requests through `iam-analyzer-proxy` and compares what it
//! does with what AWS did. Needs no AWS access.
//!
//! AWS SDK clients send the same request as for the recording, so this covers what
//! the engine's replay does not: signature, resolver, policies from files, role
//! sessions and the error response.

#![expect(
    clippy::let_underscore_must_use,
    clippy::unwrap_used,
    reason = "a test helper that panics fails the test"
)]

use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::PathBuf;

use aws_config::{BehaviorVersion, Region, SdkConfig};
use aws_sdk_sqs::config::{Credentials, SharedCredentialsProvider};
use aws_sdk_sts::error::ProvideErrorMetadata;
use http::Response;
use http_body_util::Full;
use hyper::body::Bytes;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use iam_analyzer::Decision;
use iam_analyzer_conformance::{
    Caller, Comparison, Corpus, LiveAnswer, LiveCase, LiveQuestion, Reply, Target,
};
use iam_analyzer_proxy::{Proxy, ProxyConfig, Server};
use serde_json::{Value, json};
use tokio::net::TcpListener;

/// A proxy set up for one question, in front of an upstream that allows everything.
struct ProxiedCase {
    question: LiveQuestion,
    /// The proxy.
    endpoint: String,
}

impl ProxiedCase {
    const SECRET: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
    /// The access key of the user in a policy.
    const USER_KEY: &str = "AKIAIOSFODNN7EXAMPLE";
    /// The access key of who starts the role session, like the owner of the
    /// account that the recordings were made in.
    const OWNER_KEY: &str = "AKIAI44QH8DHBEXAMPLE";

    async fn start(name: &str, question: LiveQuestion) -> Self {
        let directory = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join("proxied-cases")
            .join(name);
        std::fs::create_dir_all(&directory).unwrap();
        let config = Self::config(&question, Self::upstream().await);
        for (file, document) in &config.files {
            std::fs::write(directory.join(file), document.to_string()).unwrap();
        }
        // JSON is YAML too.
        let config = ProxyConfig::parse(&config.settings.to_string(), directory).unwrap();
        let proxy = Proxy::new(&config).unwrap();
        let server = Server::bind(SocketAddr::from(([127, 0, 0, 1], 0)), proxy)
            .await
            .unwrap();
        let endpoint = format!("http://{}", server.local_addr().unwrap());
        tokio::spawn(server.serve());
        Self { question, endpoint }
    }

    /// Start an upstream that answers every request with success.
    async fn upstream() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let service = service_fn(|_| async {
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"{}"))))
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        format!("http://{address}")
    }

    fn config(question: &LiveQuestion, upstream: String) -> ProxyFiles {
        let mut files = Vec::new();
        let mut file = |name: &'static str, document: &Option<Value>| {
            document.iter().for_each(|document| {
                files.push((name, document.clone()));
            });
            document.iter().map(|_| name).collect::<Vec<_>>()
        };
        let identity = file("identity.json", &question.identity);
        let boundary = file("boundary.json", &question.boundary);
        let resource = file("resource.json", &question.resource_policy);
        let trust_the_account = json!({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"AWS": "111122223333"},
                "Action": "sts:AssumeRole",
            }],
        });
        let allow_all = json!({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
        });
        // The account was in an organization, as `LiveQuestion::evaluate` says.
        let organization = json!({"org_paths": ["o-example/r-example/"]});
        file("trust.json", &Some(trust_the_account));
        file("allow-all.json", &Some(allow_all));
        file("organization.json", &Some(organization));

        let mut roles = vec![json!({
            "arn": LiveCase::ROLE,
            "trust_policy": "trust.json",
            "identity_policies": &identity,
            "permission_boundaries": &boundary,
        })];
        let mut resources = Vec::new();
        if question.target == Target::Role {
            // The policy of a role is its trust policy.
            roles.push(json!({"arn": Target::Role.arn(), "trust_policy": "resource.json"}));
        } else if !resource.is_empty() {
            resources.push(json!({
                "arns": [question.target.arn()],
                "resource_policies": resource,
            }));
        }
        let settings = json!({
            "upstream": upstream,
            "fetch_resource_policies": false,
            "fetch_roles": false,
            "identities": [
                {
                    "access_key_id": Self::USER_KEY,
                    "secret_access_key": Self::SECRET,
                    "principal_arn": LiveCase::USER,
                    "principal_context": "organization.json",
                    "identity_policies": &identity,
                    "permission_boundaries": &boundary,
                },
                {
                    "access_key_id": Self::OWNER_KEY,
                    "secret_access_key": Self::SECRET,
                    "principal_arn": "arn:aws:iam::111122223333:user/owner",
                    "identity_policies": ["allow-all.json"],
                },
            ],
            "roles": roles,
            "resources": resources,
        });
        ProxyFiles { settings, files }
    }

    fn client(&self, key: &str, secret: &str, token: Option<&str>) -> SdkConfig {
        let credentials = Credentials::new(key, secret, token.map(str::to_string), None, "test");
        SdkConfig::builder()
            .behavior_version(BehaviorVersion::latest())
            .region(Region::new("us-east-1"))
            .endpoint_url(&self.endpoint)
            .credentials_provider(SharedCredentialsProvider::new(credentials))
            .build()
    }

    /// The caller's own credentials, or the code of the error that refused them.
    async fn caller(&self) -> Result<SdkConfig, String> {
        if self.question.caller == Caller::User {
            return Ok(self.client(Self::USER_KEY, Self::SECRET, None));
        }
        let owner = self.client(Self::OWNER_KEY, Self::SECRET, None);
        let session = aws_sdk_sts::Client::new(&owner)
            .assume_role()
            .role_arn(LiveCase::ROLE)
            .role_session_name("session")
            .set_policy(self.question.session.as_ref().map(Value::to_string))
            .send()
            .await
            .map_err(|error| error.code().unwrap_or_default().to_string())?;
        let keys = session.credentials().unwrap();
        Ok(self.client(
            keys.access_key_id(),
            keys.secret_access_key(),
            Some(keys.session_token()),
        ))
    }

    async fn ask(&self) -> Result<Reply, String> {
        let id = match self.question.target {
            Target::Queue => "https://sqs.us-east-1.amazonaws.com/111122223333/conformance-queue",
            Target::Key => "conformance-key",
            Target::Function => "conformance-function",
            Target::Role => Target::Role.arn(),
        };
        let caller = self.caller().await?;
        let reply = self.question.target.ask(&caller, id).await.unwrap();
        // `None` would mean the proxy does not know its own caller.
        Ok(reply.unwrap())
    }
}

/// A proxy's settings and the files they name.
struct ProxyFiles {
    settings: Value,
    files: Vec<(&'static str, Value)>,
}

/// The proxy allows what AWS allowed and denies what AWS denied, in the same way.
///
/// Where AWS refused to store an identity policy, nobody could make the request, so
/// there is nothing to compare. A session policy it refused is part of a request.
#[tokio::test(flavor = "multi_thread")]
async fn proxy_agrees_with_every_real_answer() {
    let corpus = Corpus::default();
    let recordings = corpus.live_recordings().unwrap();
    let (mut same, mut known, mut skipped) = (0_u32, 0_u32, 0_u32);
    let mut failures = Vec::new();
    for (name, case) in corpus.live_cases().unwrap() {
        let recording = recordings.get(&name);
        let refused = recording.and_then(|recording| match &recording.answer {
            LiveAnswer::Rejected(code) => Some(code),
            LiveAnswer::Decided(_) => None,
        });
        if refused.is_some() && case.question.session.is_none() {
            skipped += 1;
            continue;
        }
        let proxied = ProxiedCase::start(&name, case.question.clone()).await;
        match (proxied.ask().await, refused) {
            (Err(code), Some(refused)) if code == *refused => same += 1,
            (Err(code), _) => failures.push(format!("{name}: no session: {code}")),
            (Ok(reply), Some(_)) => failures.push(format!("{name}: AWS refused it: {reply:?}")),
            (Ok(reply), None) => {
                // A request the proxy cannot resolve is denied too, and proves nothing.
                let action = case.question.target.action();
                if let Some(message) = &reply.message
                    && !message.contains(&format!("is not authorized to perform: {action}"))
                {
                    failures.push(format!("{name}: not a decision: {message}"));
                    continue;
                }
                let decision = Decision::from(reply.decision);
                // Without a recording, the proxy must at least do what the engine says.
                if recording.is_none() {
                    skipped += 1;
                    if decision != case.question.evaluate().unwrap() {
                        failures.push(format!("{name}: proxy {decision}, not as the engine"));
                    }
                    continue;
                }
                match case.compare_decision(recording, decision) {
                    Comparison::Same => same += 1,
                    Comparison::KnownDifference => known += 1,
                    comparison => failures.push(format!("{name}: {comparison} (the proxy)")),
                }
            }
        }
    }
    println!("{same} the same, {known} known differences, {skipped} without an answer to compare");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    assert!(same > 0, "nothing was compared");
}
