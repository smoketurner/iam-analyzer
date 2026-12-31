//! Real requests in a throwaway AWS account.
//!
//! Each case gets its own IAM user or role, and a queue, key or second role, all named after
//! the run. They are deleted when the case ends, whatever its outcome.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use aws_config::SdkConfig;
use aws_sdk_iam::error::{DisplayErrorContext, ProvideErrorMetadata, SdkError};
use aws_sdk_sqs::config::Credentials;
use aws_sdk_sqs::types::QueueAttributeName;
use iam_analyzer::{Decision, EvaluationEngine, NamedPolicy, Policy, PolicySet, RequestContext};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{Comparison, Error, SimulatedDecision, Simulator};

/// Who makes the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Caller {
    /// An IAM user with an access key.
    User,
    /// A session of a role.
    Session,
}

/// What the request is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Target {
    /// `sqs:GetQueueAttributes` on a queue.
    Queue,
    /// `kms:DescribeKey` on a key.
    Key,
    /// `lambda:GetFunction` on a function, whose name follows a sixth colon. There
    /// is no such function: Lambda says so only to a caller who may ask.
    Function,
    /// `sts:AssumeRole` on a role, whose trust policy is the resource policy.
    Role,
}

/// AWS's reply to one request, or that of an endpoint which answers like AWS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    /// What it decided.
    pub decision: SimulatedDecision,
    /// The error message, when it denied the request.
    pub message: Option<String>,
}

impl Target {
    /// The action the request needs.
    pub fn action(self) -> &'static str {
        match self {
            Self::Queue => "sqs:GetQueueAttributes",
            Self::Key => "kms:DescribeKey",
            Self::Function => "lambda:GetFunction",
            Self::Role => "sts:AssumeRole",
        }
    }

    /// The target's ARN in a policy.
    pub fn arn(self) -> &'static str {
        match self {
            Self::Queue => LiveCase::QUEUE,
            Self::Key => LiveCase::KEY,
            Self::Function => LiveCase::FUNCTION,
            Self::Role => LiveCase::TARGET_ROLE,
        }
    }

    /// Send the request once. `id` is the queue's URL, the key's ID, the function's
    /// name or the role's ARN. `None` if the caller is not known yet.
    pub async fn ask(self, config: &SdkConfig, id: &str) -> Result<Option<Reply>, Error> {
        match self {
            Self::Queue => Self::reply(
                aws_sdk_sqs::Client::new(config)
                    .get_queue_attributes()
                    .queue_url(id)
                    .attribute_names(QueueAttributeName::QueueArn)
                    .send()
                    .await,
            ),
            Self::Key => Self::reply(
                aws_sdk_kms::Client::new(config)
                    .describe_key()
                    .key_id(id)
                    .send()
                    .await,
            ),
            Self::Function => Self::reply(
                aws_sdk_lambda::Client::new(config)
                    .get_function()
                    .function_name(id)
                    .send()
                    .await,
            ),
            Self::Role => Self::reply(
                aws_sdk_sts::Client::new(config)
                    .assume_role()
                    .role_arn(id)
                    .role_session_name("probe")
                    .send()
                    .await,
            ),
        }
    }

    /// The decision a response shows; `None` if the caller is not known yet.
    ///
    /// AWS: "If a policy explicitly denies access because the policy contains a
    /// Deny statement, then AWS includes the phrase "with an explicit deny" in the
    /// access denied error message."
    /// <https://docs.aws.amazon.com/IAM/latest/UserGuide/troubleshoot_access-denied.html>
    fn reply<T, E, R>(result: Result<T, SdkError<E, R>>) -> Result<Option<Reply>, Error>
    where
        SdkError<E, R>: std::error::Error + ProvideErrorMetadata,
    {
        let allowed = Reply {
            decision: SimulatedDecision::Allowed,
            message: None,
        };
        let error = match result {
            Ok(_) => return Ok(Some(allowed)),
            Err(error) => error,
        };
        let code = error.code().unwrap_or_default();
        if code.contains("InvalidClientTokenId") || code.contains("UnrecognizedClient") {
            return Ok(None);
        }
        if code == "ResourceNotFoundException" {
            return Ok(Some(allowed));
        }
        if !code.contains("AccessDenied") {
            return Err(Error::Aws(DisplayErrorContext(error).to_string()));
        }
        let message = error.message().unwrap_or_default();
        // The account's own policies are not part of the question.
        if message.contains("service control policy") || message.contains("resource control policy")
        {
            return Err(Error::Aws(format!(
                "an organization policy of this account decided: {message}"
            )));
        }
        Ok(Some(Reply {
            decision: if message.contains("explicit deny") {
                SimulatedDecision::ExplicitDeny
            } else {
                SimulatedDecision::ImplicitDeny
            },
            message: Some(message.to_string()),
        }))
    }
}

/// The policies of a case, and who asks for what. The names in the policies are
/// those in [`LiveCase::USER`], [`LiveCase::ROLE`] and [`Target::arn`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveQuestion {
    /// Who asks.
    pub caller: Caller,
    /// For what.
    pub target: Target,
    /// The caller's identity-based policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<Value>,
    /// Its permissions boundary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boundary: Option<Value>,
    /// The session policy, for a session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<Value>,
    /// The queue's or key's policy, or the target role's trust policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_policy: Option<Value>,
}

/// A question and why it is asked.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveCase {
    /// The AWS sentence this checks, or what is unclear.
    pub source: String,
    /// What to ask.
    pub question: LiveQuestion,
    /// Set when AWS and the engine are known to disagree: why that is accepted.
    pub known_difference: Option<String>,
}

impl LiveCase {
    /// Compare the engine with the recording of this case.
    pub fn compare(&self, recording: Option<&LiveRecording>) -> Result<Comparison, String> {
        Ok(self.compare_decision(recording, self.question.evaluate()?))
    }

    /// Compare a decision made for this case with its recording.
    pub fn compare_decision(
        &self,
        recording: Option<&LiveRecording>,
        decision: Decision,
    ) -> Comparison {
        let Some(recording) = recording else {
            return Comparison::NotRecorded;
        };
        if recording.question != self.question {
            return Comparison::Stale;
        }
        let aws = match &recording.answer {
            LiveAnswer::Decided(decision) => Decision::from(*decision),
            LiveAnswer::Rejected(code) => {
                return Comparison::Rejected {
                    message: code.clone(),
                };
            }
        };
        Comparison::of(aws, decision, self.known_difference.is_some())
    }
}

/// AWS's answer to a real request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum LiveAnswer {
    /// It decided.
    Decided(SimulatedDecision),
    /// It did not accept one of the policies: the error code.
    Rejected(String),
}

/// One question and AWS's answer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LiveRecording {
    /// The date it was asked (UTC).
    pub recorded_on: String,
    /// The answer.
    pub answer: LiveAnswer,
    /// What was asked.
    pub question: LiveQuestion,
}

/// The recordings, by the name of the case.
pub type LiveRecordings = BTreeMap<String, LiveRecording>;

impl LiveCase {
    /// The user's ARN in a policy.
    pub const USER: &str = "arn:aws:iam::111122223333:user/conformance/caller";
    /// The role's ARN in a policy.
    pub const ROLE: &str = "arn:aws:iam::111122223333:role/conformance/caller";
    /// The queue's ARN in a policy.
    pub const QUEUE: &str = "arn:aws:sqs:us-east-1:111122223333:conformance-queue";
    /// The key's ARN in a policy.
    pub const KEY: &str = "arn:aws:kms:us-east-1:111122223333:key/conformance-key";
    /// The function's ARN in a policy.
    pub const FUNCTION: &str =
        "arn:aws:lambda:us-east-1:111122223333:function:conformance-function";
    /// The ARN in a policy of the role that is the target.
    pub const TARGET_ROLE: &str = "arn:aws:iam::111122223333:role/conformance/target";
    const SESSION: &str = "arn:aws:sts::111122223333:assumed-role/caller/session";
}

impl LiveQuestion {
    /// The engine's decision.
    pub fn evaluate(&self) -> Result<Decision, String> {
        // The account must be in an organization, whatever its path.
        let builder = RequestContext::builder()
            .action(self.target.action())
            .resource(self.target.arn())
            .secure_transport(true)
            .principal_org_paths(vec!["o-example/r-example/".to_string()]);
        let context = match self.caller {
            Caller::User => builder.principal_arn(LiveCase::USER),
            Caller::Session => builder
                .principal_arn(LiveCase::SESSION)
                .session_role_arn(LiveCase::ROLE),
        }
        .build()
        .map_err(|e| e.to_string())?;
        let policies = |document: &Option<Value>| {
            let mut policies = Vec::new();
            if let Some(document) = document {
                let policy = serde_json::from_value::<Policy>(document.clone())
                    .map_err(|e| format!("the engine cannot read a policy: {e}"))?;
                policies.push(NamedPolicy::new("policy", policy));
            }
            Ok::<_, String>(policies)
        };
        let set = PolicySet {
            identity_policies: policies(&self.identity)?,
            permission_boundaries: policies(&self.boundary)?,
            session_policies: policies(&self.session)?,
            resource_policies: policies(&self.resource_policy)?,
            ..Default::default()
        };
        Ok(EvaluationEngine::new().evaluate(&context, &set).decision)
    }
}

/// What a case created, so that it can be deleted.
#[derive(Debug, Default)]
struct Created {
    user: bool,
    role: bool,
    boundary: Option<String>,
    queue: Option<String>,
    key: Option<String>,
    target_role: Option<String>,
}

/// Creates what a case needs in an account, asks, and deletes it again.
#[derive(Debug)]
pub struct LiveAccount {
    config: SdkConfig,
    iam: aws_sdk_iam::Client,
    sqs: aws_sdk_sqs::Client,
    kms: aws_sdk_kms::Client,
    sts: aws_sdk_sts::Client,
    account: String,
    /// Who creates the resources, and keeps access to a key.
    owner: String,
    pace: Pace,
}

/// How long to wait for changes to take effect. IAM is eventually consistent, so
/// one answer proves nothing.
/// <https://docs.aws.amazon.com/IAM/latest/UserGuide/troubleshoot.html#troubleshoot_general_eventual-consistency>
#[derive(Debug, Clone, Copy)]
pub struct Pace {
    /// How long to wait before the first answer counts.
    pub settle: Duration,
    /// How long to wait between answers.
    pub interval: Duration,
    /// How many equal answers in a row are needed.
    pub repeats: usize,
    /// When to give up.
    pub limit: Duration,
}

impl Default for Pace {
    fn default() -> Self {
        Self {
            settle: Duration::from_secs(20),
            interval: Duration::from_secs(3),
            repeats: 5,
            limit: Duration::from_secs(180),
        }
    }
}

/// Why setting up a case stopped.
enum Stop {
    /// AWS did not accept a policy, which is an answer.
    Rejected(String),
    /// Anything else, which is not.
    Failed(Error),
}

impl<E, R> From<SdkError<E, R>> for Stop
where
    SdkError<E, R>: std::error::Error + ProvideErrorMetadata,
{
    fn from(error: SdkError<E, R>) -> Self {
        match error.code() {
            Some(
                code @ ("MalformedPolicyDocument"
                | "MalformedPolicyDocumentException"
                | "InvalidAttributeValue"),
            ) => Self::Rejected(code.to_string()),
            Some(code) => Self::Failed(Error::Aws(format!(
                "{code}: {}",
                error.message().unwrap_or_default()
            ))),
            None => Self::Failed(Error::Aws(DisplayErrorContext(error).to_string())),
        }
    }
}

impl LiveAccount {
    /// Everything is created under this path or with this prefix, and
    /// [`Self::delete_leftovers`] deletes only that.
    const PATH: &str = "/iam-analyzer-conformance/";
    const PREFIX: &str = "iam-analyzer-conformance-";
    const POLICY: &str = "conformance";

    /// Connect, and refuse any account but `account`.
    pub async fn new(config: SdkConfig, account: &str, pace: Pace) -> Result<Self, Error> {
        let sts = aws_sdk_sts::Client::new(&config);
        let identity = sts
            .get_caller_identity()
            .send()
            .await
            .map_err(|e| Error::Aws(DisplayErrorContext(e).to_string()))?;
        let actual = identity.account().unwrap_or_default();
        if actual != account {
            return Err(Error::Aws(format!(
                "these credentials are for account {actual}, not {account}"
            )));
        }
        Ok(Self {
            iam: aws_sdk_iam::Client::new(&config),
            sqs: aws_sdk_sqs::Client::new(&config),
            kms: aws_sdk_kms::Client::new(&config),
            sts,
            account: account.to_string(),
            owner: identity.arn().unwrap_or_default().to_string(),
            config,
            pace,
        })
    }

    /// Ask one question. `name` makes what it creates unique.
    pub async fn ask(&self, question: &LiveQuestion, name: &str) -> Result<LiveAnswer, Error> {
        let name = format!("{}{name}", Self::PREFIX);
        let mut created = Created::default();
        let answer = self.set_up_and_probe(question, &name, &mut created).await;
        let deleted = self.delete(&name, &created).await;
        let answer = match answer {
            Ok(decision) => LiveAnswer::Decided(decision),
            Err(Stop::Rejected(code)) => LiveAnswer::Rejected(code),
            Err(Stop::Failed(error)) => return Err(error),
        };
        deleted?;
        Ok(answer)
    }

    async fn set_up_and_probe(
        &self,
        question: &LiveQuestion,
        name: &str,
        created: &mut Created,
    ) -> Result<SimulatedDecision, Stop> {
        // The key's ID is known only once it exists, so the target comes first and
        // gets its policy after the caller, which that policy may name.
        let target = match question.target {
            Target::Queue => {
                let queue = self.sqs.create_queue().queue_name(name).send().await?;
                created.queue = queue.queue_url().map(str::to_string);
                queue.queue_url().unwrap_or_default().to_string()
            }
            Target::Key => {
                let key = self.kms.create_key().description(name).send().await?;
                let id = key.key_metadata().map(|k| k.key_id().to_string());
                created.key = id.clone();
                id.unwrap_or_default()
            }
            Target::Function => name.to_string(),
            Target::Role => {
                let target = format!("{name}-target");
                let arn = self.create_target_role(&target).await?;
                created.target_role = Some(target);
                arn
            }
        };
        let write = |document: &Value| {
            document
                .to_string()
                .replace("conformance-key", &target)
                .replace("conformance-queue", name)
                .replace("conformance-function", name)
                .replace("assumed-role/caller", &format!("assumed-role/{name}"))
                .replace(
                    "conformance/target",
                    &format!("{}{name}-target", Self::PATH.trim_start_matches('/')),
                )
                .replace(
                    "conformance/caller",
                    &format!("{}{name}", Self::PATH.trim_start_matches('/')),
                )
                .replace(Simulator::PLACEHOLDER_ACCOUNT, &self.account)
        };

        if let Some(boundary) = &question.boundary {
            let policy = self
                .iam
                .create_policy()
                .path(Self::PATH)
                .policy_name(name)
                .policy_document(write(boundary))
                .send()
                .await?;
            created.boundary = policy.policy().and_then(|p| p.arn()).map(str::to_string);
        }
        let credentials = match question.caller {
            Caller::User => self.create_user(question, name, created, &write).await?,
            Caller::Session => self.create_role(question, name, created, &write).await?,
        };
        if let Some(policy) = &question.resource_policy {
            let id = created.target_role.as_deref().unwrap_or(&target);
            self.attach_to_target(question.target, id, policy, &write)
                .await?;
        }
        self.probe(question.target, &target, credentials).await
    }

    /// Create the role a caller asks to assume, and return its ARN. A role cannot
    /// be without a trust policy, so until the case's own is attached it trusts a
    /// service, which is nobody a case has as its caller.
    async fn create_target_role(&self, name: &str) -> Result<String, Stop> {
        let trust = json!({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "ec2.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }],
        });
        let role = self
            .iam
            .create_role()
            .path(Self::PATH)
            .role_name(name)
            .assume_role_policy_document(trust.to_string())
            .send()
            .await?;
        Ok(role.role().map_or_default(|r| r.arn().to_string()))
    }

    async fn create_user(
        &self,
        question: &LiveQuestion,
        name: &str,
        created: &mut Created,
        write: &impl Fn(&Value) -> String,
    ) -> Result<Credentials, Stop> {
        self.iam
            .create_user()
            .path(Self::PATH)
            .user_name(name)
            .set_permissions_boundary(created.boundary.clone())
            .send()
            .await?;
        created.user = true;
        if let Some(identity) = &question.identity {
            self.iam
                .put_user_policy()
                .user_name(name)
                .policy_name(Self::POLICY)
                .policy_document(write(identity))
                .send()
                .await?;
        }
        let key = self.iam.create_access_key().user_name(name).send().await?;
        let key = key
            .access_key()
            .ok_or_else(|| Stop::Failed(Error::Aws("no access key was returned".into())))?;
        Ok(Credentials::new(
            key.access_key_id(),
            key.secret_access_key(),
            None,
            None,
            "conformance",
        ))
    }

    async fn create_role(
        &self,
        question: &LiveQuestion,
        name: &str,
        created: &mut Created,
        write: &impl Fn(&Value) -> String,
    ) -> Result<Credentials, Stop> {
        // A source identity or transitive tags of the owner's own session are passed
        // on, and the role has to allow that too.
        // https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_monitor.html
        let trust = json!({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"AWS": self.account},
                "Action": ["sts:AssumeRole", "sts:SetSourceIdentity", "sts:TagSession"],
            }],
        });
        let role = self
            .iam
            .create_role()
            .path(Self::PATH)
            .role_name(name)
            .assume_role_policy_document(trust.to_string())
            .set_permissions_boundary(created.boundary.clone())
            .send()
            .await?;
        created.role = true;
        if let Some(identity) = &question.identity {
            self.iam
                .put_role_policy()
                .role_name(name)
                .policy_name(Self::POLICY)
                .policy_document(write(identity))
                .send()
                .await?;
        }
        let arn = role.role().map_or_default(|r| r.arn().to_string());
        let started = Instant::now();
        loop {
            let session = self
                .sts
                .assume_role()
                .role_arn(&arn)
                .role_session_name("session")
                .set_policy(question.session.as_ref().map(write))
                .send()
                .await;
            match session {
                Ok(session) => {
                    let keys = session.credentials().ok_or_else(|| {
                        Stop::Failed(Error::Aws("no credentials were returned".into()))
                    })?;
                    return Ok(Credentials::new(
                        keys.access_key_id(),
                        keys.secret_access_key(),
                        Some(keys.session_token().to_string()),
                        None,
                        "conformance",
                    ));
                }
                // The new role cannot be assumed until it is known everywhere.
                Err(error)
                    if error.code() == Some("AccessDenied")
                        && started.elapsed() < self.pace.limit =>
                {
                    tokio::time::sleep(self.pace.interval).await;
                }
                Err(error) => return Err(error.into()),
            }
        }
    }

    /// Attach the queue's, key's or target role's policy. AWS refuses one that names a caller it
    /// does not know yet, so a refusal counts only once the caller has settled.
    async fn attach_to_target(
        &self,
        target: Target,
        id: &str,
        policy: &Value,
        write: &impl Fn(&Value) -> String,
    ) -> Result<(), Stop> {
        let mut policy = policy.clone();
        if target == Target::Key
            && let Some(statements) = policy.get_mut("Statement").and_then(Value::as_array_mut)
        {
            // KMS refuses a key policy that would lock the owner out.
            statements.push(json!({
                "Effect": "Allow",
                "Principal": {"AWS": self.owner},
                "Action": "kms:*",
                "Resource": "*",
            }));
        }
        let document = write(&policy);
        let started = Instant::now();
        loop {
            let result: Result<(), Stop> = match target {
                Target::Queue => self
                    .sqs
                    .set_queue_attributes()
                    .queue_url(id)
                    .attributes(QueueAttributeName::Policy, &document)
                    .send()
                    .await
                    .map(|_| ())
                    .map_err(Stop::from),
                Target::Key => self
                    .kms
                    .put_key_policy()
                    .key_id(id)
                    .policy(&document)
                    .send()
                    .await
                    .map(|_| ())
                    .map_err(Stop::from),
                Target::Role => self
                    .iam
                    .update_assume_role_policy()
                    .role_name(id)
                    .policy_document(&document)
                    .send()
                    .await
                    .map(|_| ())
                    .map_err(Stop::from),
                Target::Function => Err(Stop::Failed(Error::Aws(
                    "a function that does not exist cannot have a policy".into(),
                ))),
            };
            match result {
                Err(Stop::Rejected(_)) if started.elapsed() < self.pace.settle => {
                    tokio::time::sleep(self.pace.interval).await;
                }
                result => return result,
            }
        }
    }

    /// Ask until AWS gives the same answer several times in a row.
    async fn probe(
        &self,
        target: Target,
        id: &str,
        credentials: Credentials,
    ) -> Result<SimulatedDecision, Stop> {
        let config = self
            .config
            .to_builder()
            .credentials_provider(aws_sdk_sqs::config::SharedCredentialsProvider::new(
                credentials,
            ))
            .build();
        let started = Instant::now();
        let mut last = None;
        let mut repeats = 0_usize;
        while started.elapsed() < self.pace.limit {
            tokio::time::sleep(self.pace.interval).await;
            let reply = target.ask(&config, id).await.map_err(Stop::Failed)?;
            let Some(Reply { decision, .. }) = reply else {
                continue;
            };
            if started.elapsed() < self.pace.settle {
                continue;
            }
            repeats = if last == Some(decision) {
                repeats.saturating_add(1)
            } else {
                1
            };
            last = Some(decision);
            if repeats >= self.pace.repeats {
                return Ok(decision);
            }
        }
        Err(Stop::Failed(Error::Aws(
            "the answers did not settle in time".into(),
        )))
    }

    /// Delete everything a case created, and report the first failure.
    async fn delete(&self, name: &str, created: &Created) -> Result<(), Error> {
        let mut failed = Vec::new();
        if created.user {
            failed.extend(self.delete_user(name).await.err());
        }
        if created.role {
            failed.extend(self.delete_role(name).await.err());
        }
        if let Some(target) = &created.target_role {
            failed.extend(self.delete_role(target).await.err());
        }
        if let Some(arn) = &created.boundary {
            let deleted = self.iam.delete_policy().policy_arn(arn).send().await;
            failed.extend(deleted.err().map(Self::failure));
        }
        if let Some(url) = &created.queue {
            let deleted = self.sqs.delete_queue().queue_url(url).send().await;
            failed.extend(deleted.err().map(Self::failure));
        }
        if let Some(id) = &created.key {
            let deleted = self
                .kms
                .schedule_key_deletion()
                .key_id(id)
                .pending_window_in_days(7)
                .send()
                .await;
            failed.extend(deleted.err().map(Self::failure));
        }
        failed.into_iter().next().map_or(Ok(()), Err)
    }

    async fn delete_user(&self, name: &str) -> Result<(), Error> {
        let keys = self.iam.list_access_keys().user_name(name).send().await;
        for key in keys.map_err(Self::failure)?.access_key_metadata() {
            self.iam
                .delete_access_key()
                .user_name(name)
                .set_access_key_id(key.access_key_id().map(str::to_string))
                .send()
                .await
                .map_err(Self::failure)?;
        }
        let policies = self.iam.list_user_policies().user_name(name).send().await;
        for policy in policies.map_err(Self::failure)?.policy_names() {
            self.iam
                .delete_user_policy()
                .user_name(name)
                .policy_name(policy)
                .send()
                .await
                .map_err(Self::failure)?;
        }
        let deleted = self.iam.delete_user().user_name(name).send().await;
        deleted.map(|_| ()).map_err(Self::failure)
    }

    async fn delete_role(&self, name: &str) -> Result<(), Error> {
        let policies = self.iam.list_role_policies().role_name(name).send().await;
        for policy in policies.map_err(Self::failure)?.policy_names() {
            self.iam
                .delete_role_policy()
                .role_name(name)
                .policy_name(policy)
                .send()
                .await
                .map_err(Self::failure)?;
        }
        let deleted = self.iam.delete_role().role_name(name).send().await;
        deleted.map(|_| ()).map_err(Self::failure)
    }

    /// Delete what an interrupted run left behind, and return the names. Keys are
    /// not found this way.
    pub async fn delete_leftovers(&self) -> Result<Vec<String>, Error> {
        let mut deleted = Vec::new();
        let users = self.iam.list_users().path_prefix(Self::PATH).send().await;
        for user in users.map_err(Self::failure)?.users() {
            self.delete_user(user.user_name()).await?;
            deleted.push(user.arn().to_string());
        }
        let roles = self.iam.list_roles().path_prefix(Self::PATH).send().await;
        for role in roles.map_err(Self::failure)?.roles() {
            self.delete_role(role.role_name()).await?;
            deleted.push(role.arn().to_string());
        }
        let policies = self
            .iam
            .list_policies()
            .scope(aws_sdk_iam::types::PolicyScopeType::Local)
            .path_prefix(Self::PATH)
            .send()
            .await;
        for policy in policies.map_err(Self::failure)?.policies() {
            let arn = policy.arn().unwrap_or_default();
            let result = self.iam.delete_policy().policy_arn(arn).send().await;
            result.map_err(Self::failure)?;
            deleted.push(arn.to_string());
        }
        let queues = self
            .sqs
            .list_queues()
            .queue_name_prefix(Self::PREFIX)
            .send()
            .await;
        for url in queues.map_err(Self::failure)?.queue_urls() {
            let result = self.sqs.delete_queue().queue_url(url).send().await;
            result.map_err(Self::failure)?;
            deleted.push(url.clone());
        }
        Ok(deleted)
    }

    fn failure(error: impl std::error::Error) -> Error {
        Error::Aws(DisplayErrorContext(error).to_string())
    }
}
