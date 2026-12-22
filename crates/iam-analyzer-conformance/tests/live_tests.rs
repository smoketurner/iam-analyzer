//! Runs the live cases' whole life cycle against AWS Emulator: create, ask, delete.
//! It checks the tool and not what AWS decides, so it compares no decisions.
//!
//! Ignored by default. `crates/iam-analyzer-proxy/tests/run-emulator-tests.sh`
//! starts the emulator and runs it, with the SDK pointed there by the environment.

use std::time::Duration;

use aws_config::{BehaviorVersion, Region};
use iam_analyzer_conformance::{Corpus, Error, LiveAccount, Pace};

/// The emulator's account is always this one.
const ACCOUNT: &str = "000000000000";

const PACE: Pace = Pace {
    settle: Duration::ZERO,
    interval: Duration::from_millis(50),
    repeats: 2,
    limit: Duration::from_secs(10),
};

async fn connect(account: &str) -> Result<LiveAccount, Error> {
    // Without this, the test would go to a real account.
    assert!(
        std::env::var("AWS_ENDPOINT_URL").is_ok_and(|url| url.contains("127.0.0.1")),
        "AWS_ENDPOINT_URL does not name a local emulator"
    );
    let config = aws_config::defaults(BehaviorVersion::latest())
        .region(Region::new("us-east-1"))
        .load()
        .await;
    LiveAccount::new(config, account, PACE).await
}

#[tokio::test]
#[ignore = "needs a running AWS Emulator"]
async fn every_case_can_be_asked_and_leaves_nothing_behind() {
    let account = connect(ACCOUNT).await.unwrap();
    let mut failures = Vec::new();
    for (index, (name, case)) in Corpus::default().live_cases().unwrap().iter().enumerate() {
        match account.ask(&case.question, &format!("test-{index}")).await {
            Ok(answer) => println!("{name}: {answer:?}"),
            Err(error) => failures.push(format!("{name}: {error}")),
        }
    }
    let leftovers = account.delete_leftovers().await.unwrap();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

#[tokio::test]
#[ignore = "needs a running AWS Emulator"]
async fn another_account_is_refused() {
    let error = connect("111122223333").await.unwrap_err().to_string();
    assert!(error.contains("not 111122223333"), "{error}");
}
