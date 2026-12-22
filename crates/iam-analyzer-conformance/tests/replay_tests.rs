//! Checks the engine against AWS's recorded answers. Needs no AWS access.

#![expect(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    reason = "a test helper that panics fails the test"
)]

use iam_analyzer_conformance::{
    Answer, Comparison, Corpus, Recording, Request, SimulatedDecision, Simulation,
};
use serde_json::json;

/// Every recorded decision is also the engine's, and every recording still
/// belongs to its case. Loading the suites also checks each case: that the
/// simulator can answer it, and that the engine reads the same question.
#[test]
fn engine_agrees_with_every_recorded_answer() {
    let corpus = Corpus::default();
    let mut failures = Vec::new();
    for suite in corpus.suites().unwrap() {
        let recordings = corpus.recordings(&suite).unwrap();
        let simulations = suite.simulations().unwrap();
        for name in recordings.keys().filter(|n| !simulations.contains_key(*n)) {
            failures.push(format!("{}: {name}: recorded, but not a case", suite.name));
        }
        for (name, (simulation, request)) in &simulations {
            let comparison = Comparison::new(simulation, request, recordings.get(name)).unwrap();
            if comparison.is_failure() {
                failures.push(format!("{}: {name}: {comparison}", suite.name));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// The engine reports every error that IAM Access Analyzer was recorded to report,
/// and refuses no policy it finds no error in.
#[test]
fn validation_agrees_with_every_recorded_finding() {
    let corpus = Corpus::default();
    let recordings = corpus.validations().unwrap();
    let cases = corpus.policies().unwrap();
    let mut failures = Vec::new();
    for (name, case) in &cases {
        let comparison = case.compare(recordings.get(name));
        if comparison.is_failure() {
            failures.push(format!("{name}: {comparison}"));
        }
    }
    for name in recordings.keys().filter(|name| !cases.contains_key(*name)) {
        failures.push(format!("{name}: recorded, but not a case"));
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// The engine can answer every question meant for a real account, and agrees with
/// the answers recorded so far.
#[test]
fn engine_agrees_with_every_real_answer() {
    let corpus = Corpus::default();
    let recordings = corpus.live_recordings().unwrap();
    let mut failures = Vec::new();
    for (name, case) in corpus.live_cases().unwrap() {
        case.question.evaluate().unwrap();
        let comparison = case.compare(recordings.get(&name)).unwrap();
        if comparison.is_failure() {
            failures.push(format!("{name}: {comparison}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// A simulation the engine allows, with the changes a test needs.
struct Example;

impl Example {
    fn simulation(changes: serde_json::Value) -> Simulation {
        let mut simulation = json!({
            "caller": "arn:aws:iam::111122223333:user/alice",
            "action": "s3:GetObject",
            "resource": "arn:aws:s3:::b/k",
            "identity": [{"Statement": {"Effect": "Allow", "Action": "*", "Resource": "*"}}],
        });
        for (key, value) in changes.as_object().unwrap() {
            simulation[key] = value.clone();
        }
        serde_json::from_value(simulation).unwrap()
    }

    fn request(known_difference: Option<&str>) -> Request {
        serde_json::from_value(json!({
            "action": "s3:GetObject",
            "resource": "arn:aws:s3:::b/k",
            "known_difference": known_difference,
        }))
        .unwrap()
    }

    fn recording(simulation: &Simulation, decision: SimulatedDecision) -> Recording {
        Recording {
            recorded_on: "2026-01-01".to_string(),
            answer: Answer::Decided {
                decision,
                missing_context: vec![],
            },
            simulation: simulation.clone(),
        }
    }
}

#[test]
fn a_disagreement_fails_unless_it_is_known() {
    let simulation = Example::simulation(json!({}));
    let compare = |decision, known| {
        let recording = Example::recording(&simulation, decision);
        Comparison::new(&simulation, &Example::request(known), Some(&recording)).unwrap()
    };
    use SimulatedDecision::{Allowed, ExplicitDeny, ImplicitDeny};
    assert_eq!(compare(Allowed, None), Comparison::Same);
    assert!(compare(ImplicitDeny, None).is_failure());
    assert!(compare(ExplicitDeny, None).is_failure());
    assert_eq!(
        compare(ImplicitDeny, Some("why")),
        Comparison::KnownDifference
    );
    // An outdated `known_difference` would hide the next disagreement.
    assert!(compare(Allowed, Some("why")).is_failure());
}

#[test]
fn a_rejected_input_is_neither_agreement_nor_failure() {
    let simulation = Example::simulation(json!({}));
    let recording = Recording {
        answer: Answer::Rejected {
            code: "InvalidInput".to_string(),
            message: "no".to_string(),
        },
        ..Example::recording(&simulation, SimulatedDecision::Allowed)
    };
    let comparison =
        Comparison::new(&simulation, &Example::request(None), Some(&recording)).unwrap();
    assert_ne!(comparison, Comparison::Same);
    assert!(!comparison.is_failure());
}

#[test]
fn a_recording_of_an_older_case_fails() {
    let old = Example::simulation(json!({}));
    let new = Example::simulation(json!({"resource": "arn:aws:s3:::b/other"}));
    let recording = Example::recording(&old, SimulatedDecision::Allowed);
    let request = Example::request(None);
    let comparison = Comparison::new(&new, &request, Some(&recording)).unwrap();
    assert_eq!(comparison, Comparison::Stale);
    assert!(comparison.is_failure());
    assert_eq!(
        Comparison::new(&new, &request, None).unwrap(),
        Comparison::NotRecorded
    );
}

#[test]
fn cases_that_would_not_be_a_fair_comparison_are_refused() {
    let conditional = |key: &str| {
        json!([{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*",
            "Resource": "*", "Condition": {"StringEquals": {key: "x"}}}]}])
    };
    let refused = |changes, expected: &str| {
        let error = Example::simulation(changes).check().unwrap_err();
        assert!(error.contains(expected), "{error}");
    };
    // The engine always has a value for this key; the simulator needs one sent.
    refused(
        json!({"identity": conditional("aws:ViaAWSService")}),
        "does not send it",
    );
    refused(
        json!({"identity": conditional("aws:userid")}),
        "sets aws:userid itself",
    );
    refused(json!({"identity": []}), "requires an identity policy");
    refused(json!({"action": "s3:*"}), "wildcards");
    refused(json!({"scps": [[]]}), "no policies");
    refused(
        json!({"caller": "arn:aws:sts::111122223333:assumed-role/R/s"}),
        "cannot be simulated",
    );
    Example::simulation(json!({
        "identity": conditional("aws:ViaAWSService"),
        "context": [{"key": "aws:ViaAWSService", "type": "boolean", "values": ["false"]}],
    }))
    .check()
    .unwrap();
}
