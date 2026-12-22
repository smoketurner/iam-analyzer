//! Record AWS's answers, and compare the engine with them.

#![expect(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "the command's output"
)]

use std::process::ExitCode;
use std::sync::Arc;

use aws_config::meta::region::RegionProviderChain;
use aws_config::retry::RetryConfig;
use clap::{Parser, Subcommand};
use iam_analyzer_conformance::{
    Case, Comparison, Corpus, Error, Fuzzer, LiveAccount, LiveRecording, Pace, Recording,
    Simulator, Validation, Validator,
};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

#[derive(Debug, Parser)]
#[command(version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Compare the engine with the recordings. Needs no AWS access.
    Compare,
    /// Ask AWS about cases that have no current recording.
    Record(Record),
    /// Send real requests in a throwaway account, and compare the engine with the
    /// answers. This creates and deletes IAM users, roles, queues and keys.
    Live(Live),
    /// Compare the engine's policy validation with IAM Access Analyzer's.
    Validate(Validate),
    /// Ask AWS random questions and show where the engine differs.
    Fuzz(Fuzz),
}

/// How to reach AWS.
#[derive(Debug, clap::Args)]
struct Aws {
    /// Your account ID, to send in place of 111122223333. It is not recorded.
    #[arg(long)]
    account: Option<String>,
    /// AWS profile to use.
    #[arg(long)]
    profile: Option<String>,
}

impl Aws {
    async fn config(&self) -> aws_config::SdkConfig {
        let mut loader = aws_config::defaults(aws_config::BehaviorVersion::latest())
            .region(RegionProviderChain::default_provider().or_else("us-east-1"))
            .retry_config(RetryConfig::adaptive().with_max_attempts(8));
        if let Some(profile) = &self.profile {
            loader = loader.profile_name(profile);
        }
        loader.load().await
    }

    async fn simulator(self) -> Simulator {
        let client = aws_sdk_iam::Client::new(&self.config().await);
        Simulator::new(client, self.account)
    }
}

/// Options of the `live` command.
#[derive(Debug, clap::Args)]
struct Live {
    /// Cases to record; all of them if none is named.
    cases: Vec<String>,
    /// The throwaway account. Nothing is created if the credentials are for
    /// another one.
    #[arg(long)]
    account: String,
    /// AWS profile to use.
    #[arg(long)]
    profile: Option<String>,
    /// How many cases to ask at once.
    #[arg(long, default_value_t = 8)]
    jobs: usize,
    /// Only delete what an interrupted run left behind.
    #[arg(long)]
    clean_up: bool,
}

impl Live {
    #[tokio::main]
    async fn run(self) -> Result<ExitCode, Error> {
        let aws = Aws {
            account: None,
            profile: self.profile,
        };
        // The cases name this Region.
        let config = aws
            .config()
            .await
            .into_builder()
            .region(aws_config::Region::new("us-east-1"))
            .build();
        let account = LiveAccount::new(config, &self.account, Pace::default()).await?;
        if self.clean_up {
            for name in account.delete_leftovers().await? {
                println!("deleted {name}");
            }
            return Ok(ExitCode::SUCCESS);
        }

        let corpus = Corpus::default();
        let cases = corpus.live_cases()?;
        if let Some(unknown) = self.cases.iter().find(|name| !cases.contains_key(*name)) {
            return Err(Error::UnknownSuite(unknown.clone()));
        }
        let mut recordings = corpus.live_recordings()?;
        recordings.retain(|name, _| cases.contains_key(name));
        let run = jiff::Timestamp::now().as_second();
        let account = Arc::new(account);
        let slots = Arc::new(Semaphore::new(self.jobs));
        let mut asking = JoinSet::new();
        for (index, (name, case)) in cases.iter().enumerate() {
            let wanted = self.cases.is_empty() || self.cases.contains(name);
            let current = recordings
                .get(name)
                .is_some_and(|recording| recording.question == case.question);
            if !wanted || current {
                continue;
            }
            let (account, slots) = (Arc::clone(&account), Arc::clone(&slots));
            let (name, question) = (name.clone(), case.question.clone());
            asking.spawn(async move {
                let _slot = slots.acquire_owned().await;
                println!("asking {name}");
                let answer = account.ask(&question, &format!("{run}-{index}")).await;
                (name, question, answer)
            });
        }
        let total = asking.len();
        println!(
            "{total} cases to ask, {} at once; each takes about 40 seconds",
            self.jobs
        );
        // A case that fails does not stop the others, which have things to delete.
        let mut failures = 0_usize;
        while let Some(asked) = asking.join_next().await {
            let (name, question, answer) = asked.map_err(|e| Error::Aws(e.to_string()))?;
            match answer {
                Ok(answer) => {
                    println!("answered {name} ({} left)", asking.len());
                    let recording = LiveRecording {
                        recorded_on: jiff::Timestamp::now().strftime("%Y-%m-%d").to_string(),
                        answer,
                        question,
                    };
                    recordings.insert(name, recording);
                    corpus.save_live(&recordings)?;
                }
                Err(error) => {
                    failures = failures.saturating_add(1);
                    println!("{name}: no answer: {error}");
                }
            }
        }
        for (name, case) in &cases {
            let comparison = case
                .compare(recordings.get(name))
                .map_err(|message| Error::Case {
                    case: name.clone(),
                    message,
                })?;
            failures = failures.saturating_add(usize::from(comparison.is_failure()));
            println!("{name}: {comparison}");
        }
        println!("{failures} to look at");
        Ok(if failures == 0 {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        })
    }
}

/// Options of the `validate` command.
#[derive(Debug, clap::Args)]
struct Validate {
    /// Ask AWS about policies that have no current recording.
    #[arg(long)]
    record: bool,
    /// AWS profile to use.
    #[arg(long)]
    profile: Option<String>,
}

impl Validate {
    fn run(self) -> Result<ExitCode, Error> {
        if self.record {
            self.record()?;
        }
        let corpus = Corpus::default();
        let validations = corpus.validations()?;
        let mut failures = 0_usize;
        for (name, case) in corpus.policies()? {
            let comparison = case.compare(validations.get(&name));
            failures = failures.saturating_add(usize::from(comparison.is_failure()));
            println!("{name}: {comparison}");
        }
        println!("{failures} to look at");
        Ok(if failures == 0 {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        })
    }

    #[tokio::main]
    async fn record(&self) -> Result<(), Error> {
        let aws = Aws {
            account: None,
            profile: self.profile.clone(),
        };
        let client = aws_sdk_accessanalyzer::Client::new(&aws.config().await);
        let validator = Validator::new(client);
        let corpus = Corpus::default();
        let policies = corpus.policies()?;
        let mut validations = corpus.validations()?;
        validations.retain(|name, _| policies.contains_key(name));
        for (name, case) in policies {
            if validations.get(&name).is_some_and(|v| v.is_of(&case)) {
                continue;
            }
            let validation = Validation {
                recorded_on: jiff::Timestamp::now().strftime("%Y-%m-%d").to_string(),
                findings: validator.ask(&case).await?,
                kind: case.kind,
                policy: case.policy,
            };
            validations.insert(name, validation);
            corpus.save_validations(&validations)?;
        }
        corpus.save_validations(&validations)
    }
}

/// Options of the `fuzz` command.
#[derive(Debug, clap::Args)]
struct Fuzz {
    /// How many questions to ask.
    #[arg(long, default_value_t = 500)]
    count: usize,
    /// Stop after this many differences.
    #[arg(long, default_value_t = 5)]
    limit: usize,
    /// Ask the questions of an earlier run again.
    #[arg(long)]
    seed: Option<u64>,
    #[command(flatten)]
    aws: Aws,
}

impl Fuzz {
    #[tokio::main]
    async fn run(self) -> Result<ExitCode, Error> {
        let seed = self
            .seed
            .unwrap_or_else(|| jiff::Timestamp::now().as_millisecond().unsigned_abs());
        println!("seed {seed}");
        let findings = Fuzzer::new(self.aws.simulator().await, seed)
            .run(self.count, self.limit)
            .await?;
        for found in &findings.disagreements {
            let case = Case::document(&found.simulation);
            println!("AWS {}, engine {}:\n{case:#}", found.aws, found.engine);
        }
        println!(
            "{} different; compared: {:?}; rejected by AWS: {:?}; {} failed; {} not comparable",
            findings.disagreements.len(),
            findings.compared,
            findings.rejected,
            findings.failed,
            findings.skipped
        );
        Ok(if findings.disagreements.is_empty() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        })
    }
}

/// Options of the `record` command.
#[derive(Debug, clap::Args)]
struct Record {
    /// Suites to record; all of them if none is named.
    suites: Vec<String>,
    /// Ask again about cases that are already recorded.
    #[arg(long)]
    refresh: bool,
    #[command(flatten)]
    aws: Aws,
}

impl Command {
    fn compare() -> Result<ExitCode, Error> {
        let corpus = Corpus::default();
        let (mut total, mut agree, mut unrecorded, mut failures) =
            (0_usize, 0_usize, 0_usize, 0_usize);
        for suite in corpus.suites()? {
            let recordings = corpus.recordings(&suite)?;
            for (name, (simulation, request)) in suite.simulations()? {
                let comparison = Comparison::new(&simulation, request, recordings.get(&name))
                    .map_err(|message| Error::Case {
                        case: name.clone(),
                        message,
                    })?;
                total = total.saturating_add(1);
                agree = agree.saturating_add(usize::from(comparison == Comparison::Same));
                unrecorded =
                    unrecorded.saturating_add(usize::from(comparison == Comparison::NotRecorded));
                failures = failures.saturating_add(usize::from(comparison.is_failure()));
                println!("{}: {name}: {comparison}", suite.name);
            }
        }
        println!(
            "{total} requests: {agree} the same, {unrecorded} not recorded, {failures} to look at"
        );
        Ok(if failures == 0 {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        })
    }

    fn run(self) -> Result<ExitCode, Error> {
        match self {
            Self::Compare => Self::compare(),
            Self::Fuzz(fuzz) => fuzz.run(),
            Self::Validate(validate) => validate.run(),
            Self::Live(live) => live.run(),
            Self::Record(record) => {
                record.run()?;
                Self::compare()
            }
        }
    }
}

impl Record {
    #[tokio::main]
    async fn run(self) -> Result<(), Error> {
        let corpus = Corpus::default();
        let suites = corpus.suites()?;
        if let Some(unknown) = self
            .suites
            .iter()
            .find(|name| suites.iter().all(|s| s.name != **name))
        {
            return Err(Error::UnknownSuite(unknown.clone()));
        }

        let simulator = self.aws.simulator().await;

        for suite in suites {
            if !self.suites.is_empty() && !self.suites.contains(&suite.name) {
                continue;
            }
            let mut recordings = corpus.recordings(&suite)?;
            let simulations = suite.simulations()?;
            let recorded = recordings.len();
            recordings.retain(|name, _| simulations.contains_key(name));
            if recordings.len() < recorded {
                corpus.save(&suite, &recordings)?;
            }
            for (name, (simulation, _)) in simulations {
                let current = recordings
                    .get(&name)
                    .is_some_and(|recording| recording.simulation == simulation);
                if current && !self.refresh {
                    continue;
                }
                let answer = simulator.ask(&simulation).await?;
                let recording = Recording {
                    recorded_on: jiff::Timestamp::now().strftime("%Y-%m-%d").to_string(),
                    answer,
                    simulation,
                };
                recordings.insert(name, recording);
                // Saved after each answer, so an interrupted run loses nothing.
                corpus.save(&suite, &recordings)?;
            }
        }
        Ok(())
    }
}

fn main() -> ExitCode {
    match Cli::parse().command.run() {
        Ok(code) => code,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::from(2)
        }
    }
}
