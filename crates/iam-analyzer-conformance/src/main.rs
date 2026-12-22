//! Record AWS's answers, and compare the engine with them.

use std::process::ExitCode;

use aws_config::meta::region::RegionProviderChain;
use aws_config::retry::RetryConfig;
use clap::{Parser, Subcommand};
use iam_analyzer_conformance::{Comparison, Corpus, Error, Recording, Simulator};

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
}

/// Options of the `record` command.
#[derive(Debug, clap::Args)]
struct Record {
    /// Suites to record; all of them if none is named.
    suites: Vec<String>,
    /// Ask again about cases that are already recorded.
    #[arg(long)]
    refresh: bool,
    /// Your account ID, to send in place of 111122223333. It is not recorded.
    #[arg(long)]
    account: Option<String>,
    /// AWS profile to use.
    #[arg(long)]
    profile: Option<String>,
}

impl Command {
    fn compare() -> Result<ExitCode, Error> {
        let corpus = Corpus::default();
        let (mut total, mut agree, mut unrecorded, mut failures) = (0, 0, 0, 0);
        for suite in corpus.suites()? {
            let recordings = corpus.recordings(&suite)?;
            for (name, (simulation, request)) in suite.simulations()? {
                let comparison = Comparison::new(&simulation, request, recordings.get(&name))
                    .map_err(|message| Error::Case {
                        case: name.clone(),
                        message,
                    })?;
                total += 1;
                agree += usize::from(comparison == Comparison::Same);
                unrecorded += usize::from(comparison == Comparison::NotRecorded);
                failures += usize::from(comparison.is_failure());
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

        let mut loader = aws_config::defaults(aws_config::BehaviorVersion::latest())
            .region(RegionProviderChain::default_provider().or_else("us-east-1"))
            .retry_config(RetryConfig::adaptive().with_max_attempts(8));
        if let Some(profile) = &self.profile {
            loader = loader.profile_name(profile);
        }
        let client = aws_sdk_iam::Client::new(&loader.load().await);
        let simulator = Simulator::new(client, self.account);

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
