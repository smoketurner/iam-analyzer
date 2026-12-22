//! Random comparison of the engine with the simulator.

use std::collections::BTreeMap;

use iam_analyzer::Decision;
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

use crate::{Answer, Error, Simulation, Simulator};

/// A question the engine and AWS answer differently.
#[derive(Debug, Clone)]
pub struct Disagreement {
    /// The question, made as small as it could be.
    pub simulation: Simulation,
    /// AWS's decision.
    pub aws: Decision,
    /// The engine's.
    pub engine: Decision,
}

/// What a run found.
#[derive(Debug, Default)]
pub struct Findings {
    /// Questions both sides answered, by AWS's decision.
    pub compared: BTreeMap<String, usize>,
    /// Questions AWS refused, by its error message.
    pub rejected: BTreeMap<String, usize>,
    /// Questions AWS failed to answer. A few make the simulator fail each time.
    pub failed: usize,
    /// Questions that would not have been a fair comparison, so were not asked.
    pub skipped: usize,
    /// Where they differ.
    pub disagreements: Vec<Disagreement>,
}

/// Asks AWS random questions and compares the answers with the engine's.
#[derive(Debug)]
pub struct Fuzzer {
    simulator: Simulator,
    runner: TestRunner,
}

impl Fuzzer {
    /// How many smaller questions to ask about one disagreement.
    const MAX_REDUCTIONS: usize = 1_000;
    /// After this many failed calls in a row the cause is not the question.
    const MAX_FAILURES: usize = 5;

    /// A fuzzer whose questions depend only on `seed`.
    pub fn new(simulator: Simulator, seed: u64) -> Self {
        let mut bytes = [0; 32];
        bytes[..8].copy_from_slice(&seed.to_le_bytes());
        Self {
            simulator,
            runner: TestRunner::new_with_rng(
                Config::default(),
                TestRng::from_seed(RngAlgorithm::ChaCha, &bytes),
            ),
        }
    }

    /// Ask `count` questions, or fewer once `limit` disagreements are found.
    pub async fn run(&mut self, count: usize, limit: usize) -> Result<Findings, Error> {
        let mut findings = Findings::default();
        let mut asked = 0_usize;
        let mut failures = 0_usize;
        while asked < count && findings.disagreements.len() < limit {
            let simulation = Simulation::random()
                .new_tree(&mut self.runner)
                .map_err(|reason| Error::Aws(reason.to_string()))?
                .current();
            if simulation.check().is_err() {
                findings.skipped = findings.skipped.saturating_add(1);
                continue;
            }
            asked = asked.saturating_add(1);
            let answers = match self.answers(&simulation).await {
                Err(Error::Aws(_)) if failures < Self::MAX_FAILURES => {
                    failures = failures.saturating_add(1);
                    findings.failed = findings.failed.saturating_add(1);
                    continue;
                }
                answers => answers?,
            };
            failures = 0;
            let (aws, engine) = match answers {
                Ok(answers) => answers,
                Err(message) => {
                    let count = findings.rejected.entry(message).or_default();
                    *count = count.saturating_add(1);
                    continue;
                }
            };
            let count = findings.compared.entry(aws.to_string()).or_default();
            *count = count.saturating_add(1);
            if aws != engine && !simulation.scps_stop_first(aws) {
                let found = Disagreement {
                    simulation,
                    aws,
                    engine,
                };
                findings.disagreements.push(self.reduce(found).await?);
            }
        }
        Ok(findings)
    }

    /// AWS's decision and the engine's, or why AWS refused the question.
    async fn answers(
        &self,
        simulation: &Simulation,
    ) -> Result<Result<(Decision, Decision), String>, Error> {
        let aws = match self.simulator.ask(simulation).await? {
            Answer::Decided { decision, .. } => decision.into(),
            Answer::Rejected { message, .. } => return Ok(Err(message)),
        };
        let engine = simulation.evaluate().map_err(|message| Error::Case {
            case: "random".to_string(),
            message,
        })?;
        Ok(Ok((aws, engine)))
    }

    /// Remove pieces of the question for as long as both sides give the same two
    /// answers, so that the cause stays the same.
    async fn reduce(&self, mut found: Disagreement) -> Result<Disagreement, Error> {
        let mut asked = 0_usize;
        'smaller: loop {
            for simulation in found.simulation.smaller() {
                if asked == Self::MAX_REDUCTIONS {
                    break 'smaller;
                }
                asked = asked.saturating_add(1);
                // A call that fails says nothing, so that piece stays.
                if !simulation.scps_stop_first(found.aws)
                    && matches!(
                        self.answers(&simulation).await,
                        Ok(Ok(answers)) if answers == (found.aws, found.engine)
                    )
                {
                    found.simulation = simulation;
                    continue 'smaller;
                }
            }
            break;
        }
        Ok(found)
    }
}
