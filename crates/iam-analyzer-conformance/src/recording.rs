//! What AWS answered, and how the engine compares.

use std::collections::BTreeMap;

use iam_analyzer::Decision;
use serde::{Deserialize, Serialize};

use crate::{Request, Simulation};

/// The simulator's `EvalDecision`.
///
/// The three values map one to one onto [`Decision`]. What is lost is the policy
/// type that decided: AWS reports it in other fields, which are not compared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SimulatedDecision {
    Allowed,
    ExplicitDeny,
    ImplicitDeny,
}

impl From<SimulatedDecision> for Decision {
    fn from(decision: SimulatedDecision) -> Self {
        match decision {
            SimulatedDecision::Allowed => Self::Allow,
            SimulatedDecision::ExplicitDeny => Self::ExplicitDeny,
            SimulatedDecision::ImplicitDeny => Self::ImplicitDeny,
        }
    }
}

/// AWS's answer to a simulation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Answer {
    /// It decided.
    Decided {
        /// The decision.
        decision: SimulatedDecision,
        /// Condition keys the policies use that the request did not have.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        missing_context: Vec<String>,
    },
    /// It refused the input, so there is no decision to compare. For a policy
    /// that means AWS would not have accepted it in the first place.
    Rejected {
        /// The error code.
        code: String,
        /// The error message.
        message: String,
    },
}

/// One question and AWS's answer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Recording {
    /// The date it was asked (UTC).
    pub recorded_on: String,
    /// The answer.
    pub answer: Answer,
    /// What was asked. If the case changes, this no longer matches it.
    pub simulation: Simulation,
}

/// The recordings of a suite, by `case/request`.
pub type Recordings = BTreeMap<String, Recording>;

/// How the engine compares with a recording.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Comparison {
    /// The same decision.
    Same,
    /// A different decision.
    Different {
        /// AWS's decision.
        aws: Decision,
        /// The engine's.
        engine: Decision,
    },
    /// A different decision, which the case says to expect.
    KnownDifference,
    /// The case says to expect a difference, but there is none now.
    DifferenceGone,
    /// AWS refused the input.
    Rejected {
        /// Its error message.
        message: String,
    },
    /// The case changed after it was recorded, or its policies did.
    Stale,
    /// Never recorded.
    NotRecorded,
}

impl Comparison {
    /// Compare the engine with the recording of `simulation`.
    pub fn new(
        simulation: &Simulation,
        request: &Request,
        recording: Option<&Recording>,
    ) -> Result<Self, String> {
        let Some(recording) = recording else {
            return Ok(Self::NotRecorded);
        };
        if recording.simulation != *simulation {
            return Ok(Self::Stale);
        }
        let aws = match &recording.answer {
            Answer::Decided { decision, .. } => Decision::from(*decision),
            Answer::Rejected { message, .. } => {
                return Ok(Self::Rejected {
                    message: message.clone(),
                });
            }
        };
        Ok(Self::of(
            aws,
            simulation.evaluate()?,
            request.known_difference.is_some(),
        ))
    }

    /// Compare two decisions, where `known` says that a difference is expected.
    pub(crate) fn of(aws: Decision, engine: Decision, known: bool) -> Self {
        match (aws == engine, known) {
            (true, false) => Self::Same,
            (true, true) => Self::DifferenceGone,
            (false, false) => Self::Different { aws, engine },
            (false, true) => Self::KnownDifference,
        }
    }

    /// True if someone has to act on this.
    pub fn is_failure(&self) -> bool {
        matches!(
            self,
            Self::Different { .. } | Self::DifferenceGone | Self::Stale
        )
    }
}

impl std::fmt::Display for Comparison {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Same => write!(f, "same"),
            Self::Different { aws, engine } => write!(f, "DIFFERENT: AWS {aws}, engine {engine}"),
            Self::KnownDifference => write!(f, "known difference"),
            Self::DifferenceGone => {
                write!(f, "NO LONGER DIFFERENT: remove `known_difference`")
            }
            Self::Rejected { message } => write!(f, "rejected by AWS: {message}"),
            Self::Stale => write!(f, "STALE: the case changed, record it again"),
            Self::NotRecorded => write!(f, "not recorded"),
        }
    }
}
