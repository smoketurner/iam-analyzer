//! Differential testing of `iam-analyzer` against AWS.
//!
//! A [`Suite`] is a file of policies and requests. The `record` command sends
//! each one to IAM's `SimulateCustomPolicy` and stores the answer as a
//! [`Recording`]. A test then replays the recordings against the engine, with no
//! AWS access. See the crate's `README.md` for what the simulator can and cannot
//! answer.

mod error;
mod fuzz;
mod generate;
mod live;
mod recording;
mod reduce;
mod simulation;
mod simulator;
mod suite;
mod validation;

pub use error::Error;
pub use fuzz::{Disagreement, Findings, Fuzzer};
pub use live::{
    Caller, LiveAccount, LiveAnswer, LiveCase, LiveQuestion, LiveRecording, LiveRecordings, Pace,
    Reply, Target,
};
pub use recording::{Answer, Comparison, Recording, Recordings, SimulatedDecision};
pub use simulation::{ContextEntry, ContextType, Simulation};
pub use simulator::Simulator;
pub use suite::{Case, Corpus, Policies, PolicySource, Request, Suite};
pub use validation::{
    Finding, PolicyCase, PolicyKind, Validation, ValidationComparison, Validations, Validator,
    Verdict,
};
