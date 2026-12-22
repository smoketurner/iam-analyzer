//! Generates `catalog.json`, the data `iam-analyzer-resolve` resolves every
//! request from.
//!
//! ```bash
//! git clone --depth 1 https://github.com/aws/api-models-aws /tmp/api-models-aws
//! cargo run -p iam-analyzer-catalog -- /tmp/api-models-aws
//! ```
//!
//! Sources, both published by AWS:
//!
//! - Smithy API models: a local clone of <https://github.com/aws/api-models-aws>
//! - Service Reference: <https://servicereference.us-east-1.amazonaws.com/>,
//!   documented at
//!   <https://docs.aws.amazon.com/service-authorization/latest/reference/service-reference.html>
//!
//! `overrides.json`, next to the catalog, is merged in: the facts AWS
//! documents only in prose. Each entry there quotes its AWS source.

#![expect(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "the command's output"
)]

mod catalog;
mod error;
mod overrides;
mod reference;
mod smithy;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;

use iam_analyzer_resolve::Catalog;

use crate::catalog::CatalogBuilder;
use crate::error::GenerateError;
use crate::overrides::Overrides;
use crate::reference::ReferenceSet;

/// Generate the catalog of AWS operations for iam-analyzer-resolve.
#[derive(Debug, Parser)]
struct Args {
    /// A clone of <https://github.com/aws/api-models-aws>
    models: PathBuf,

    /// A directory of saved Service Reference files, named `<prefix>.json`.
    /// Without it, the files are fetched from AWS.
    #[arg(long)]
    reference: Option<PathBuf>,

    /// The directory that holds overrides.json and receives catalog.json.
    #[arg(long, default_value = concat!(env!("CARGO_MANIFEST_DIR"), "/../iam-analyzer-resolve/data"))]
    data: PathBuf,
}

impl Args {
    fn run(&self) -> Result<(), GenerateError> {
        let reference = match &self.reference {
            Some(directory) => ReferenceSet::from_directory(directory)?,
            None => ReferenceSet::fetch()?,
        };
        let overrides = Overrides::load(&self.data.join("overrides.json"))?;
        let mut builder = CatalogBuilder::new(reference, overrides);
        builder.add_models(&self.models)?;
        let json = builder.to_json(&self.models)?;
        // The resolver must be able to read what was generated.
        Catalog::from_json(&json).map_err(GenerateError::Unreadable)?;
        let path = self.data.join("catalog.json");
        std::fs::write(&path, json).map_err(GenerateError::io(&path))?;
        let counts = serde_json::to_string(builder.counts()).map_err(GenerateError::json(&path))?;
        println!("{counts}");
        Ok(())
    }
}

fn main() -> ExitCode {
    match Args::parse().run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}
