//! IAM Analyzer proxy CLI.

#![expect(
    clippy::print_stderr,
    reason = "a command reports its status and errors on standard error"
)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use iam_analyzer_proxy::{Proxy, ProxyConfig, ProxyError, Server};

/// Enforce IAM policies on requests to an AWS-compatible endpoint.
#[derive(Debug, Parser)]
#[command(name = "iam-analyzer-proxy", version, about)]
struct Args {
    /// Path to the YAML configuration file.
    #[arg(short, long)]
    config: PathBuf,

    /// Address to listen on.
    #[arg(short, long, default_value = "127.0.0.1:4577")]
    listen: SocketAddr,

    /// Do not print a line per request.
    #[arg(short, long)]
    quiet: bool,
}

impl Args {
    /// Load the configuration and serve until interrupted.
    async fn run(self) -> Result<(), ProxyError> {
        let config = ProxyConfig::load(&self.config)?;
        let proxy = Proxy::new(&config)?;
        let identities = proxy.identity_count();
        let signing = match proxy.signs_upstream_requests() {
            true => ", signing upstream requests",
            false => "",
        };
        let server = Server::bind(self.listen, proxy)
            .await?
            .with_logging(!self.quiet);
        eprintln!(
            "iam-analyzer-proxy listening on http://{} -> {} ({identities} identities{signing})",
            server.local_addr()?,
            config.upstream
        );
        tokio::select! {
            result = server.serve() => result,
            _ = tokio::signal::ctrl_c() => Ok(()),
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    match Args::parse().run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {e}");
            ExitCode::FAILURE
        }
    }
}
