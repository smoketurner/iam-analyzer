//! CLI implementation for the IAM analyzer.

mod args;

use args::{Args, ColorChoice, OutputFormat};
use clap::Parser;
use iam_analyzer::config::{
    ContextFile, HierarchyKind, LoadEvent, OrganizationConfig, PolicyLoader, PrincipalContextFile,
    RequestContextFile, ResourceContextFile,
};
use iam_analyzer::error::{Error, Result};
use iam_analyzer::eval::{Decision, EvaluationEngine, EvaluationResult, PolicySet, RequestContext};
use iam_analyzer::policy::{Effect, ServiceValidator};
use iam_analyzer::service::{ActionName, ServiceLoader};
use std::io::IsTerminal;
use std::path::Path;
use std::process::ExitCode;

/// Print a verbose message at the specified level.
macro_rules! verbose {
    ($level:expr, $verbosity:expr, $($arg:tt)*) => {
        if $verbosity >= $level {
            eprintln!("[verbose] {}", format!($($arg)*));
        }
    };
}

/// Run the CLI application.
///
/// Returns the exit code of the decision, or success if the command was something
/// like `--generate-context-template` that doesn't perform an evaluation.
pub(crate) fn run() -> Result<ExitCode> {
    let args = match Args::try_parse() {
        Ok(args) => args,
        // Not `Error::exit`, whose exit code 2 is that of an explicit deny. Help and
        // version also arrive here, and are not errors.
        Err(error) => {
            let failed = error.print().is_err() || error.use_stderr();
            return Ok(if failed {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            });
        }
    };
    let verbosity = args.verbose;

    // Handle --completions
    if let Some(shell) = args.completions {
        Args::print_completions(shell);
        return Ok(ExitCode::SUCCESS);
    }

    // Handle --generate-context-template
    if args.generate_context_template {
        Args::print_context_templates();
        return Ok(ExitCode::SUCCESS);
    }

    // At this point, action and resource must be present
    let action = args.action.as_ref().ok_or_else(|| {
        Error::Other("--action is required when not using --generate-context-template".to_string())
    })?;
    let resource = args.resource.as_ref().ok_or_else(|| {
        Error::Other(
            "--resource is required when not using --generate-context-template".to_string(),
        )
    })?;

    verbose!(1, verbosity, "Evaluating action: {}", action);
    verbose!(1, verbosity, "Against resource: {}", resource);

    // Warn if identity policies are provided without principal context
    // This is a common mistake that leads to confusing results
    if !args.identity_policy.is_empty()
        && args.principal_arn.is_none()
        && args.principal_context.is_none()
    {
        eprintln!(
            "Warning: Identity policies provided but no principal context (--principal-arn or \
             --principal-context). The request will be treated as anonymous, and identity \
             policies will not grant access. Only resource-based policies with Principal: \"*\" \
             can grant access to anonymous requests.\n"
        );
    }

    // Create service loader based on offline mode
    let service_loader = ServiceLoader::new(args.offline);
    verbose!(2, verbosity, "Offline mode: {}", args.offline);

    // If --update-definitions is specified, refresh cached service definitions
    if args.update_definitions {
        if args.offline {
            eprintln!("Warning: --update-definitions ignored in offline mode");
        } else {
            // Refresh the service definition for the action being requested
            if let Some(service_name) = ActionName::new(action).service() {
                match service_loader.refresh(service_name) {
                    Ok(Some(_)) => {
                        eprintln!("Updated service definitions for '{}'", service_name);
                    }
                    Ok(None) => {
                        eprintln!(
                            "Warning: Could not fetch service definitions for '{}'",
                            service_name
                        );
                    }
                    Err(e) => {
                        eprintln!("Warning: Failed to update definitions: {}", e);
                    }
                }
            }
        }
    }

    // Build the policy set
    verbose!(1, verbosity, "Loading policies...");
    let policies = args.build_policy_set()?;

    // Build the request context
    verbose!(1, verbosity, "Building request context...");
    let context = args.build_request_context(action, resource)?;

    // Validate policies against service definitions (unless in offline mode without cache)
    ServiceValidator::new(&service_loader).validate_policies(&policies.all_policies(), action)?;

    // Run the evaluation
    verbose!(1, verbosity, "Running policy evaluation...");
    let engine = EvaluationEngine::new();
    let result = engine.evaluate(&context, &policies);
    verbose!(2, verbosity, "Evaluation complete: {:?}", result.decision);

    // Output the result in the requested format
    ResultPrinter::new(args.color).print(&result, args.output)?;

    Ok(result.decision.into())
}

impl ColorChoice {
    /// Whether colors should be used for this choice.
    fn use_colors(self) -> bool {
        match self {
            ColorChoice::Always => true,
            ColorChoice::Never => false,
            ColorChoice::Auto => std::io::stdout().is_terminal(),
        }
    }
}

/// Prints evaluation results, with optional ANSI colors.
struct ResultPrinter {
    use_colors: bool,
}

impl ResultPrinter {
    /// Reset ANSI color.
    const RESET: &'static str = "\x1b[0m";

    fn new(color: ColorChoice) -> Self {
        Self {
            use_colors: color.use_colors(),
        }
    }

    /// Print the result in the given output format.
    fn print(&self, result: &EvaluationResult, format: OutputFormat) -> Result<()> {
        match format {
            OutputFormat::Text => self.print_text(result),
            OutputFormat::Summary => self.print_summary(result),
            OutputFormat::Json => {
                let json = serde_json::to_string_pretty(result)
                    .map_err(|e| Error::Other(format!("Failed to serialize result: {}", e)))?;
                println!("{}", json);
            }
            // Just print the decision (with color)
            OutputFormat::Quiet => println!("{}", self.colorize(result.decision)),
        }
        Ok(())
    }

    /// Get the ANSI color code for a decision.
    fn color(decision: Decision) -> &'static str {
        match decision {
            Decision::Allow => "\x1b[32m",        // Green
            Decision::ExplicitDeny => "\x1b[31m", // Red
            Decision::ImplicitDeny => "\x1b[33m", // Yellow
        }
    }

    /// Colorize a decision string.
    fn colorize(&self, decision: Decision) -> String {
        if self.use_colors {
            format!("{}{}{}", Self::color(decision), decision, Self::RESET)
        } else {
            decision.to_string()
        }
    }

    /// Print the full text result.
    fn print_text(&self, result: &EvaluationResult) {
        println!("Decision: {}", self.colorize(result.decision));
        println!();
        println!("Reasoning:");

        for (number, step) in (1_usize..).zip(&result.reasoning) {
            print!("  [{number}] {} ", step.policy_type);
            if !step.policy_name.is_empty() {
                print!("({})", step.policy_name);
            }
            println!();

            if let Some(sid) = &step.statement_sid {
                print!("      Statement \"{}\" ", sid);
            } else {
                print!("      ");
            }

            if step.matched {
                print!("matches");
            } else {
                print!("does not match");
            }

            if let Some(effect) = &step.effect {
                print!(" - Effect: {:?}", effect);
            }

            println!();

            if !step.details.is_empty() {
                println!("      {}", step.details);
            }

            // Show detailed breakdown if available
            if let Some(breakdown) = &step.breakdown {
                let breakdown_str = breakdown.to_string();
                for line in breakdown_str.lines() {
                    if !line.is_empty() {
                        println!("        {}", line);
                    }
                }
            }
        }

        if let Some(policy_type) = &result.deciding_policy_type {
            println!();
            print!(
                "Final: {} from {}",
                self.colorize(result.decision),
                policy_type
            );
            if let Some(stmt) = &result.deciding_statement {
                print!(" statement \"{}\"", stmt);
            }
            println!();
        }
    }

    /// Print the summary result.
    fn print_summary(&self, result: &EvaluationResult) {
        println!("Decision: {}", self.colorize(result.decision));

        if let Some(policy_type) = &result.deciding_policy_type {
            println!("Policy Type: {}", policy_type);
        }

        if let Some(stmt) = &result.deciding_statement {
            println!("Statement: {}", stmt);
        }

        // Find the deciding reasoning step
        let deciding_step = result.reasoning.iter().find(|step| {
            step.matched
                && step.effect.is_some_and(|e| match result.decision {
                    Decision::Allow => e == Effect::Allow,
                    Decision::ExplicitDeny => e == Effect::Deny,
                    Decision::ImplicitDeny => false,
                })
        });

        if let Some(step) = deciding_step {
            if !step.policy_name.is_empty() {
                println!("Policy: {}", step.policy_name);
            }
            if !step.details.is_empty() {
                println!("Reason: {}", step.details);
            }
        } else if result.decision == Decision::ImplicitDeny {
            println!("Reason: No Allow statement matched");
        }
    }
}

impl Args {
    /// Print what the policy loader is doing: verbose progress, and every
    /// validation issue.
    fn report_load(&self, event: LoadEvent<'_>) {
        let verbosity = self.verbose;
        match event {
            LoadEvent::Hierarchy(kind) => {
                let name = match kind {
                    HierarchyKind::Scp => "SCP",
                    HierarchyKind::Rcp => "RCP",
                };
                verbose!(2, verbosity, "Loading {} hierarchy from config", name);
            }
            LoadEvent::RootPolicy(path) => {
                verbose!(2, verbosity, "Loading root policy: {}", path.display());
            }
            LoadEvent::Ou(id) => verbose!(2, verbosity, "Loading OU '{}' policies", id),
            LoadEvent::OuPolicy(path) => verbose!(3, verbosity, "  Loading: {}", path.display()),
            LoadEvent::AccountPolicy(path) => {
                verbose!(2, verbosity, "Loading account policy: {}", path.display());
            }
            LoadEvent::Parsed { name, statements } => {
                verbose!(
                    2,
                    verbosity,
                    "Parsed policy '{}' with {} statements",
                    name,
                    statements
                );
            }
            LoadEvent::Issue { policy, issue } => eprintln!("Policy '{}': {}", policy, issue),
        }
    }

    /// Build the policy set from CLI arguments.
    fn build_policy_set(&self) -> Result<PolicySet> {
        let verbosity = self.verbose;
        let loader = PolicyLoader::new().with_observer(|event| self.report_load(event));
        let mut policies = PolicySet::default();

        // Load identity policies
        for path in &self.identity_policy {
            verbose!(1, verbosity, "Loading identity policy: {}", path);
            policies
                .identity_policies
                .push(loader.load(Path::new(path))?);
        }

        // Load resource policies
        for path in &self.resource_policy {
            verbose!(1, verbosity, "Loading resource policy: {}", path);
            policies
                .resource_policies
                .push(loader.load(Path::new(path))?);
        }

        // Load permission boundaries
        for path in &self.permission_boundary {
            verbose!(1, verbosity, "Loading permission boundary: {}", path);
            policies
                .permission_boundaries
                .push(loader.load(Path::new(path))?);
        }

        // Load session policies
        for path in &self.session_policy {
            verbose!(1, verbosity, "Loading session policy: {}", path);
            policies
                .session_policies
                .push(loader.load_session_policy(Path::new(path))?);
        }

        // Load VPC endpoint policies
        for path in &self.vpc_endpoint_policy {
            verbose!(1, verbosity, "Loading VPC endpoint policy: {}", path);
            policies
                .vpc_endpoint_policies
                .push(loader.load(Path::new(path))?);
        }

        // Load organization config if provided
        if let Some(config_path) = &self.organization_config {
            verbose!(1, verbosity, "Loading organization config: {}", config_path);
            let (scp_hierarchy, rcp_hierarchy) =
                OrganizationConfig::load(config_path)?.build_hierarchies(config_path, &loader)?;

            if let Some(hierarchy) = scp_hierarchy.filter(|h| !h.is_empty()) {
                let count = hierarchy.policies().count();
                verbose!(2, verbosity, "Loaded {} SCP policies in hierarchy", count);
                policies.scp_hierarchy = Some(hierarchy);
            }

            if let Some(hierarchy) = rcp_hierarchy.filter(|h| !h.is_empty()) {
                let count = hierarchy.policies().count();
                verbose!(2, verbosity, "Loaded {} RCP policies in hierarchy", count);
                policies.rcp_hierarchy = Some(hierarchy);
            }
        }

        let total: usize = [
            policies.identity_policies.len(),
            policies.resource_policies.len(),
            policies.permission_boundaries.len(),
            policies.session_policies.len(),
            policies.vpc_endpoint_policies.len(),
        ]
        .iter()
        .sum();
        verbose!(1, verbosity, "Loaded {} direct policies", total);

        Ok(policies)
    }

    /// Build the request context from CLI arguments.
    fn build_request_context(&self, action: &str, resource: &str) -> Result<RequestContext> {
        let verbosity = self.verbose;
        let mut builder = RequestContext::builder().action(action).resource(resource);

        // Load principal context from file if provided
        if let Some(path) = &self.principal_context {
            verbose!(2, verbosity, "Loading principal context from: {}", path);
            builder = PrincipalContextFile::load(path)?.apply(builder);
        }

        // CLI --principal-arn overrides file (highest priority)
        if let Some(principal) = &self.principal_arn {
            verbose!(2, verbosity, "Using principal ARN: {}", principal);
            builder = builder.principal_arn(principal);
        }

        // Load resource context from file if provided
        if let Some(path) = &self.resource_context {
            verbose!(2, verbosity, "Loading resource context from: {}", path);
            builder = ResourceContextFile::load(path)?.apply(builder);
        }

        // Load request context from file if provided
        if let Some(path) = &self.request_context {
            verbose!(2, verbosity, "Loading request context from: {}", path);
            builder = RequestContextFile::load(path)?.apply(builder);
        }

        let context = builder.build()?;
        verbose!(2, verbosity, "Request context built successfully");
        verbose!(3, verbosity, "  Action: {}", context.action);
        verbose!(3, verbosity, "  Resource: {}", context.resource);
        if let Some(principal) = &context.principal_arn {
            verbose!(3, verbosity, "  Principal: {}", principal);
        }
        verbose!(
            3,
            verbosity,
            "  Cross-account: {}",
            context.is_cross_account
        );

        Ok(context)
    }

    /// Print template context files to stdout.
    fn print_context_templates() {
        println!("=== principal-context.json ===");
        println!(
            r#"{{
  "arn": "arn:aws:iam::123456789012:user/alice",
  "account": "123456789012",
  "org_id": "o-abc123def4",
  "org_paths": ["o-abc123def4/r-ab12/ou-ab12-11111111/"],
  "userid": "AIDAEXAMPLEUSERID",
  "username": "alice",
  "principal_type": "User",
  "is_aws_service": false,
  "service_name": null,
  "service_names_list": [],
  "is_management_account": false,
  "tags": {{
    "Department": "Engineering",
    "Team": "Platform"
  }}
}}"#
        );

        println!("\n=== resource-context.json ===");
        println!(
            r#"{{
  "account": "123456789012",
  "org_id": "o-abc123def4",
  "org_paths": ["o-abc123def4/r-ab12/ou-ab12-11111111/"],
  "tags": {{
    "Environment": "Production",
    "Classification": "Confidential"
  }}
}}"#
        );

        println!("\n=== request-context.json ===");
        println!(
            r#"{{
  "network": {{
    "source_ip": "192.168.1.100",
    "source_vpc": "vpc-12345678",
    "source_vpc_arn": "arn:aws:ec2:us-east-1:123456789012:vpc/vpc-12345678",
    "source_vpce": "vpce-1a2b3c4d",
    "vpc_source_ip": "10.0.0.1",
    "vpce_account": "123456789012",
    "vpce_org_id": "o-abc123def4",
    "vpce_org_paths": []
  }},
  "session": {{
    "mfa_present": true,
    "mfa_auth_age": 300,
    "token_issue_time": "2024-01-15T10:30:00Z",
    "source_identity": "alice@example.com",
    "federated_provider": "arn:aws:iam::123456789012:saml-provider/MyProvider",
    "assumed_root": false,
    "chatbot_source_arn": null,
    "ec2_instance_source_vpc": null,
    "ec2_instance_source_private_ipv4": null
  }},
  "request": {{
    "region": "us-east-1",
    "secure_transport": true,
    "via_aws_service": false,
    "called_via": ["athena.amazonaws.com"],
    "source_arn": "arn:aws:sns:us-east-1:123456789012:my-topic",
    "source_account": "123456789012",
    "source_org_id": "o-abc123def4",
    "source_org_paths": [],
    "current_time": null,
    "epoch_time": null,
    "referer": "https://console.aws.amazon.com",
    "user_agent": "aws-cli/2.0",
    "is_mcp_service_action": false,
    "tags": {{
      "CostCenter": "12345"
    }},
    "tag_keys": ["CostCenter", "Project"]
  }},
  "custom": {{
    "iam:PassedToService": "lambda.amazonaws.com",
    "sts:ExternalId": "my-external-id"
  }}
}}"#
        );

        println!("\n---");
        println!("Copy the sections above into separate files.");
        println!("All fields are optional - only include what you need.");
    }
}
