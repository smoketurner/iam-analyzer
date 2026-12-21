//! CLI implementation for the IAM analyzer.

mod args;
mod context_files;
mod org_config;

use args::{Args, ColorChoice, OutputFormat};
use clap::Parser;
use context_files::{PrincipalContextFile, RequestContextFile, ResourceContextFile};
use iam_analyzer::error::{Error, Result};
use iam_analyzer::eval::{
    Decision, EvaluationEngine, EvaluationResult, NamedPolicy, OrganizationHierarchy, OuPolicySet,
    PolicySet, RequestContext, RequestContextBuilder,
};
use iam_analyzer::policy::{Effect, Policy, ServiceValidator, Severity, ValidationIssue};
use iam_analyzer::service::{ActionName, ServiceLoader};
use org_config::{HierarchyConfig, OrganizationConfig};
use std::fs;
use std::io::IsTerminal;
use std::path::Path;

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
/// Returns the evaluation decision (if an evaluation was performed).
/// Returns `None` if the command was something like `--generate-context-template`
/// that doesn't perform an evaluation.
pub fn run() -> Result<Option<Decision>> {
    let args = Args::parse();
    let verbosity = args.verbose;

    // Handle --completions
    if let Some(shell) = args.completions {
        Args::print_completions(shell);
        return Ok(None);
    }

    // Handle --generate-context-template
    if args.generate_context_template {
        Args::print_context_templates();
        return Ok(None);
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

    Ok(Some(result.decision))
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

        for (i, step) in result.reasoning.iter().enumerate() {
            print!("  [{}] {} ", i + 1, step.policy_type);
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

/// Loads and validates policy files.
struct PolicyLoader {
    verbosity: u8,
}

impl PolicyLoader {
    fn new(verbosity: u8) -> Self {
        Self { verbosity }
    }

    /// Load a policy from a JSON file, printing validation warnings.
    fn load(&self, path: &Path) -> Result<NamedPolicy> {
        self.load_with_validation(path, true)
    }

    /// Load a policy from a JSON file with configurable validation output.
    fn load_with_validation(&self, path: &Path, show_warnings: bool) -> Result<NamedPolicy> {
        let content = fs::read_to_string(path).map_err(|e| Error::FileRead {
            path: path.display().to_string(),
            source: e,
        })?;

        let policy: Policy = serde_json::from_str(&content)?;
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| path.display().to_string());

        verbose!(
            2,
            self.verbosity,
            "Parsed policy '{}' with {} statements",
            name,
            policy.statement.len()
        );

        // Validate the policy
        let issues = policy.validate();
        if !issues.is_empty() {
            for issue in &issues {
                if issue.severity == Severity::Error || show_warnings {
                    eprintln!("Policy '{}': {}", name, issue);
                }
            }
            if ValidationIssue::has_errors(&issues) {
                return Err(Error::Other(format!(
                    "Policy '{}' has validation errors",
                    name
                )));
            }
        }

        Ok(NamedPolicy::new(name, policy))
    }
}

impl OrganizationConfig {
    /// Load organization config from a YAML file.
    fn load(config_path: &str) -> Result<Self> {
        let content = fs::read_to_string(config_path).map_err(|e| Error::FileRead {
            path: config_path.to_string(),
            source: e,
        })?;

        serde_saphyr::from_str(&content).map_err(|e| {
            Error::Other(format!(
                "Failed to parse organization config '{}': {}",
                config_path, e
            ))
        })
    }

    /// Build the (SCP hierarchy, RCP hierarchy) this config describes - each
    /// is an Option since it may not be present. Policy paths are relative to
    /// the directory of `config_path`.
    fn build_hierarchies(
        &self,
        config_path: &str,
        loader: &PolicyLoader,
    ) -> Result<(Option<OrganizationHierarchy>, Option<OrganizationHierarchy>)> {
        let verbosity = loader.verbosity;
        let base_dir = Path::new(config_path).parent().unwrap_or(Path::new("."));

        let scp_hierarchy = match &self.scp_hierarchy {
            Some(config) => {
                verbose!(2, verbosity, "Loading SCP hierarchy from config");
                Some(config.build(base_dir, loader)?)
            }
            None => None,
        };

        let rcp_hierarchy = match &self.rcp_hierarchy {
            Some(config) => {
                verbose!(2, verbosity, "Loading RCP hierarchy from config");
                Some(config.build(base_dir, loader)?)
            }
            None => None,
        };

        Ok((scp_hierarchy, rcp_hierarchy))
    }
}

impl HierarchyConfig {
    /// Build the organization hierarchy this config describes.
    fn build(&self, base_dir: &Path, loader: &PolicyLoader) -> Result<OrganizationHierarchy> {
        let verbosity = loader.verbosity;
        let mut hierarchy = OrganizationHierarchy::default();

        // Load root policies
        for path in &self.root {
            let full_path = Self::resolve_path(path, base_dir);
            verbose!(2, verbosity, "Loading root policy: {}", full_path.display());
            hierarchy.root_policies.push(loader.load(&full_path)?);
        }

        // Load OU policies
        for ou in &self.ous {
            verbose!(2, verbosity, "Loading OU '{}' policies", ou.id);
            let mut ou_policies = Vec::new();
            for path in &ou.policies {
                let full_path = Self::resolve_path(path, base_dir);
                verbose!(3, verbosity, "  Loading: {}", full_path.display());
                ou_policies.push(loader.load(&full_path)?);
            }
            hierarchy.ou_policies.push(OuPolicySet {
                ou_id: ou.id.clone(),
                ou_name: ou.name.clone(),
                policies: ou_policies,
            });
        }

        // Load account policies
        for path in &self.account {
            let full_path = Self::resolve_path(path, base_dir);
            verbose!(
                2,
                verbosity,
                "Loading account policy: {}",
                full_path.display()
            );
            hierarchy.account_policies.push(loader.load(&full_path)?);
        }

        Ok(hierarchy)
    }

    /// Resolve a path relative to a base directory.
    fn resolve_path(path: &str, base_dir: &Path) -> std::path::PathBuf {
        let p = Path::new(path);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            base_dir.join(p)
        }
    }
}

/// A JSON context file that can be loaded and applied to a request context.
trait ContextFile: serde::de::DeserializeOwned {
    /// What the file describes, for error messages (e.g. "principal context").
    const KIND: &'static str;

    /// Load the context from a JSON file.
    fn load(path: &str) -> Result<Self> {
        let content = fs::read_to_string(path).map_err(|e| Error::FileRead {
            path: path.to_string(),
            source: e,
        })?;

        serde_json::from_str(&content)
            .map_err(|e| Error::Other(format!("Failed to parse {} '{}': {}", Self::KIND, path, e)))
    }

    /// Apply the context to a request context builder.
    fn apply(&self, builder: RequestContextBuilder) -> RequestContextBuilder;
}

impl ContextFile for PrincipalContextFile {
    const KIND: &'static str = "principal context";

    fn apply(&self, mut builder: RequestContextBuilder) -> RequestContextBuilder {
        if let Some(arn) = &self.arn {
            builder = builder.principal_arn(arn);
        }
        if let Some(account) = &self.account {
            builder = builder.principal_account(account);
        }
        if let Some(org_id) = &self.org_id {
            builder = builder.principal_org_id(org_id);
        }
        if let Some(paths) = &self.org_paths {
            builder = builder.principal_org_paths(paths.clone());
        }
        if let Some(userid) = &self.userid {
            builder = builder.principal_userid(userid);
        }
        if let Some(username) = &self.username {
            builder = builder.context_key("aws:username", username);
        }
        if let Some(principal_type) = &self.principal_type {
            builder = builder.context_key("aws:PrincipalType", principal_type);
        }
        if let Some(is_aws_service) = self.is_aws_service {
            builder = builder.principal_is_aws_service(is_aws_service);
        }
        if let Some(service_name) = &self.service_name {
            builder = builder.principal_service_name(service_name);
        }
        if let Some(service_names) = &self.service_names_list {
            builder = builder.principal_service_names_list(service_names.clone());
        }
        if let Some(is_mgmt) = self.is_management_account {
            builder = builder.management_account(is_mgmt);
        }
        if let Some(tags) = &self.tags {
            for (key, value) in tags {
                builder = builder.principal_tag(key, value);
            }
        }
        builder
    }
}

impl ContextFile for ResourceContextFile {
    const KIND: &'static str = "resource context";

    fn apply(&self, mut builder: RequestContextBuilder) -> RequestContextBuilder {
        if let Some(account) = &self.account {
            builder = builder.resource_account(account);
        }
        if let Some(org_id) = &self.org_id {
            builder = builder.resource_org_id(org_id);
        }
        if let Some(paths) = &self.org_paths {
            builder = builder.resource_org_paths(paths.clone());
        }
        if let Some(tags) = &self.tags {
            for (key, value) in tags {
                builder = builder.resource_tag(key, value);
            }
        }
        builder
    }
}

impl ContextFile for RequestContextFile {
    const KIND: &'static str = "request context";

    fn apply(&self, mut builder: RequestContextBuilder) -> RequestContextBuilder {
        // Apply network context
        if let Some(network) = &self.network {
            if let Some(ip) = &network.source_ip {
                builder = builder.source_ip(ip);
            }
            if let Some(vpc) = &network.source_vpc {
                builder = builder.source_vpc(vpc);
            }
            if let Some(vpc_arn) = &network.source_vpc_arn {
                builder = builder.source_vpc_arn(vpc_arn);
            }
            if let Some(vpce) = &network.source_vpce {
                builder = builder.source_vpce(vpce);
            }
            if let Some(ip) = &network.vpc_source_ip {
                builder = builder.vpc_source_ip(ip);
            }
            if let Some(account) = &network.vpce_account {
                builder = builder.vpce_account(account);
            }
            if let Some(org_id) = &network.vpce_org_id {
                builder = builder.vpce_org_id(org_id);
            }
            if let Some(paths) = &network.vpce_org_paths {
                builder = builder.vpce_org_paths(paths.clone());
            }
        }

        // Apply session context
        if let Some(session) = &self.session {
            if let Some(mfa) = session.mfa_present {
                builder = builder.mfa_present(mfa);
            }
            if let Some(age) = session.mfa_auth_age {
                builder = builder.mfa_auth_age(age as u64);
            }
            if let Some(time) = &session.token_issue_time {
                builder = builder.token_issue_time(time);
            }
            if let Some(identity) = &session.source_identity {
                builder = builder.source_identity(identity);
            }
            if let Some(provider) = &session.federated_provider {
                builder = builder.federated_provider(provider);
            }
            if let Some(assumed_root) = session.assumed_root {
                builder = builder.assumed_root(assumed_root);
            }
            if let Some(arn) = &session.chatbot_source_arn {
                builder = builder.chatbot_source_arn(arn);
            }
            if let Some(vpc) = &session.ec2_instance_source_vpc {
                builder = builder.ec2_instance_source_vpc(vpc);
            }
            if let Some(ip) = &session.ec2_instance_source_private_ipv4 {
                builder = builder.ec2_instance_source_private_ipv4(ip);
            }
        }

        // Apply request context
        if let Some(request) = &self.request {
            if let Some(region) = &request.region {
                builder = builder.requested_region(region);
            }
            if let Some(secure) = request.secure_transport {
                builder = builder.secure_transport(secure);
            }
            if let Some(via) = request.via_aws_service {
                builder = builder.via_aws_service(via);
            }
            if let Some(called_via) = &request.called_via {
                for service in called_via {
                    builder = builder.called_via(service);
                }
            }
            if let Some(arn) = &request.source_arn {
                builder = builder.source_arn(arn);
            }
            if let Some(account) = &request.source_account {
                builder = builder.source_account(account);
            }
            if let Some(org_id) = &request.source_org_id {
                builder = builder.source_org_id(org_id);
            }
            if let Some(paths) = &request.source_org_paths {
                builder = builder.source_org_paths(paths.clone());
            }
            if let Some(time) = &request.current_time {
                builder = builder.current_time(time);
            }
            if let Some(epoch) = request.epoch_time {
                builder = builder.epoch_time(epoch);
            }
            if let Some(referer) = &request.referer {
                builder = builder.referer(referer);
            }
            if let Some(ua) = &request.user_agent {
                builder = builder.user_agent(ua);
            }
            if let Some(is_mcp) = request.is_mcp_service_action {
                builder = builder.is_mcp_service_action(is_mcp);
            }
            if let Some(tags) = &request.tags {
                for (key, value) in tags {
                    builder = builder.request_tag(key, value);
                }
            }
            if let Some(tag_keys) = &request.tag_keys {
                builder = builder.explicit_tag_keys(tag_keys.clone());
            }
        }

        // Apply custom/service-specific condition keys
        if let Some(custom) = &self.custom {
            for (key, value) in custom {
                match value {
                    serde_json::Value::String(s) => {
                        builder = builder.context_key(key, s);
                    }
                    serde_json::Value::Bool(b) => {
                        builder = builder.context_key(key, b.to_string());
                    }
                    serde_json::Value::Number(n) => {
                        builder = builder.context_key(key, n.to_string());
                    }
                    serde_json::Value::Array(arr) => {
                        let strings: Vec<String> = arr
                            .iter()
                            .filter_map(|v| v.as_str().map(|s| s.to_string()))
                            .collect();
                        if !strings.is_empty() {
                            builder = builder.context_key_multi(key, strings);
                        }
                    }
                    _ => {} // Ignore null and object values
                }
            }
        }

        builder
    }
}

impl Args {
    /// Build the policy set from CLI arguments.
    fn build_policy_set(&self) -> Result<PolicySet> {
        let verbosity = self.verbose;
        let loader = PolicyLoader::new(verbosity);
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
                .push(loader.load(Path::new(path))?);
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

        let total = policies.identity_policies.len()
            + policies.resource_policies.len()
            + policies.permission_boundaries.len()
            + policies.session_policies.len()
            + policies.vpc_endpoint_policies.len();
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

#[cfg(test)]
mod tests {
    use super::*;
    use context_files::{RequestContext as ReqCtxSection, RequestContextFile as ReqCtxFile};
    use std::collections::HashMap;

    fn make_rcf_with_tag_keys(
        tag_keys: Option<Vec<String>>,
        tags: Option<HashMap<String, String>>,
    ) -> ReqCtxFile {
        ReqCtxFile {
            request: Some(ReqCtxSection {
                tag_keys,
                tags,
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn test_apply_request_context_tag_keys_populated() {
        // tag_keys from JSON are wired into aws:TagKeys on the eval context
        let rcf = make_rcf_with_tag_keys(
            Some(vec!["CostCenter".to_string(), "Project".to_string()]),
            None,
        );
        let builder = RequestContext::builder()
            .action("ec2:CreateTags")
            .resource("arn:aws:ec2:us-east-1:123456789012:instance/i-1234567890abcdef0");

        let built = rcf.apply(builder).build().unwrap();

        let mut keys = built
            .get_condition_value("aws:TagKeys")
            .expect("aws:TagKeys must be set when tag_keys is provided in JSON");
        keys.sort();
        assert_eq!(keys, vec!["CostCenter".to_string(), "Project".to_string()]);
    }

    #[test]
    fn test_apply_request_context_tag_keys_merged_with_tags() {
        // tag_keys in JSON must merge with keys auto-derived from the tags section
        let mut tags = HashMap::new();
        tags.insert("CostCenter".to_string(), "12345".to_string());

        let rcf = make_rcf_with_tag_keys(Some(vec!["Project".to_string()]), Some(tags));
        let builder = RequestContext::builder()
            .action("ec2:CreateTags")
            .resource("arn:aws:ec2:us-east-1:123456789012:instance/i-1234567890abcdef0");

        let built = rcf.apply(builder).build().unwrap();

        let mut keys = built
            .get_condition_value("aws:TagKeys")
            .expect("aws:TagKeys must include both derived and explicit keys");
        keys.sort();
        assert_eq!(keys, vec!["CostCenter".to_string(), "Project".to_string()]);
    }
}
