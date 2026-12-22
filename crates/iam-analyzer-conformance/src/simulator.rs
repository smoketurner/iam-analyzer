//! The IAM policy simulator, as the source of answers.

use aws_sdk_iam::Client;
use aws_sdk_iam::error::{DisplayErrorContext, ProvideErrorMetadata, SdkError};
use aws_sdk_iam::types::{
    ContextEntry as SdkContextEntry, ContextKeyTypeEnum, OrderedOrganizationPolicyType,
    PolicyEvaluationDecisionType,
};

use crate::{Answer, Error, SimulatedDecision, Simulation};

/// Asks IAM's `SimulateCustomPolicy`.
///
/// "The simulation does not perform the API operations; it only checks the
/// authorization", and "You can simulate resources that don't exist in your
/// account."
/// <https://docs.aws.amazon.com/IAM/latest/APIReference/API_SimulateCustomPolicy.html>
#[derive(Debug, Clone)]
pub struct Simulator {
    client: Client,
    account: Option<String>,
}

impl Simulator {
    /// The account the suites put the caller in.
    pub const PLACEHOLDER_ACCOUNT: &str = "111122223333";

    /// A simulator that uses `client`. With `account`, that account ID is sent
    /// in place of [`Self::PLACEHOLDER_ACCOUNT`] and never recorded.
    pub fn new(client: Client, account: Option<String>) -> Self {
        Self { client, account }
    }

    /// Ask AWS. An error means there is no answer, for example because the
    /// credentials do not allow the call; it must not be recorded.
    pub async fn ask(&self, simulation: &Simulation) -> Result<Answer, Error> {
        let simulation = self.with_account(simulation)?;
        let mut call = self
            .client
            .simulate_custom_policy()
            .action_names(&simulation.action)
            .resource_arns(&simulation.resource)
            .caller_arn(&simulation.caller)
            .set_policy_input_list(Some(
                simulation.identity.iter().map(|p| p.to_string()).collect(),
            ))
            .set_resource_policy(simulation.resource_policy.as_ref().map(|p| p.to_string()))
            .set_resource_owner(
                simulation
                    .resource_owner
                    .as_ref()
                    .map(|account| format!("arn:aws:iam::{account}:root")),
            );
        if let Some(boundary) = &simulation.boundary {
            call = call.permissions_boundary_policy_input_list(boundary.to_string());
        }
        for level in &simulation.scps {
            let scps = level.iter().map(|p| p.to_string()).collect();
            call = call.ordered_organization_policy_input_list(
                OrderedOrganizationPolicyType::builder()
                    .set_service_control_policy_input_list(Some(scps))
                    .build(),
            );
        }
        for entry in &simulation.context {
            call = call.context_entries(
                SdkContextEntry::builder()
                    .context_key_name(&entry.key)
                    .context_key_type(ContextKeyTypeEnum::from(entry.kind.as_str()))
                    .set_context_key_values(Some(entry.values.clone()))
                    .build(),
            );
        }

        let output = match call.send().await {
            Ok(output) => output,
            Err(SdkError::ServiceError(e))
                if e.err().is_invalid_input_exception()
                    || e.err().is_policy_evaluation_exception() =>
            {
                return Ok(Answer::Rejected {
                    code: e.err().code().unwrap_or_default().to_string(),
                    message: self.without_account(e.err().message().unwrap_or_default()),
                });
            }
            Err(e) => return Err(Error::Aws(DisplayErrorContext(e).to_string())),
        };
        // One action was asked about one resource, so there is one result.
        let [result] = output.evaluation_results() else {
            return Err(Error::Aws(format!(
                "expected 1 result, got {}",
                output.evaluation_results().len()
            )));
        };
        let decision = match result.eval_decision() {
            PolicyEvaluationDecisionType::Allowed => SimulatedDecision::Allowed,
            PolicyEvaluationDecisionType::ExplicitDeny => SimulatedDecision::ExplicitDeny,
            PolicyEvaluationDecisionType::ImplicitDeny => SimulatedDecision::ImplicitDeny,
            other => return Err(Error::Aws(format!("unknown decision '{}'", other.as_str()))),
        };
        let mut missing_context = result.missing_context_values().to_vec();
        missing_context.sort();
        Ok(Answer::Decided {
            decision,
            missing_context,
        })
    }

    fn with_account(&self, simulation: &Simulation) -> Result<Simulation, Error> {
        let Some(account) = &self.account else {
            return Ok(simulation.clone());
        };
        serde_json::to_string(simulation)
            .map(|json| json.replace(Self::PLACEHOLDER_ACCOUNT, account))
            .and_then(|json| serde_json::from_str(&json))
            .map_err(|e| Error::Aws(e.to_string()))
    }

    fn without_account(&self, text: &str) -> String {
        match &self.account {
            Some(account) => text.replace(account, Self::PLACEHOLDER_ACCOUNT),
            None => text.to_string(),
        }
    }
}
