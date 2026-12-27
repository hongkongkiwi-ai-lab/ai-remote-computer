//! Asks the configured approval endpoint whether one action may run.
//!
//! The request is a JSON `POST` describing the agent, device, capability and
//! what the action would do. Any `2xx` answer whose body says `allow` (in any
//! of the common shapes) approves; everything else, including a timeout or an
//! unreachable endpoint, refuses.

use std::time::Duration;

use arc_policy::{ApprovalConfig, ApprovalDecision, Capability};
use serde::Serialize;
use serde_json::Value;

/// Why an approval did not come through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// No endpoint is configured for a capability that needs one.
    NotConfigured,
    /// The endpoint answered "deny" or with an error status.
    Denied(String),
    /// The endpoint did not answer in time.
    Timeout,
    /// The endpoint could not be reached or its answer made no sense.
    Unusable(String),
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refusal::NotConfigured => {
                f.write_str("this action needs approval, but the policy has no [approval] url")
            }
            Refusal::Denied(detail) => {
                write!(f, "the approval endpoint denied the action: {detail}")
            }
            Refusal::Timeout => f.write_str("the approval endpoint did not answer in time"),
            Refusal::Unusable(detail) => {
                write!(f, "the approval endpoint could not decide: {detail}")
            }
        }
    }
}

/// What is being asked about, owned so it can cross to a blocking thread.
#[derive(Debug, Clone, Serialize)]
pub struct ApprovalQuestion {
    pub agent: String,
    pub device: String,
    pub capability: Capability,
    /// What the action would do, for a human to read.
    pub summary: String,
}

/// The body sent to the approval endpoint.
#[derive(Debug, Serialize)]
struct ApprovalBody {
    #[serde(flatten)]
    question: ApprovalQuestion,
    /// The tool or route that wants to run, e.g. `input`.
    action: String,
    /// The arguments of the call, for the reviewer.
    arguments: Value,
}

/// Runs one approval round trip; blocking, so call it on a blocking thread.
pub fn ask_blocking(
    config: &ApprovalConfig,
    question: ApprovalQuestion,
    action: &str,
    arguments: &Value,
) -> Result<(), Refusal> {
    let builder = arc_core::proxy::apply_proxy(
        ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(config.timeout_s)))
            // A redirect away from the configured reviewer is not followed.
            .max_redirects(0),
    )
    .map_err(|e| Refusal::Unusable(format!("approval proxy config failed: {e}")))?;
    let agent: ureq::Agent = builder.build().into();
    let body = ApprovalBody {
        question,
        action: action.to_string(),
        arguments: arguments.clone(),
    };
    let mut request = agent
        .post(&config.url)
        .header("Content-Type", "application/json");
    for (key, value) in &config.headers {
        request = request.header(key.as_str(), value.as_str());
    }
    // ureq reports every non-2xx status as an error that carries no body.
    let (status, text) = match request.send_json(&body) {
        Ok(mut response) => (
            response.status().as_u16(),
            response.body_mut().read_to_string().unwrap_or_default(),
        ),
        Err(ureq::Error::StatusCode(status)) => (status, String::new()),
        Err(ureq::Error::Timeout(_)) => return Err(Refusal::Timeout),
        Err(other) => return Err(Refusal::Unusable(other.to_string())),
    };
    let excerpt: String = text.chars().take(200).collect();
    if (300..400).contains(&status) {
        return Err(Refusal::Unusable(format!(
            "the endpoint answered with a redirect (HTTP {status}); redirects are not followed"
        )));
    }
    if !(200..300).contains(&status) {
        return Err(Refusal::Denied(format!("HTTP {status}: {excerpt}")));
    }
    let parsed: Option<Value> = serde_json::from_str(&text).ok();
    match parsed.as_ref().and_then(ApprovalDecision::parse) {
        Some(ApprovalDecision::Allow) => Ok(()),
        Some(ApprovalDecision::Deny) => Err(Refusal::Denied("the reviewer said no".into())),
        None => Err(Refusal::Unusable(format!(
            "the answer is not a JSON decision (expected e.g. {{\"decision\":\"allow\"}}): {excerpt}"
        ))),
    }
}
