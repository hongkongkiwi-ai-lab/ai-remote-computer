//! Per-agent authorization: which devices an agent may use and what it may do
//! with them.
//!
//! ```toml
//! default = "allow"            # unknown agents: allow or deny everything
//!
//! [agents.claude]
//! devices = ["office-*", "nas"] # absent or empty = every device
//! deny = ["input", "clipboard"] # capabilities the agent may not use
//! ```
//!
//! Agents unknown to the policy get `default`. An agent that is listed but has
//! an empty `devices` list and an empty `deny` list can use every device with
//! every capability.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    #[error("cannot read policy {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("policy file is not valid: {0}")]
    Parse(String),
}

/// What an agent wants to do.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    /// Open a session to a device.
    Connect,
    Screenshot,
    /// Send mouse and keyboard events.
    Input,
    Clipboard,
    /// Inspect displays.
    Displays,
    /// Close or reconnect sessions.
    Manage,
}

impl Capability {
    pub const ALL: [Capability; 6] = [
        Capability::Connect,
        Capability::Screenshot,
        Capability::Input,
        Capability::Clipboard,
        Capability::Displays,
        Capability::Manage,
    ];
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Decision {
    #[default]
    Allow,
    Deny,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    /// Decision for agents that are not listed.
    pub default: Decision,
    pub agents: BTreeMap<String, AgentRule>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AgentRule {
    /// Allowed device names, with `*` and `?` wildcards. `None` means every device.
    pub devices: Option<Vec<String>>,
    pub deny: Vec<Capability>,
}

/// Why a request was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Denial {
    pub agent: String,
    pub reason: String,
}

impl std::fmt::Display for Denial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "agent {:?} may not {}", self.agent, self.reason)
    }
}

/// What an agent is allowed to do, for reporting and for filtering device lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentAccess {
    pub devices: Option<Vec<String>>,
    pub denied: Vec<Capability>,
}

impl AgentAccess {
    pub fn may(&self, capability: Capability) -> bool {
        !self.denied.contains(&capability)
    }

    pub fn may_device(&self, device: &str) -> bool {
        self.devices
            .as_ref()
            .is_none_or(|patterns| patterns.iter().any(|p| glob_match(p, device)))
    }
}

impl Policy {
    pub fn from_toml(text: &str) -> Result<Self, PolicyError> {
        toml::from_str(text).map_err(|e| PolicyError::Parse(e.to_string()))
    }

    pub fn load(path: &std::path::Path) -> Result<Self, PolicyError> {
        let text = std::fs::read_to_string(path).map_err(|source| PolicyError::Io {
            path: path.display().to_string(),
            source,
        })?;
        let policy = Self::from_toml(&text)?;
        tracing::info!(path = %path.display(), agents = policy.agents.len(), "policy loaded");
        Ok(policy)
    }

    pub fn access(&self, agent: &str) -> AgentAccess {
        match self.agents.get(agent) {
            Some(rule) => AgentAccess {
                devices: rule.devices.clone().filter(|d| !d.is_empty()),
                denied: rule.deny.clone(),
            },
            None => match self.default {
                Decision::Allow => AgentAccess {
                    devices: None,
                    denied: Vec::new(),
                },
                Decision::Deny => AgentAccess {
                    devices: Some(Vec::new()),
                    denied: Capability::ALL.to_vec(),
                },
            },
        }
    }

    /// `true` when the policy grants the whole request.
    pub fn grants(&self, agent: &str, device: Option<&str>, capability: Capability) -> bool {
        self.check(agent, device, capability).is_ok()
    }

    pub fn check(
        &self,
        agent: &str,
        device: Option<&str>,
        capability: Capability,
    ) -> Result<(), Denial> {
        let access = self.access(agent);
        if !access.may(capability) {
            let name = capability_lower(capability);
            return Err(Denial {
                agent: agent.to_string(),
                reason: format!("use the {name} capability"),
            });
        }
        if let Some(device) = device.filter(|_| capability != Capability::Manage)
            && !access.may_device(device)
        {
            return Err(Denial {
                agent: agent.to_string(),
                reason: format!("access device {device:?}"),
            });
        }
        Ok(())
    }

    /// The subset of `devices` the agent may connect to, in the given order.
    pub fn visible_devices(&self, agent: &str, devices: &[String]) -> Vec<String> {
        let access = self.access(agent);
        if !access.may(Capability::Connect) {
            return Vec::new();
        }
        devices
            .iter()
            .filter(|d| access.may_device(d))
            .cloned()
            .collect()
    }
}

fn capability_lower(capability: Capability) -> &'static str {
    match capability {
        Capability::Connect => "connect",
        Capability::Screenshot => "screenshot",
        Capability::Input => "input",
        Capability::Clipboard => "clipboard",
        Capability::Displays => "displays",
        Capability::Manage => "manage",
    }
}

/// Shell-style matching where `*` spans any run of characters and `?` one.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let (p, t): (Vec<char>, Vec<char>) = (pattern.chars().collect(), text.chars().collect());
    // Iterative two-pointer glob with a single backtracking point per `*`.
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut star_t) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            star_t = ti;
            pi += 1;
        } else if let Some(at) = star {
            pi = at + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&c| c == '*')
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::err_expect)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
default = "deny"

[agents.claude]
devices = ["office-*", "nas"]
deny = ["clipboard"]

[agents.watcher]
devices = ["office-*"]
deny = ["input", "clipboard", "manage"]

[agents.empty]
devices = []
"#;

    #[test]
    fn parses_and_enforces_the_sample() {
        let policy = Policy::from_toml(SAMPLE).unwrap();
        assert!(policy.grants("claude", Some("office-pc"), Capability::Input));
        assert!(!policy.grants("claude", Some("office-pc"), Capability::Clipboard));
        assert!(!policy.grants("claude", Some("laptop"), Capability::Connect));
        assert!(policy.grants("claude", Some("nas"), Capability::Screenshot));
        assert!(!policy.grants("watcher", Some("office-pc"), Capability::Input));
        assert!(policy.grants("watcher", Some("office-pc"), Capability::Screenshot));
        assert!(policy.grants("watcher", None, Capability::Screenshot));
        assert!(!policy.grants("stranger", Some("nas"), Capability::Connect));
        assert!(policy.grants("empty", Some("anything"), Capability::Input));
        let denial = policy
            .check("claude", Some("laptop"), Capability::Connect)
            .unwrap_err();
        assert!(denial.to_string().contains("laptop"), "{denial}");
    }

    #[test]
    fn default_policy_allows_everything() {
        let policy = Policy::default();
        assert!(policy.grants("anyone", Some("any"), Capability::Manage));
        assert_eq!(
            policy.visible_devices("anyone", &["a".into(), "b".into()]),
            vec!["a", "b"]
        );
        assert!(Policy::from_toml("typo = 1").is_err());
        assert!(Policy::from_toml("[agents.x]\ndeny = [\"fly\"]").is_err());
    }

    #[test]
    fn glob_matches_wildcards() {
        assert!(glob_match("office-*", "office-pc"));
        assert!(glob_match("*", "anything"));
        assert!(glob_match("nas", "nas"));
        assert!(glob_match("h?st", "h.st"));
        assert!(glob_match("a*b*c", "a--b--c"));
        assert!(glob_match("h?st", "hist"));
        assert!(!glob_match("h?st", "hst"));
        assert!(!glob_match("h?st", "heist"));
        assert!(!glob_match("office-*", "home-pc"));
        assert!(!glob_match("nas", "nas2"));
    }
}
