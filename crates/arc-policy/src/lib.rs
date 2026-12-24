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
    /// Run commands on the device over its SSH companion.
    Terminal,
    /// Copy files to and from the device over SSH.
    FileTransfer,
}

impl Capability {
    pub const ALL: [Capability; 8] = [
        Capability::Connect,
        Capability::Screenshot,
        Capability::Input,
        Capability::Clipboard,
        Capability::Displays,
        Capability::Manage,
        Capability::Terminal,
        Capability::FileTransfer,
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
    /// Capabilities that need a human approval (a call to `approval.url`)
    /// before they run, for agents without their own list.
    pub require_approval: Vec<Capability>,
    /// The approval endpoint. Without it, a required approval is refused.
    pub approval: Option<ApprovalConfig>,
}

/// An HTTP endpoint that decides whether a destructive action may run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ApprovalConfig {
    pub url: String,
    /// Seconds to wait for the answer; a timeout is a refusal.
    pub timeout_s: u64,
    /// Extra request headers, e.g. an authorization token.
    pub headers: BTreeMap<String, String>,
}

impl Default for ApprovalConfig {
    fn default() -> Self {
        Self {
            url: String::new(),
            timeout_s: 30,
            headers: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AgentRule {
    /// Allowed device names, with `*` and `?` wildcards. `None` means every device.
    pub devices: Option<Vec<String>>,
    pub deny: Vec<Capability>,
    /// Capabilities that need a human approval before they run; replaces the
    /// policy-wide `require_approval` list for this agent.
    pub require_approval: Vec<Capability>,
    /// Shell command patterns refused by `terminal` (globs over the whole command line).
    pub terminal_deny: Vec<String>,
    /// When non-empty, `terminal` commands must match one of these globs.
    pub terminal_allow: Vec<String>,
    /// Remote file path patterns refused by `file_transfer` (globs over the remote path).
    pub file_deny: Vec<String>,
    /// When non-empty, remote file paths must match one of these globs.
    pub file_allow: Vec<String>,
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
    /// Capabilities that wait for `Policy::approve` before running.
    pub approval: Vec<Capability>,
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
        let policy: Policy = toml::from_str(text).map_err(|e| PolicyError::Parse(e.to_string()))?;
        policy.validate()?;
        Ok(policy)
    }

    /// Checks what deserialisation cannot: the approval endpoint.
    pub fn validate(&self) -> Result<(), PolicyError> {
        if let Some(approval) = &self.approval {
            if !approval_url_is_allowed(&approval.url) {
                return Err(PolicyError::Parse(
                    "[approval] url must be https, or http on a loopback address, and carry no user information"
                        .into(),
                ));
            }
            if approval.timeout_s == 0 || approval.timeout_s > 600 {
                return Err(PolicyError::Parse(
                    "[approval] timeout_s must be between 1 and 600".into(),
                ));
            }
        }
        Ok(())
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
                approval: rule.require_approval.clone(),
            },
            None => match self.default {
                Decision::Allow => AgentAccess {
                    devices: None,
                    denied: Vec::new(),
                    approval: self.require_approval.clone(),
                },
                Decision::Deny => AgentAccess {
                    devices: Some(Vec::new()),
                    denied: Capability::ALL.to_vec(),
                    approval: Vec::new(),
                },
            },
        }
    }

    /// `true` when the policy grants the whole request.
    pub fn grants(&self, agent: &str, device: Option<&str>, capability: Capability) -> bool {
        self.check(agent, device, capability).is_ok()
    }

    /// Checks a terminal command against the agent's allow/deny globs. Does not
    /// repeat the capability and device checks: callers use [`Policy::check`] for those.
    pub fn check_terminal(&self, agent: &str, command: &str) -> std::result::Result<(), Denial> {
        let Some(rule) = self.agents.get(agent) else {
            return Ok(());
        };
        if rule
            .terminal_deny
            .iter()
            .any(|pattern| glob_match(pattern, command))
        {
            return Err(Denial {
                agent: agent.to_string(),
                reason: format!("run a command matching {:?}", command),
            });
        }
        if !rule.terminal_allow.is_empty()
            && !rule
                .terminal_allow
                .iter()
                .any(|pattern| glob_match(pattern, command))
        {
            return Err(Denial {
                agent: agent.to_string(),
                reason: format!(
                    "run a command outside the terminal allow list: {:?}",
                    command
                ),
            });
        }
        Ok(())
    }

    /// Checks a remote file path against the agent's allow/deny globs. Does not
    /// repeat the capability and device checks: callers use [`Policy::check`] for those.
    pub fn check_file(&self, agent: &str, path: &str) -> std::result::Result<(), Denial> {
        let Some(rule) = self.agents.get(agent) else {
            return Ok(());
        };
        if rule
            .file_deny
            .iter()
            .any(|pattern| glob_match(pattern, path))
        {
            return Err(Denial {
                agent: agent.to_string(),
                reason: format!("transfer a file at {path:?}"),
            });
        }
        if !rule.file_allow.is_empty()
            && !rule
                .file_allow
                .iter()
                .any(|pattern| glob_match(pattern, path))
        {
            return Err(Denial {
                agent: agent.to_string(),
                reason: format!("transfer a file outside the file allow list: {path:?}"),
            });
        }
        Ok(())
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

/// `https://` anywhere, or `http://` when the host is `localhost` or a loopback
/// address. Approval requests carry the arguments of the action, so plain HTTP
/// is only for a reviewer on the same machine.
fn approval_url_is_allowed(url: &str) -> bool {
    let Some((scheme, rest)) = url.split_once("://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.contains('@') {
        return false;
    }
    let host = match authority.strip_prefix('[') {
        Some(bracketed) => bracketed.split(']').next().unwrap_or_default(),
        None => authority.split(':').next().unwrap_or_default(),
    };
    let loopback = host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|address| address.is_loopback());
    match scheme {
        "https" => !host.is_empty(),
        "http" => loopback,
        _ => false,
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
        Capability::Terminal => "terminal",
        Capability::FileTransfer => "file transfer",
    }
}

/// What an approval endpoint is asked about one action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRequest<'a> {
    pub agent: &'a str,
    pub device: &'a str,
    pub capability: Capability,
    /// What the action would do, for a human to read.
    pub summary: &'a str,
}

/// An approval endpoint's answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ApprovalDecision {
    Allow,
    Deny,
}

impl ApprovalDecision {
    /// Reads the JSON body of an approval response: `{"decision": "allow"}`,
    /// `{"approve": true}` and `{"allow": true}` are all accepted. When the
    /// body says both yes and no, the no wins.
    pub fn parse(body: &serde_json::Value) -> Option<Self> {
        let flag = |key: &str| body.get(key).and_then(serde_json::Value::as_bool);
        let fields = ["approve", "allow", "approved"];
        let decision = body
            .get("decision")
            .and_then(serde_json::Value::as_str)
            .map(|decision| match decision.to_ascii_lowercase().as_str() {
                "allow" | "approve" | "approved" | "yes" => Some(ApprovalDecision::Allow),
                "deny" | "reject" | "denied" | "no" => Some(ApprovalDecision::Deny),
                _ => None,
            })
            .unwrap_or_default();
        let yes = fields.iter().any(|key| flag(key) == Some(true));
        let no = fields.iter().any(|key| flag(key) == Some(false));
        if no || decision == Some(ApprovalDecision::Deny) {
            return Some(ApprovalDecision::Deny);
        }
        if yes || decision == Some(ApprovalDecision::Allow) {
            return Some(ApprovalDecision::Allow);
        }
        None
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

    #[test]
    fn terminal_and_file_rules_match_globs() {
        let policy = Policy::from_toml(
            r#"
[agents.guarded]
terminal_deny = ["rm *", "shutdown*"]
terminal_allow = ["systemctl status *", "ls *", "uptime"]
file_deny = ["/etc/*", "*.env"]
file_allow = ["/srv/*", "/tmp/*"]

[agents.readonly]
terminal_allow = ["uptime"]
"#,
        )
        .unwrap();
        assert!(policy.check_terminal("guarded", "uptime").is_ok());
        assert!(policy.check_terminal("guarded", "ls -la /tmp").is_ok());
        assert!(policy.check_terminal("guarded", "rm -rf /").is_err());
        assert!(policy.check_terminal("guarded", "echo hi").is_err());
        assert!(policy.check_file("guarded", "/srv/app.conf").is_ok());
        assert!(policy.check_file("guarded", "/etc/passwd").is_err());
        assert!(policy.check_file("guarded", "/srv/secret.env").is_err());
        assert!(policy.check_file("guarded", "/home/x").is_err());
        // Agents without rules pass.
        assert!(policy.check_terminal("other", "rm -rf /").is_ok());
        assert!(policy.check_file("other", "/etc/passwd").is_ok());
        assert!(Policy::from_toml("[agents.x]\nttypo = []").is_err());
    }

    #[test]
    fn approvals_come_from_the_agent_or_the_policy_default() {
        let policy = Policy::from_toml(
            r#"
require_approval = ["input", "terminal"]
default = "allow"

[approval]
url = "https://approvals.example/decide"
timeout_s = 5

[approval.headers]
Authorization = "Bearer x"

[agents.bold]
require_approval = []

[agents.cautious]
require_approval = ["input", "clipboard", "file_transfer"]
"#,
        )
        .unwrap();
        let approval = policy.approval.as_ref().expect("approval endpoint");
        assert_eq!(approval.timeout_s, 5);
        assert_eq!(approval.headers["Authorization"], "Bearer x");
        assert_eq!(
            policy.access("someone").approval,
            [Capability::Input, Capability::Terminal]
        );
        assert!(policy.access("bold").approval.is_empty());
        assert_eq!(
            policy.access("cautious").approval,
            [
                Capability::Input,
                Capability::Clipboard,
                Capability::FileTransfer
            ]
        );
        assert!(
            Policy::from_toml("[approval]\ntimeout_s = 3\n").is_err(),
            "the endpoint needs a url"
        );
        assert!(Policy::from_toml("[approval]\nurl = \"https://x\"\nbogus = 1\n").is_err());
    }

    #[test]
    fn approval_urls_need_https_unless_loopback() {
        for allowed in [
            "https://reviews.example.com/decide",
            "http://127.0.0.1:9000/decide",
            "http://localhost:9000/decide",
            "http://[::1]:9000/decide",
        ] {
            assert!(
                Policy::from_toml(&format!("[approval]\nurl = \"{allowed}\"\n")).is_ok(),
                "{allowed}"
            );
        }
        for refused in [
            "http://reviews.example.com/decide",
            "ftp://127.0.0.1/decide",
            "https://user:pass@reviews.example.com/decide",
            "reviews.example.com/decide",
        ] {
            assert!(
                Policy::from_toml(&format!("[approval]\nurl = \"{refused}\"\n")).is_err(),
                "{refused}"
            );
        }
    }

    #[test]
    fn approval_decisions_parse_common_shapes() {
        use serde_json::json;
        assert_eq!(
            ApprovalDecision::parse(&json!({"decision": "allow"})),
            Some(ApprovalDecision::Allow)
        );
        assert_eq!(
            ApprovalDecision::parse(&json!({"decision": "Deny"})),
            Some(ApprovalDecision::Deny)
        );
        assert_eq!(
            ApprovalDecision::parse(&json!({"approve": true})),
            Some(ApprovalDecision::Allow)
        );
        assert_eq!(
            ApprovalDecision::parse(&json!({"allow": false})),
            Some(ApprovalDecision::Deny)
        );
        assert_eq!(
            ApprovalDecision::parse(&json!({"approved": true})),
            Some(ApprovalDecision::Allow)
        );
        // When the answer says both, the no wins.
        assert_eq!(
            ApprovalDecision::parse(&json!({"decision": "deny", "approve": true})),
            Some(ApprovalDecision::Deny)
        );
        assert_eq!(ApprovalDecision::parse(&json!({"error": "who?"})), None);
        assert_eq!(ApprovalDecision::parse(&json!("allow")), None);
    }
}
