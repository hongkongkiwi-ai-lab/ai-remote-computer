//! Bearer tokens mapping HTTP requests to agents.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::Agent;

/// One `token = agent` pair from the configuration file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TokenEntry {
    pub agent: String,
    pub token: String,
}

/// Known bearer tokens. Tokens are compared in constant time per lookup pair.
///
/// With no tokens configured the HTTP router accepts loopback requests as the
/// agent `anonymous`; the CLI only allows that configuration on loopback.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Tokens {
    tokens: BTreeMap<String, String>,
}

/// Shortest accepted bearer token.
pub const MIN_TOKEN_LEN: usize = 16;

impl Tokens {
    /// Builds the table from configuration entries; every token must be at
    /// least `MIN_TOKEN_LEN` characters long, wherever it comes from.
    pub fn from_entries(entries: &[TokenEntry]) -> Result<Self, String> {
        for entry in entries {
            if entry.agent.trim().is_empty() {
                return Err("[[tokens]]: agent must not be empty".to_string());
            }
            if entry.token.len() < MIN_TOKEN_LEN {
                return Err(format!(
                    "[[tokens]]: token for {:?} is too short; use at least {MIN_TOKEN_LEN} characters",
                    entry.agent
                ));
            }
        }
        Ok(Self {
            tokens: entries
                .iter()
                .map(|entry| (entry.token.clone(), entry.agent.clone()))
                .collect(),
        })
    }

    /// Parses `agent=token` pairs given on the command line.
    pub fn from_pairs(pairs: &[String]) -> Result<Self, String> {
        let entries: Vec<TokenEntry> = pairs
            .iter()
            .map(|pair| match pair.split_once('=') {
                // The value may be a secret, so no message repeats it.
                Some((agent, _token)) if agent.trim().is_empty() => {
                    Err("a token has no agent name before `=`".to_string())
                }
                Some((agent, token)) if token.len() < MIN_TOKEN_LEN => Err(format!(
                    "token for {agent:?} is too short; use at least {MIN_TOKEN_LEN} characters"
                )),
                Some((agent, token)) => Ok(TokenEntry {
                    agent: agent.trim().to_string(),
                    token: token.to_string(),
                }),
                None => Err("a token is not written as agent=secret".to_string()),
            })
            .collect::<Result<_, _>>()?;
        Self::from_entries(&entries)
    }

    /// Adds the entries of `other`, which win on conflicts.
    pub fn extend(&mut self, other: Tokens) {
        self.tokens.extend(other.tokens);
    }

    /// Distinct agent names, sorted.
    pub fn agents(&self) -> Vec<String> {
        self.tokens
            .values()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    pub fn is_empty(&self) -> bool {
        self.tokens.is_empty()
    }

    /// The agent presenting `Authorization: Bearer <token>`.
    pub fn authenticate(&self, header: Option<&str>) -> Option<Agent> {
        let secret = header?
            .strip_prefix("Bearer ")
            .or_else(|| header?.strip_prefix("bearer "))?
            .trim();
        let mut found = None;
        for (token, agent) in &self.tokens {
            // Always compare every token so timing does not reveal a prefix match.
            if constant_time_eq(token.as_bytes(), secret.as_bytes()) {
                found = Some(Agent::new(agent.clone()));
            }
        }
        found
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |diff, (x, y)| diff | (x ^ y)) == 0
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn tokens_map_to_agents_and_reject_short_or_malformed_secrets() {
        let tokens = Tokens::from_pairs(&[
            "alice=0123456789abcdef".to_string(),
            "bob=zzzzzzzzzzzzzzzz".to_string(),
        ])
        .unwrap();
        assert_eq!(
            tokens.authenticate(Some("Bearer 0123456789abcdef")),
            Some(Agent::new("alice"))
        );
        assert_eq!(
            tokens.authenticate(Some("Bearer zzzzzzzzzzzzzzzz")),
            Some(Agent::new("bob"))
        );
        assert_eq!(tokens.authenticate(Some("Bearer nope")), None);
        assert_eq!(tokens.authenticate(Some("Basic abc")), None);
        assert_eq!(tokens.authenticate(None), None);
        assert_eq!(tokens.agents(), ["alice", "bob"]);
        assert!(Tokens::from_pairs(&["alice=short".to_string()]).is_err());
        assert!(Tokens::from_pairs(&["no-separator".to_string()]).is_err());
    }
}
