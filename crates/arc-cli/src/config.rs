//! Configuration file: policy rules and HTTP tokens in one TOML file.
//!
//! ```toml
//! default = "allow"
//!
//! [agents.claude]
//! devices = ["office-*"]
//! deny = ["clipboard"]
//!
//! [[tokens]]
//! agent = "claude"
//! token = "at-least-16-random-characters"
//! ```
//!
//! Loaded from `--config FILE`, else `$ARC_CONFIG`, else `config.toml` in the
//! configuration directory when that file exists.

use std::path::{Path, PathBuf};

use arc_policy::Policy;
use arc_server::TokenEntry;

#[derive(Debug, Default)]
pub struct Config {
    pub policy: Policy,
    pub tokens: Vec<TokenEntry>,
    pub source: Option<PathBuf>,
}

impl Config {
    pub fn load(path: Option<&Path>) -> Result<Self, String> {
        let path = match path {
            Some(path) => path.to_path_buf(),
            None => match std::env::var_os("ARC_CONFIG").filter(|value| !value.is_empty()) {
                Some(path) => PathBuf::from(path),
                None => {
                    let candidate = arc_store::config_dir()
                        .map_err(|e| format!("configuration directory: {e}"))?
                        .join("config.toml");
                    if candidate.exists() {
                        candidate
                    } else {
                        return Ok(Self::default());
                    }
                }
            },
        };
        let text = std::fs::read_to_string(&path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        Self::parse(&text).map(|mut config| {
            config.source = Some(path);
            config
        })
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        let mut table: toml::Table =
            toml::from_str(text).map_err(|e| format!("configuration is not valid TOML: {e}"))?;
        let tokens: Vec<TokenEntry> = match table.remove("tokens") {
            Some(toml::Value::Array(items)) => items
                .into_iter()
                .map(|item| item.try_into().map_err(|e| format!("[[tokens]]: {e}")))
                .collect::<Result<_, _>>()?,
            Some(_) => return Err("`tokens` must be an array of tables ([[tokens]])".into()),
            None => Vec::new(),
        };
        arc_server::Tokens::from_entries(&tokens).map_err(|e| format!("configuration: {e}"))?;
        let policy: Policy = toml::Value::Table(table)
            .try_into()
            .map_err(|e| format!("policy: {e}"))?;
        policy.validate().map_err(|e| format!("policy: {e}"))?;
        Ok(Self {
            policy,
            tokens,
            source: None,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn parses_policy_and_tokens() {
        let config = Config::parse("[agents.bot]\ndevices = [\"lab\"]\n[[tokens]]\nagent = \"bot\"\ntoken = \"0123456789abcdef\"\n").unwrap();
        assert_eq!(config.tokens.len(), 1);
        assert_eq!(config.tokens[0].agent, "bot");
        assert!(
            config
                .policy
                .grants("bot", Some("lab"), arc_policy::Capability::Input)
        );
        assert!(
            !config
                .policy
                .grants("bot", Some("other"), arc_policy::Capability::Input)
        );
        assert!(Config::parse("tokens = 1\n").is_err());
        assert!(Config::parse("[agents.x]\nbogus = true\n").is_err());
        let short = Config::parse("[[tokens]]\nagent = \"bot\"\ntoken = \"short\"\n");
        assert!(short.unwrap_err().contains("too short"));
        let plain_http = Config::parse("[approval]\nurl = \"http://reviews.example.com/decide\"\n");
        assert!(plain_http.unwrap_err().contains("https"));
        let loopback = Config::parse("[approval]\nurl = \"http://127.0.0.1:9000/decide\"\n");
        assert!(loopback.is_ok());
    }
}
