//! Unified outbound proxy configuration for CLI, stdio MCP, HTTP MCP, and REST modes.
//!
//! Precedence:
//! 1. Explicit CLI flags (`--proxy`, `--no-proxy`) override all proxy environment variables.
//!    When both a CLI flag and any matching proxy environment variable are set, a redacted
//!    warning is printed to `stderr` (never `stdout`, preserving MCP stdio JSON-RPC framing).
//! 2. `MCP_PROXY` (overrides standard proxy env vars).
//! 3. Standard env vars in order: `HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`, `SOCKS_PROXY`
//!    (all matched case-insensitively), plus `NO_PROXY` (case-insensitive).
//! 4. Optional `MCP_PROXY_INSECURE=1|true|yes` to skip TLS verification for MITM/corporate proxies.
//!
//! Supported proxy schemes: `http://`, `https://`, `socks5://`, `socks5h://`, `socks4://`,
//! `socks4a://` (with optional `user:pass@host:port` credentials). Credentials are always
//! redacted before logging or returning errors.

use std::collections::HashMap;
use std::sync::OnceLock;

use ureq::config::ConfigBuilder;
use ureq::tls::TlsConfig;
use ureq::typestate::AgentScope;
use ureq::{Agent, Proxy};

/// Canonical proxy environment variable names in precedence order (matched case-insensitively).
pub const PROXY_ENV_KEYS: &[&str] = &[
    "MCP_PROXY",
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "ALL_PROXY",
    "SOCKS_PROXY",
];

/// Canonical no-proxy environment variable name (matched case-insensitively).
pub const NO_PROXY_ENV_KEYS: &[&str] = &["NO_PROXY"];

/// Process-wide CLI proxy overrides (`--proxy`, `--no-proxy`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CliProxyOverrides {
    pub proxy: Option<String>,
    pub no_proxy: Option<String>,
}

static CLI_OVERRIDES: OnceLock<CliProxyOverrides> = OnceLock::new();

/// Register process-wide CLI proxy overrides (`--proxy` / `--no-proxy`).
///
/// If both a CLI flag and any corresponding proxy environment variable are set,
/// prints a redacted warning to `stderr` (never `stdout`). Safe to call once at startup.
pub fn set_cli_overrides(proxy: Option<&str>, no_proxy: Option<&str>) {
    let overrides = CliProxyOverrides {
        proxy: non_empty(proxy),
        no_proxy: non_empty(no_proxy),
    };
    let env: HashMap<String, String> = std::env::vars().collect();
    if let Some(warning) = detect_override_warning(&env, overrides.proxy.as_deref(), overrides.no_proxy.as_deref()) {
        eprintln!("{warning}");
    }
    let _ = CLI_OVERRIDES.set(overrides);
}

/// Returns the registered CLI proxy overrides, if any.
pub fn cli_overrides() -> CliProxyOverrides {
    CLI_OVERRIDES.get().cloned().unwrap_or_default()
}

fn non_empty(val: Option<&str>) -> Option<String> {
    val.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn is_truthy(env: &HashMap<String, String>, key: &str) -> bool {
    lookup_ci(env, key)
        .map(|(_, v)| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(false)
}

/// Case-insensitive lookup in an environment map. Prefers exact uppercase match,
/// then exact lowercase match, then any ASCII case-insensitive match.
fn lookup_ci<'a>(env: &'a HashMap<String, String>, canonical: &str) -> Option<(&'a str, String)> {
    if let Some((k, v)) = env.get_key_value(canonical)
        && let Some(trimmed) = non_empty(Some(v.as_str()))
    {
        return Some((k.as_str(), trimmed));
    }
    let lower = canonical.to_ascii_lowercase();
    if let Some((k, v)) = env.get_key_value(&lower)
        && let Some(trimmed) = non_empty(Some(v.as_str()))
    {
        return Some((k.as_str(), trimmed));
    }
    let mut matches: Vec<(&'a str, String)> = env
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case(canonical))
        .filter_map(|(k, v)| non_empty(Some(v.as_str())).map(|val| (k.as_str(), val)))
        .collect();
    matches.sort_by_key(|(k, _)| *k);
    matches.into_iter().next()
}

/// Collect all active environment variables matching any canonical key (case-insensitively).
fn active_env_vars<'a>(env: &'a HashMap<String, String>, canonical_keys: &[&str]) -> Vec<(&'a str, String)> {
    let mut found: Vec<(&'a str, String)> = Vec::new();
    for canonical in canonical_keys {
        let mut per_key: Vec<(&'a str, String)> = env
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(canonical))
            .filter_map(|(k, v)| non_empty(Some(v.as_str())).map(|val| (k.as_str(), val)))
            .collect();
        per_key.sort_by_key(|(k, _)| *k);
        found.extend(per_key);
    }
    found
}

/// Redact embedded `user:pass@` or `user@` credentials from a proxy URL.
pub fn redact_proxy_url(raw: &str) -> String {
    let trimmed = raw.trim();
    let (prefix, rest) = match trimmed.find("://") {
        Some(idx) => (&trimmed[..idx + 3], &trimmed[idx + 3..]),
        None => ("", trimmed),
    };
    let authority_end = rest
        .find(['/', '?', '#'])
        .unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let suffix = &rest[authority_end..];
    let Some(at_idx) = authority.rfind('@') else {
        return trimmed.to_string();
    };
    let userinfo = &authority[..at_idx];
    let hostport = &authority[at_idx + 1..];
    let redacted_userinfo = if userinfo.contains(':') {
        "***:***"
    } else {
        "***"
    };
    format!("{prefix}{redacted_userinfo}@{hostport}{suffix}")
}

/// Returns a human-readable redacted warning if CLI flags override one or more
/// active proxy environment variables, or `None` when there is no conflict.
pub fn detect_override_warning(
    env: &HashMap<String, String>,
    cli_proxy: Option<&str>,
    cli_no_proxy: Option<&str>,
) -> Option<String> {
    let mut warnings = Vec::new();

    if let Some(cli_val) = non_empty(cli_proxy) {
        let active = active_env_vars(env, PROXY_ENV_KEYS);
        if !active.is_empty() {
            let desc: Vec<String> = active
                .iter()
                .map(|(k, v)| format!("{k}={}", redact_proxy_url(v)))
                .collect();
            warnings.push(format!(
                "Warning: --proxy ({}) overrides proxy environment variable(s): {}",
                redact_proxy_url(&cli_val),
                desc.join(", ")
            ));
        }
    }

    if let Some(cli_val) = non_empty(cli_no_proxy) {
        let active = active_env_vars(env, NO_PROXY_ENV_KEYS);
        if !active.is_empty() {
            let desc: Vec<String> = active
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect();
            warnings.push(format!(
                "Warning: --no-proxy ({cli_val}) overrides environment variable(s): {}",
                desc.join(", ")
            ));
        }
    }

    if warnings.is_empty() {
        None
    } else {
        Some(warnings.join("\n"))
    }
}

/// Resolved proxy configuration for outbound HTTP requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyConfig {
    pub proxy_url: Option<String>,
    pub no_proxy: Option<String>,
    pub insecure_tls: bool,
    pub warnings: Vec<String>,
}

impl ProxyConfig {
    /// Load proxy configuration from process environment variables and registered CLI overrides.
    pub fn from_env() -> Self {
        let overrides = cli_overrides();
        let env: HashMap<String, String> = std::env::vars().collect();
        Self::from_map_and_cli(&env, overrides.proxy.as_deref(), overrides.no_proxy.as_deref())
    }

    /// Resolve proxy configuration from an explicit environment map and optional CLI flags.
    pub fn from_map_and_cli(
        env: &HashMap<String, String>,
        cli_proxy: Option<&str>,
        cli_no_proxy: Option<&str>,
    ) -> Self {
        let mut warnings = Vec::new();
        if let Some(warning) = detect_override_warning(env, cli_proxy, cli_no_proxy) {
            warnings.extend(warning.lines().map(str::to_string));
        }

        let proxy_url = non_empty(cli_proxy).or_else(|| {
            PROXY_ENV_KEYS
                .iter()
                .find_map(|key| lookup_ci(env, key).map(|(_, v)| v))
        });

        let no_proxy = non_empty(cli_no_proxy).or_else(|| {
            NO_PROXY_ENV_KEYS
                .iter()
                .find_map(|key| lookup_ci(env, key).map(|(_, v)| v))
        });

        let insecure_tls = is_truthy(env, "MCP_PROXY_INSECURE");

        Self {
            proxy_url,
            no_proxy,
            insecure_tls,
            warnings,
        }
    }

    /// Apply this proxy configuration to a `ureq` [`ConfigBuilder`].
    pub fn apply_to_builder(
        &self,
        mut builder: ConfigBuilder<AgentScope>,
    ) -> Result<ConfigBuilder<AgentScope>, String> {
        if let Some(ref raw_url) = self.proxy_url {
            let parsed = Proxy::new(raw_url).map_err(|e| {
                format!("Invalid proxy URL '{}': {e}", redact_proxy_url(raw_url))
            })?;
            let proxy = if let Some(ref no_proxy) = self.no_proxy {
                let mut pb = Proxy::builder(parsed.protocol())
                    .host(parsed.host())
                    .port(parsed.port())
                    .resolve_target(parsed.resolve_target());
                if let Some(user) = parsed.username() {
                    pb = pb.username(user);
                }
                if let Some(pass) = parsed.password() {
                    pb = pb.password(pass);
                }
                for entry in no_proxy
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    pb = pb.no_proxy(entry);
                }
                pb.build().map_err(|e| {
                    format!(
                        "Failed to build proxy '{}' with no-proxy rules: {e}",
                        redact_proxy_url(raw_url)
                    )
                })?
            } else {
                parsed
            };
            builder = builder.proxy(Some(proxy));
        } else {
            // Prevent ureq from independently reading env vars when no proxy is configured.
            builder = builder.proxy(None);
        }

        if self.insecure_tls {
            let tls = TlsConfig::builder().disable_verification(true).build();
            builder = builder.tls_config(tls);
        }

        Ok(builder)
    }

    /// Build a configured `ureq::Agent` using this proxy configuration.
    pub fn build_agent(&self) -> Result<Agent, String> {
        let builder = self.apply_to_builder(Agent::config_builder())?;
        Ok(builder.build().into())
    }
}

/// Apply the active process proxy configuration (CLI overrides + env vars) to a `ureq` [`ConfigBuilder`].
pub fn apply_proxy(
    builder: ConfigBuilder<AgentScope>,
) -> Result<ConfigBuilder<AgentScope>, String> {
    ProxyConfig::from_env().apply_to_builder(builder)
}

/// Build a `ureq::Agent` configured with the active process proxy settings.
pub fn build_agent() -> Result<Agent, String> {
    ProxyConfig::from_env().build_agent()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::thread;

    use super::*;

    fn env_map(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    #[test]
    fn redacts_credentials_in_proxy_urls() {
        assert_eq!(
            redact_proxy_url("http://alice:s3cr3t@proxy.internal:8080"),
            "http://***:***@proxy.internal:8080"
        );
        assert_eq!(
            redact_proxy_url("socks5h://user:p@ssword@127.0.0.1:1080/path"),
            "socks5h://***:***@127.0.0.1:1080/path"
        );
        assert_eq!(
            redact_proxy_url("http://tokenonly@proxy.internal:8080"),
            "http://***@proxy.internal:8080"
        );
        assert_eq!(
            redact_proxy_url("http://proxy.internal:8080/foo?bar=1"),
            "http://proxy.internal:8080/foo?bar=1"
        );
        assert_eq!(
            redact_proxy_url("127.0.0.1:3128"),
            "127.0.0.1:3128"
        );
    }

    #[test]
    fn cli_proxy_overrides_env_and_emits_redacted_warning() {
        let env = env_map(&[
            ("HTTPS_PROXY", "http://envuser:envpass@env.proxy:8080"),
            ("SOCKS_PROXY", "socks5h://127.0.0.1:1080"),
            ("NO_PROXY", "localhost,127.0.0.1"),
        ]);
        let cfg = ProxyConfig::from_map_and_cli(
            &env,
            Some("http://cliuser:clipass@cli.proxy:9090"),
            Some(".internal"),
        );
        assert_eq!(
            cfg.proxy_url.as_deref(),
            Some("http://cliuser:clipass@cli.proxy:9090")
        );
        assert_eq!(cfg.no_proxy.as_deref(), Some(".internal"));
        assert_eq!(cfg.warnings.len(), 2);

        let proxy_warn = &cfg.warnings[0];
        assert!(proxy_warn.contains("http://***:***@cli.proxy:9090"));
        assert!(proxy_warn.contains("HTTPS_PROXY=http://***:***@env.proxy:8080"));
        assert!(proxy_warn.contains("SOCKS_PROXY=socks5h://127.0.0.1:1080"));
        assert!(!proxy_warn.contains("clipass"));
        assert!(!proxy_warn.contains("envpass"));

        let no_proxy_warn = &cfg.warnings[1];
        assert!(no_proxy_warn.contains("--no-proxy (.internal)"));
        assert!(no_proxy_warn.contains("NO_PROXY=localhost,127.0.0.1"));
    }

    #[test]
    fn no_warning_when_only_one_source_is_set() {
        let empty = HashMap::new();
        let cli_only =
            ProxyConfig::from_map_and_cli(&empty, Some("http://127.0.0.1:8080"), Some("localhost"));
        assert!(cli_only.warnings.is_empty());

        let env = env_map(&[
            ("HTTP_PROXY", "http://127.0.0.1:8080"),
            ("no_proxy", "localhost"),
        ]);
        let env_only = ProxyConfig::from_map_and_cli(&env, None, None);
        assert_eq!(env_only.proxy_url.as_deref(), Some("http://127.0.0.1:8080"));
        assert_eq!(env_only.no_proxy.as_deref(), Some("localhost"));
        assert!(env_only.warnings.is_empty());

        let neither = ProxyConfig::from_map_and_cli(&empty, None, None);
        assert!(neither.proxy_url.is_none());
        assert!(neither.no_proxy.is_none());
        assert!(neither.warnings.is_empty());
    }

    #[test]
    fn reads_socks_proxy_and_case_insensitive_env_vars() {
        let mut env = env_map(&[
            ("socks_proxy", "socks5://127.0.0.1:1080"),
            ("No_Proxy", "localhost,.internal"),
        ]);
        let cfg = ProxyConfig::from_map_and_cli(&env, None, None);
        assert_eq!(cfg.proxy_url.as_deref(), Some("socks5://127.0.0.1:1080"));
        assert_eq!(cfg.no_proxy.as_deref(), Some("localhost,.internal"));
        assert!(cfg.build_agent().is_ok());

        env.insert("SOCKS_PROXY".into(), "socks5h://127.0.0.1:1081".into());
        let cfg = ProxyConfig::from_map_and_cli(&env, None, None);
        assert_eq!(cfg.proxy_url.as_deref(), Some("socks5h://127.0.0.1:1081"));

        env.insert("all_proxy".into(), "http://127.0.0.1:8001".into());
        let cfg = ProxyConfig::from_map_and_cli(&env, None, None);
        assert_eq!(cfg.proxy_url.as_deref(), Some("http://127.0.0.1:8001"));

        env.insert("Http_Proxy".into(), "http://127.0.0.1:8002".into());
        let cfg = ProxyConfig::from_map_and_cli(&env, None, None);
        assert_eq!(cfg.proxy_url.as_deref(), Some("http://127.0.0.1:8002"));

        env.insert("https_proxy".into(), "http://127.0.0.1:8003".into());
        let cfg = ProxyConfig::from_map_and_cli(&env, None, None);
        assert_eq!(cfg.proxy_url.as_deref(), Some("http://127.0.0.1:8003"));

        env.insert("mcp_proxy".into(), "http://127.0.0.1:8004".into());
        let cfg = ProxyConfig::from_map_and_cli(&env, None, None);
        assert_eq!(cfg.proxy_url.as_deref(), Some("http://127.0.0.1:8004"));
    }

    #[test]
    fn routes_request_through_local_tcp_http_proxy() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind local proxy");
        let addr = listener.local_addr().unwrap();

        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept proxy connection");
            let mut reader = BufReader::new(stream.try_clone().unwrap());

            // ureq v3 tunnels HTTP through CONNECT for HTTP proxies.
            let mut connect_line = String::new();
            reader.read_line(&mut connect_line).unwrap();
            loop {
                let mut header = String::new();
                reader.read_line(&mut header).unwrap();
                if header == "\r\n" || header.is_empty() {
                    break;
                }
            }
            stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .unwrap();
            stream.flush().unwrap();

            let mut request_line = String::new();
            reader.read_line(&mut request_line).unwrap();
            loop {
                let mut header = String::new();
                reader.read_line(&mut header).unwrap();
                if header == "\r\n" || header.is_empty() {
                    break;
                }
            }
            let body = "proxied-ok";
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).unwrap();
            stream.flush().unwrap();
            (connect_line, request_line)
        });

        let cfg = ProxyConfig {
            proxy_url: Some(format!("http://{addr}")),
            no_proxy: None,
            insecure_tls: false,
            warnings: Vec::new(),
        };
        let agent = cfg.build_agent().expect("build agent with local proxy");
        let mut resp = agent
            .get("http://example.test/hello")
            .call()
            .expect("request via local proxy");
        assert_eq!(resp.status().as_u16(), 200);
        let body = resp.body_mut().read_to_string().unwrap();
        assert_eq!(body, "proxied-ok");

        let (connect_line, request_line) = handle.join().unwrap();
        assert!(
            connect_line.starts_with("CONNECT example.test:80 HTTP/1.1"),
            "unexpected CONNECT line: {connect_line}"
        );
        assert!(
            request_line.starts_with("GET /hello HTTP/1.1"),
            "unexpected tunneled request line: {request_line}"
        );
    }
}
