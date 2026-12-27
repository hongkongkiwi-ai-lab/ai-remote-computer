//! A string that is redacted in `Debug`/`Display` and wiped on drop.

use std::borrow::Cow;
use std::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SecretString(String);

impl SecretString {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// The only way to read the secret; callers must not log or serialize the result.
    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<secret:{} bytes>", self.0.len())
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<secret>")
    }
}

impl JsonSchema for SecretString {
    fn schema_name() -> Cow<'static, str> {
        "SecretString".into()
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        <String>::json_schema(generator)
    }
}

/// Replaces credential values in URLs, headers, and key-value strings with `[REDACTED]`.
pub fn redact_secrets(input: &str) -> String {
    const REDACTED: &str = "[REDACTED]";
    const HEADER_PREFIXES: &[&str] = &["pveapitoken=", "bearer "];
    const QUERY_KEYS: &[&str] = &[
        "auth_token",
        "access_token",
        "api_token",
        "api_key",
        "apikey",
        "vncticket",
        "ticket",
        "password",
        "passwd",
        "secret",
        "token",
    ];

    let bytes = input.as_bytes();
    let lower = input.to_ascii_lowercase();
    let lbytes = lower.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;

    while i < bytes.len() {
        let mut matched_prefix = None;
        for prefix in HEADER_PREFIXES {
            if lower[i..].starts_with(prefix) && is_key_boundary(bytes, i) {
                matched_prefix = Some(*prefix);
                break;
            }
        }
        if let Some(prefix) = matched_prefix {
            let start = i + prefix.len();
            out.push_str(&input[i..start]);
            let end = scan_secret_end(bytes, start, prefix.ends_with(' '));
            if end > start {
                out.push_str(REDACTED);
                i = end;
            } else {
                i = start;
            }
            continue;
        }

        let mut matched_key = None;
        for key in QUERY_KEYS {
            if lower[i..].starts_with(key)
                && i + key.len() < bytes.len()
                && lbytes[i + key.len()] == b'='
                && is_key_boundary(bytes, i)
            {
                matched_key = Some(*key);
                break;
            }
        }
        if let Some(key) = matched_key {
            let val_start = i + key.len() + 1;
            out.push_str(&input[i..val_start]);
            let val_end = scan_secret_end(bytes, val_start, false);
            if val_end > val_start {
                out.push_str(REDACTED);
                i = val_end;
            } else {
                i = val_start;
            }
            continue;
        }

        let ch = input[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn is_key_boundary(bytes: &[u8], pos: usize) -> bool {
    if pos == 0 {
        return true;
    }
    let prev = bytes[pos - 1];
    !prev.is_ascii_alphanumeric() && prev != b'_'
}

fn scan_secret_end(bytes: &[u8], start: usize, stop_at_comma: bool) -> usize {
    let mut end = start;
    while end < bytes.len() {
        let b = bytes[end];
        if b.is_ascii_whitespace()
            || matches!(
                b,
                b'&' | b'#' | b'"' | b'\'' | b')' | b'>' | b';' | b'}' | b']'
            )
            || (stop_at_comma && b == b',')
        {
            break;
        }
        end += 1;
    }
    end
}

#[cfg(test)]
mod tests {
    use super::redact_secrets;

    #[test]
    fn redacts_tokens_tickets_and_headers() {
        let raw = "wss://host/tunnel?token=secret123&GUAC_ID=1&ticket=PVE:abc%3D%3D#frag";
        assert_eq!(
            redact_secrets(raw),
            "wss://host/tunnel?token=[REDACTED]&GUAC_ID=1&ticket=[REDACTED]#frag"
        );
        assert_eq!(
            redact_secrets("Authorization: Bearer super-secret-token"),
            "Authorization: Bearer [REDACTED]"
        );
        assert_eq!(
            redact_secrets("Authorization: PVEAPIToken=root@pam!id=uuid-val"),
            "Authorization: PVEAPIToken=[REDACTED]"
        );
        assert_eq!(
            redact_secrets("failed with auth_token=abc&password=pw!"),
            "failed with auth_token=[REDACTED]&password=[REDACTED]"
        );
        assert_eq!(
            redact_secrets("plain error without secrets"),
            "plain error without secrets"
        );
        assert_eq!(redact_secrets("max_token_count=100"), "max_token_count=100");
    }
}
