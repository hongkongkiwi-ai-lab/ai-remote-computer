//! WinRM (WS-Man over HTTP/HTTPS SOAP) remote shell backend.
//!
//! Implements clean-room WS-Management envelope builders and XML response parsers for
//! `Shell` Create, `Command`, `Receive`, and `Delete` operations (RFC / MS-WSMV),
//! executing commands over Basic authentication (intended for HTTPS / port 5986).

pub mod backend;
pub use backend::{WinrmBackend, WinrmFactory};

use arc_core::error::{Error, Result};
use base64::Engine;
use serde::{Deserialize, Serialize};

/// Output returned by a completed WinRM command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WinrmOutput {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
}

/// Connection settings for a WinRM endpoint.
#[derive(Debug, Clone)]
pub struct WinrmConfig {
    /// Full endpoint URL, e.g. `https://win-host:5986/wsman`.
    pub endpoint: String,
    pub username: String,
    pub password: String,
    pub timeout_secs: u64,
}

impl WinrmConfig {
    pub fn from_host(
        host: &str,
        port: Option<u16>,
        use_tls: bool,
        username: String,
        password: String,
    ) -> Self {
        let scheme = if use_tls { "https" } else { "http" };
        let port = port.unwrap_or(if use_tls { 5986 } else { 5985 });
        Self {
            endpoint: format!("{scheme}://{host}:{port}/wsman"),
            username,
            password,
            timeout_secs: 60,
        }
    }

    pub fn auth_header(&self) -> String {
        let raw = format!("{}:{}", self.username, self.password);
        format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(raw)
        )
    }
}

/// Escapes text for safe inclusion inside XML element bodies and attributes.
pub fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

/// Unescapes standard XML entities inside extracted text nodes.
pub fn xml_unescape(input: &str) -> String {
    input
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// Builds a WS-Man `Create` envelope to open a `cmd` shell.
pub fn build_create_shell(endpoint: &str, message_id: &str) -> String {
    let to = xml_escape(endpoint);
    let mid = xml_escape(message_id);
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
 xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
 xmlns:wsman="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"
 xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">
 <env:Header>
  <wsa:To>{to}</wsa:To>
  <wsa:ResourceURI>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd</wsa:ResourceURI>
  <wsa:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/Create</wsa:Action>
  <wsa:MessageID>uuid:{mid}</wsa:MessageID>
  <wsa:ReplyTo><wsa:Address>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</wsa:Address></wsa:ReplyTo>
  <wsman:OperationTimeout>PT60S</wsman:OperationTimeout>
 </env:Header>
 <env:Body>
  <rsp:Shell><rsp:InputStreams>stdin</rsp:InputStreams><rsp:OutputStreams>stdout stderr</rsp:OutputStreams></rsp:Shell>
 </env:Body>
</env:Envelope>"#
    )
}

/// Builds a WS-Man `Command` envelope executing `command` inside `shell_id`.
pub fn build_command(endpoint: &str, message_id: &str, shell_id: &str, command: &str) -> String {
    let to = xml_escape(endpoint);
    let mid = xml_escape(message_id);
    let sid = xml_escape(shell_id);
    let cmd = xml_escape(command);
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
 xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
 xmlns:wsman="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"
 xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">
 <env:Header>
  <wsa:To>{to}</wsa:To>
  <wsa:ResourceURI>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd</wsa:ResourceURI>
  <wsa:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Command</wsa:Action>
  <wsa:MessageID>uuid:{mid}</wsa:MessageID>
  <wsman:SelectorSet><wsman:Selector Name="ShellId">{sid}</wsman:Selector></wsman:SelectorSet>
  <wsman:OperationTimeout>PT60S</wsman:OperationTimeout>
 </env:Header>
 <env:Body>
  <rsp:CommandLine><rsp:Command>{cmd}</rsp:Command></rsp:CommandLine>
 </env:Body>
</env:Envelope>"#
    )
}

/// Builds a WS-Man `Receive` envelope to collect stdout/stderr and exit code.
pub fn build_receive(endpoint: &str, message_id: &str, shell_id: &str, command_id: &str) -> String {
    let to = xml_escape(endpoint);
    let mid = xml_escape(message_id);
    let sid = xml_escape(shell_id);
    let cid = xml_escape(command_id);
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
 xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
 xmlns:wsman="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"
 xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">
 <env:Header>
  <wsa:To>{to}</wsa:To>
  <wsa:ResourceURI>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd</wsa:ResourceURI>
  <wsa:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Receive</wsa:Action>
  <wsa:MessageID>uuid:{mid}</wsa:MessageID>
  <wsman:SelectorSet><wsman:Selector Name="ShellId">{sid}</wsman:Selector></wsman:SelectorSet>
  <wsman:OperationTimeout>PT60S</wsman:OperationTimeout>
 </env:Header>
 <env:Body>
  <rsp:Receive><rsp:DesiredStream CommandId="{cid}">stdout stderr</rsp:DesiredStream></rsp:Receive>
 </env:Body>
</env:Envelope>"#
    )
}

/// Builds a WS-Man `Delete` envelope closing `shell_id`.
pub fn build_delete_shell(endpoint: &str, message_id: &str, shell_id: &str) -> String {
    let to = xml_escape(endpoint);
    let mid = xml_escape(message_id);
    let sid = xml_escape(shell_id);
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"
 xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing"
 xmlns:wsman="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd">
 <env:Header>
  <wsa:To>{to}</wsa:To>
  <wsa:ResourceURI>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd</wsa:ResourceURI>
  <wsa:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/Delete</wsa:Action>
  <wsa:MessageID>uuid:{mid}</wsa:MessageID>
  <wsman:SelectorSet><wsman:Selector Name="ShellId">{sid}</wsman:Selector></wsman:SelectorSet>
 </env:Header>
 <env:Body/>
</env:Envelope>"#
    )
}

/// Extracts the inner text of the first XML tag matching `local_name` (ignoring namespace prefix).
pub fn extract_tag_text(xml: &str, local_name: &str) -> Option<String> {
    let open_suffix = format!(":{local_name}");
    let plain_open = format!("<{local_name}");
    let mut search = xml;
    while let Some(pos) = search.find('<') {
        let rest = &search[pos..];
        let matched = rest.starts_with(&plain_open)
            || rest
                .find('>')
                .map(|gt| {
                    let tag = &rest[1..gt];
                    let name = tag.split_whitespace().next().unwrap_or("");
                    name.ends_with(&open_suffix)
                })
                .unwrap_or(false);
        if matched {
            let gt = rest.find('>')?;
            let after = &rest[gt + 1..];
            let end = after.find('<')?;
            return Some(xml_unescape(&after[..end]));
        }
        search = &search[pos + 1..];
    }
    None
}

/// Parses a WS-Man `ReceiveResponse` XML document into decoded stdout, stderr, and exit code.
pub fn parse_receive_response(xml: &str) -> Result<WinrmOutput> {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut cursor = xml;
    while let Some(start) = cursor.find("Stream ") {
        let after_start = &cursor[start..];
        let Some(gt) = after_start.find('>') else {
            break;
        };
        let header = &after_start[..gt];
        let body_start = &after_start[gt + 1..];
        let Some(lt) = body_start.find('<') else {
            break;
        };
        let b64 = body_start[..lt].trim();
        if !b64.is_empty() {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(b64)
                .map_err(|e| Error::Protocol(format!("invalid winrm stream base64: {e}")))?;
            if header.contains(r#"Name="stdout""#) {
                stdout.extend_from_slice(&bytes);
            } else if header.contains(r#"Name="stderr""#) {
                stderr.extend_from_slice(&bytes);
            }
        }
        cursor = &body_start[lt..];
    }
    let exit_code = extract_tag_text(xml, "ExitCode")
        .and_then(|s| s.trim().parse::<i32>().ok())
        .unwrap_or(0);
    Ok(WinrmOutput {
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
        exit_code,
    })
}

/// Truncates `text` to at most `max_bytes` UTF-8 bytes on a char boundary.
fn truncate_utf8(text: String, max_bytes: usize) -> (String, bool) {
    if text.len() <= max_bytes {
        return (text, false);
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    (text[..end].to_string(), true)
}

/// Result of running a WinRM command with timeout and output limits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WinrmLimitedOutput {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
    pub truncated: bool,
    pub timed_out: bool,
    pub duration_ms: u64,
}

/// Blocking WinRM SOAP client using `ureq`.
pub struct WinrmClient {
    config: WinrmConfig,
}

impl WinrmClient {
    pub fn new(config: WinrmConfig) -> Self {
        Self { config }
    }

    fn post_soap(&self, body: &str, timeout: Option<std::time::Duration>) -> Result<String> {
        let mut resp = if let Some(timeout) = timeout {
            let agent: ureq::Agent = ureq::Agent::config_builder()
                .timeout_global(Some(timeout))
                .build()
                .into();
            agent
                .post(&self.config.endpoint)
                .header("Content-Type", "application/soap+xml;charset=UTF-8")
                .header("Authorization", &self.config.auth_header())
                .send(body)
        } else {
            ureq::post(&self.config.endpoint)
                .header("Content-Type", "application/soap+xml;charset=UTF-8")
                .header("Authorization", &self.config.auth_header())
                .send(body)
        }
        .map_err(|e| Error::Backend(format!("winrm request failed: {e}")))?;
        resp.body_mut()
            .read_to_string()
            .map_err(|e| Error::Protocol(format!("winrm response read failed: {e}")))
    }

    /// Opens a shell, runs one command, collects stdout/stderr/exit code, and closes the shell.
    pub fn run_command(&self, command: &str) -> Result<WinrmOutput> {
        let timeout = std::time::Duration::from_secs(self.config.timeout_secs.max(1));
        self.run_command_with_timeout(command, timeout)
    }

    fn run_command_with_timeout(
        &self,
        command: &str,
        timeout: std::time::Duration,
    ) -> Result<WinrmOutput> {
        let create_xml = build_create_shell(&self.config.endpoint, "arc-create-1");
        let create_resp = self.post_soap(&create_xml, Some(timeout))?;
        let shell_id = extract_tag_text(&create_resp, "ShellId")
            .ok_or_else(|| Error::Protocol("winrm Create response missing ShellId".into()))?;

        let cmd_xml = build_command(&self.config.endpoint, "arc-cmd-1", &shell_id, command);
        let cmd_resp = self.post_soap(&cmd_xml, Some(timeout))?;
        let command_id = extract_tag_text(&cmd_resp, "CommandId")
            .ok_or_else(|| Error::Protocol("winrm Command response missing CommandId".into()))?;

        let recv_xml = build_receive(&self.config.endpoint, "arc-recv-1", &shell_id, &command_id);
        let recv_resp = self.post_soap(&recv_xml, Some(timeout))?;
        let output = parse_receive_response(&recv_resp);

        let delete_xml = build_delete_shell(&self.config.endpoint, "arc-del-1", &shell_id);
        let _ = self.post_soap(&delete_xml, Some(std::time::Duration::from_secs(5)));
        output
    }

    /// Runs a command with a wall-clock timeout and per-stream UTF-8 byte cap.
    pub fn run_command_with_limits(
        &self,
        command: &str,
        timeout: std::time::Duration,
        max_output_bytes: usize,
    ) -> Result<WinrmLimitedOutput> {
        let started = std::time::Instant::now();
        let output = match self.run_command_with_timeout(command, timeout) {
            Ok(out) => out,
            Err(Error::Backend(msg)) if msg.to_ascii_lowercase().contains("timeout") => {
                return Ok(WinrmLimitedOutput {
                    stdout: String::new(),
                    stderr: msg,
                    exit_code: -1,
                    truncated: false,
                    timed_out: true,
                    duration_ms: started.elapsed().as_millis() as u64,
                });
            }
            Err(err) => return Err(err),
        };
        let (stdout, out_trunc) = truncate_utf8(output.stdout, max_output_bytes);
        let (stderr, err_trunc) = truncate_utf8(output.stderr, max_output_bytes);
        Ok(WinrmLimitedOutput {
            stdout,
            stderr,
            exit_code: output.exit_code,
            truncated: out_trunc || err_trunc,
            timed_out: false,
            duration_ms: started.elapsed().as_millis() as u64,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn xml_escape_and_unescape_round_trip() {
        let raw = r#"echo "a&b" < 'c'>"#;
        let esc = xml_escape(raw);
        assert_eq!(esc, "echo &quot;a&amp;b&quot; &lt; &apos;c&apos;&gt;");
        assert_eq!(xml_unescape(&esc), raw);
    }

    #[test]
    fn parse_receive_decodes_streams_and_exit_code() {
        let out_b64 = base64::engine::general_purpose::STANDARD.encode("hello\n");
        let err_b64 = base64::engine::general_purpose::STANDARD.encode("warn\n");
        let xml = format!(
            r#"<env:Envelope><env:Body><rsp:ReceiveResponse>
<rsp:Stream Name="stdout" CommandId="c1">{out_b64}</rsp:Stream>
<rsp:Stream Name="stderr" CommandId="c1">{err_b64}</rsp:Stream>
<rsp:CommandState State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done">
<rsp:ExitCode>3</rsp:ExitCode>
</rsp:CommandState>
</rsp:ReceiveResponse></env:Body></env:Envelope>"#
        );
        let parsed = parse_receive_response(&xml).unwrap();
        assert_eq!(parsed.stdout, "hello\n");
        assert_eq!(parsed.stderr, "warn\n");
        assert_eq!(parsed.exit_code, 3);
    }

    #[test]
    fn extract_tag_text_finds_namespaced_elements() {
        let xml = r#"<rsp:Shell><rsp:ShellId>ABC-123</rsp:ShellId></rsp:Shell>"#;
        assert_eq!(extract_tag_text(xml, "ShellId").as_deref(), Some("ABC-123"));
    }

    #[test]
    fn truncate_utf8_respects_char_boundaries() {
        let (out, trunc) = truncate_utf8("héllo".into(), 2);
        assert_eq!(out, "h");
        assert!(trunc);

        let (out, trunc) = truncate_utf8("abc".into(), 10);
        assert_eq!(out, "abc");
        assert!(!trunc);
    }
}
