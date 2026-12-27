//! WinRM (WS-Man over HTTP/HTTPS SOAP) remote shell backend.
//!
//! Implements clean-room WS-Management envelope builders and XML response parsers for
//! `Shell` Create, `Command`, `Receive`, and `Delete` operations (RFC / MS-WSMV),
//! executing commands over Basic authentication (intended for HTTPS / port 5986).

pub mod backend;
pub use backend::{WinrmBackend, WinrmFactory};

use arc_core::backend::{BackendFileOp, BackendFileResult};
use arc_core::error::{Error, Result};
use base64::Engine;
use serde::{Deserialize, Serialize};

/// Raw bytes per chunk for chunked WinRM base64 uploads.
/// Keeps the UTF-16LE `-EncodedCommand` line well under `cmd.exe`'s 8191-char limit.
pub const UPLOAD_CHUNK_BYTES: usize = 1536;
/// Raw bytes per chunk for chunked WinRM base64 downloads.
pub const DOWNLOAD_CHUNK_BYTES: usize = 64 * 1024;
/// Largest text accepted by WinRM `file_manage(Write)`, matching SSH.
pub const MAX_WRITE_BYTES: usize = 256 * 1024;

/// Single-quotes a string for PowerShell literal use (doubling embedded `'`).
pub fn ps_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

/// Encodes a PowerShell script as a `-EncodedCommand` command line (UTF-16LE base64).
pub fn ps_encoded_command(script: &str) -> String {
    let utf16: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let b64 = base64::engine::general_purpose::STANDARD.encode(utf16);
    format!("powershell -NoProfile -NonInteractive -EncodedCommand {b64}")
}

fn check_winrm_path(path: &str) -> Result<()> {
    if path.trim().is_empty() {
        return Err(Error::InvalidArgument(
            "remote path must not be empty".into(),
        ));
    }
    if path.contains('\0') {
        return Err(Error::InvalidArgument("remote path contains NUL".into()));
    }
    Ok(())
}

fn winrm_file_error(action: &str, out: &WinrmOutput) -> Error {
    let detail = if !out.stderr.trim().is_empty() {
        out.stderr.trim()
    } else {
        out.stdout.trim()
    };
    Error::Backend(format!(
        "winrm {action} exited with code {}: {detail}",
        out.exit_code
    ))
}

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

    fn run_ps(&self, action: &str, script: &str) -> Result<WinrmOutput> {
        let cmd = ps_encoded_command(script);
        let out = self.run_command(&cmd)?;
        if out.exit_code != 0 {
            return Err(winrm_file_error(action, &out));
        }
        Ok(out)
    }

    /// Uploads raw bytes to `remote` via chunked PowerShell base64 writes.
    pub fn upload_bytes(&self, remote: &str, bytes: &[u8]) -> Result<u64> {
        check_winrm_path(remote)?;
        let qpath = ps_quote(remote);
        let chunks: Vec<&[u8]> = if bytes.is_empty() {
            vec![&[]]
        } else {
            bytes.chunks(UPLOAD_CHUNK_BYTES).collect()
        };
        for (idx, chunk) in chunks.iter().enumerate() {
            let b64 = base64::engine::general_purpose::STANDARD.encode(chunk);
            let script = if idx == 0 {
                format!(
                    "$ErrorActionPreference='Stop';$p={qpath};$d=[System.IO.Path]::GetDirectoryName($p);if($d -and -not (Test-Path -LiteralPath $d)){{New-Item -ItemType Directory -Path $d -Force|Out-Null}};$b=[Convert]::FromBase64String('{b64}');[System.IO.File]::WriteAllBytes($p,$b)"
                )
            } else {
                format!(
                    "$ErrorActionPreference='Stop';$b=[Convert]::FromBase64String('{b64}');$fs=[System.IO.File]::Open({qpath},[System.IO.FileMode]::Append,[System.IO.FileAccess]::Write);try{{$fs.Write($b,0,$b.Length)}}finally{{$fs.Dispose()}}"
                )
            };
            self.run_ps("upload", &script)?;
        }
        Ok(bytes.len() as u64)
    }

    /// Downloads raw bytes from `remote` via chunked PowerShell base64 reads,
    /// refusing files larger than `max_bytes`.
    pub fn download_bytes(&self, remote: &str, max_bytes: u64) -> Result<Vec<u8>> {
        check_winrm_path(remote)?;
        let qpath = ps_quote(remote);
        let size_script = format!(
            "$ErrorActionPreference='Stop';$i=Get-Item -LiteralPath {qpath} -Force;if($i.PSIsContainer){{throw 'path is a directory'}};[Console]::Out.Write([int64]$i.Length)"
        );
        let size_out = self.run_ps("download stat", &size_script)?;
        let size: u64 = size_out
            .stdout
            .trim()
            .parse()
            .map_err(|e| Error::Protocol(format!("invalid winrm file size: {e}")))?;
        if size > max_bytes {
            return Err(Error::InvalidArgument(format!(
                "the file is larger than {max_bytes} bytes and was not kept"
            )));
        }
        let mut out = Vec::with_capacity(size.min(DOWNLOAD_CHUNK_BYTES as u64) as usize);
        let mut offset = 0u64;
        while offset < size {
            let to_read = (size - offset).min(DOWNLOAD_CHUNK_BYTES as u64);
            let chunk_script = format!(
                "$ErrorActionPreference='Stop';$fs=[System.IO.File]::OpenRead({qpath});try{{$fs.Seek({offset},[System.IO.SeekOrigin]::Begin)|Out-Null;$buf=New-Object byte[] {to_read};$n=$fs.Read($buf,0,$buf.Length);[Console]::Out.Write([Convert]::ToBase64String($buf,0,$n))}}finally{{$fs.Dispose()}}"
            );
            let chunk_out = self.run_ps("download chunk", &chunk_script)?;
            let b64 = chunk_out.stdout.trim();
            if b64.is_empty() {
                break;
            }
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(b64)
                .map_err(|e| Error::Protocol(format!("invalid winrm download base64: {e}")))?;
            if decoded.is_empty() {
                break;
            }
            if (out.len() as u64).saturating_add(decoded.len() as u64) > max_bytes {
                return Err(Error::InvalidArgument(format!(
                    "the download passed {max_bytes} bytes and was stopped"
                )));
            }
            offset = offset.saturating_add(decoded.len() as u64);
            out.extend_from_slice(&decoded);
        }
        Ok(out)
    }

    /// Performs a file management operation natively over WinRM SOAP + PowerShell.
    pub fn file_manage(&self, path: &str, op: BackendFileOp) -> Result<BackendFileResult> {
        check_winrm_path(path)?;
        let qpath = ps_quote(path);
        match op {
            BackendFileOp::List => {
                let script = format!(
                    "$ErrorActionPreference='Stop';$items=@(Get-ChildItem -LiteralPath {qpath} -Force|Select-Object -ExpandProperty Name);$trunc=$items.Count -gt 1000;if($trunc){{$items=$items[0..999]}};[Console]::Out.Write((@{{entries=$items;truncated=$trunc}}|ConvertTo-Json -Compress -Depth 2))"
                );
                let out = self.run_ps("list", &script)?;
                #[derive(Deserialize)]
                struct ListResp {
                    entries: Vec<String>,
                    truncated: bool,
                }
                let parsed: ListResp = serde_json::from_str(out.stdout.trim())
                    .map_err(|e| Error::Protocol(format!("invalid winrm list JSON: {e}")))?;
                Ok(BackendFileResult {
                    entries: Some(parsed.entries),
                    truncated: Some(parsed.truncated),
                    ..BackendFileResult::default()
                })
            }
            BackendFileOp::Stat => {
                let script = format!(
                    "$ErrorActionPreference='Stop';$i=Get-Item -LiteralPath {qpath} -Force;$k=if($i.LinkType -eq 'SymbolicLink'){{'symlink'}}elseif($i.PSIsContainer){{'directory'}}else{{'file'}};$s=if($i.PSIsContainer){{$null}}else{{[int64]$i.Length}};[Console]::Out.Write((@{{kind=$k;size=$s}}|ConvertTo-Json -Compress))"
                );
                let out = self.run_ps("stat", &script)?;
                #[derive(Deserialize)]
                struct StatResp {
                    kind: String,
                    size: Option<u64>,
                }
                let parsed: StatResp = serde_json::from_str(out.stdout.trim())
                    .map_err(|e| Error::Protocol(format!("invalid winrm stat JSON: {e}")))?;
                Ok(BackendFileResult {
                    kind: Some(parsed.kind),
                    size: parsed.size,
                    ..BackendFileResult::default()
                })
            }
            BackendFileOp::Read { max_bytes } => {
                let script = format!(
                    "$ErrorActionPreference='Stop';$i=Get-Item -LiteralPath {qpath} -Force;if($i.PSIsContainer){{throw 'path is a directory'}};$max=[int64]{max_bytes};$fs=[System.IO.File]::OpenRead($i.FullName);try{{$buf=New-Object byte[] ([Math]::Min($max,$fs.Length));$n=$fs.Read($buf,0,$buf.Length)}}finally{{$fs.Dispose()}};$trunc=$fs.Length -gt $max;[Console]::Out.Write((@{{b64=[Convert]::ToBase64String($buf,0,$n);bytes=[int64]$n;truncated=$trunc}}|ConvertTo-Json -Compress))"
                );
                let out = self.run_ps("read", &script)?;
                #[derive(Deserialize)]
                struct ReadResp {
                    b64: String,
                    bytes: u64,
                    truncated: bool,
                }
                let parsed: ReadResp = serde_json::from_str(out.stdout.trim())
                    .map_err(|e| Error::Protocol(format!("invalid winrm read JSON: {e}")))?;
                let bytes = base64::engine::general_purpose::STANDARD
                    .decode(parsed.b64.trim())
                    .map_err(|e| Error::Protocol(format!("invalid winrm read base64: {e}")))?;
                Ok(BackendFileResult {
                    text: Some(String::from_utf8_lossy(&bytes).into_owned()),
                    bytes: Some(parsed.bytes),
                    truncated: Some(parsed.truncated),
                    ..BackendFileResult::default()
                })
            }
            BackendFileOp::Write { text } => {
                if text.len() > MAX_WRITE_BYTES {
                    return Err(Error::InvalidArgument(format!(
                        "write text exceeds {MAX_WRITE_BYTES} bytes"
                    )));
                }
                let written = self.upload_bytes(path, text.as_bytes())?;
                Ok(BackendFileResult {
                    bytes: Some(written),
                    ..BackendFileResult::default()
                })
            }
            BackendFileOp::Mkdir => {
                let script = format!(
                    "$ErrorActionPreference='Stop';New-Item -ItemType Directory -Path {qpath} -Force|Out-Null"
                );
                self.run_ps("mkdir", &script)?;
                Ok(BackendFileResult::default())
            }
            BackendFileOp::Remove => {
                let script = format!(
                    "$ErrorActionPreference='Stop';Remove-Item -LiteralPath {qpath} -Recurse -Force"
                );
                self.run_ps("remove", &script)?;
                Ok(BackendFileResult::default())
            }
            BackendFileOp::Rename { to } => {
                check_winrm_path(&to)?;
                let qto = ps_quote(&to);
                let script = format!(
                    "$ErrorActionPreference='Stop';Move-Item -LiteralPath {qpath} -Destination {qto} -Force"
                );
                self.run_ps("rename", &script)?;
                Ok(BackendFileResult {
                    to: Some(to),
                    ..BackendFileResult::default()
                })
            }
        }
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

    #[test]
    fn ps_quote_and_encoded_command_round_trip() {
        assert_eq!(ps_quote("C:\\it's\\a.txt"), "'C:\\it''s\\a.txt'");
        let cmd = ps_encoded_command("echo 'hi'");
        let b64 = cmd
            .strip_prefix("powershell -NoProfile -NonInteractive -EncodedCommand ")
            .unwrap();
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .unwrap();
        let u16s: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .copied()
            .map(u16::from_le_bytes)
            .collect();
        assert_eq!(String::from_utf16(&u16s).unwrap(), "echo 'hi'");
    }

    fn decode_ps_command(soap_body: &str) -> String {
        let cmd = extract_tag_text(soap_body, "Command").unwrap();
        let b64 = cmd
            .strip_prefix("powershell -NoProfile -NonInteractive -EncodedCommand ")
            .unwrap();
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .unwrap();
        let u16s: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .copied()
            .map(u16::from_le_bytes)
            .collect();
        String::from_utf16(&u16s).unwrap()
    }

    fn mock_wsman_server<F>(handler: F) -> (String, std::thread::JoinHandle<Vec<String>>)
    where
        F: Fn(&str) -> (String, String, i32) + Send + 'static,
    {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let endpoint = format!("http://{addr}/wsman");
        let handle = std::thread::spawn(move || {
            let mut scripts = Vec::new();
            listener.set_nonblocking(false).unwrap();
            let mut last_result = (String::new(), String::new(), 0);
            for stream in listener.incoming() {
                let mut stream = match stream {
                    Ok(s) => s,
                    Err(_) => break,
                };
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let header_end = loop {
                    let n = match stream.read(&mut tmp) {
                        Ok(0) | Err(_) => return scripts,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let headers = String::from_utf8_lossy(&buf[..header_end]).to_string();
                let content_len: usize = headers
                    .lines()
                    .find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                while buf.len() < header_end + content_len {
                    let n = match stream.read(&mut tmp) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&tmp[..n]);
                }
                let body = String::from_utf8_lossy(&buf[header_end..]).to_string();
                let resp_xml = if body.contains("/transfer/Create") {
                    r#"<env:Envelope><env:Body><rsp:Shell><rsp:ShellId>S1</rsp:ShellId></rsp:Shell></env:Body></env:Envelope>"#.to_string()
                } else if body.contains("/shell/Command") {
                    let script = decode_ps_command(&body);
                    if script == "__STOP__" {
                        break;
                    }
                    last_result = handler(&script);
                    scripts.push(script);
                    r#"<env:Envelope><env:Body><rsp:CommandResponse><rsp:CommandId>C1</rsp:CommandId></rsp:CommandResponse></env:Body></env:Envelope>"#.to_string()
                } else if body.contains("/shell/Receive") {
                    let out_b64 = base64::engine::general_purpose::STANDARD.encode(&last_result.0);
                    let err_b64 = base64::engine::general_purpose::STANDARD.encode(&last_result.1);
                    let code = last_result.2;
                    format!(
                        r#"<env:Envelope><env:Body><rsp:ReceiveResponse><rsp:Stream Name="stdout" CommandId="C1">{out_b64}</rsp:Stream><rsp:Stream Name="stderr" CommandId="C1">{err_b64}</rsp:Stream><rsp:CommandState State="Done"><rsp:ExitCode>{code}</rsp:ExitCode></rsp:CommandState></rsp:ReceiveResponse></env:Body></env:Envelope>"#
                    )
                } else {
                    r#"<env:Envelope><env:Body/></env:Envelope>"#.to_string()
                };
                let http = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_xml}",
                    resp_xml.len()
                );
                let _ = stream.write_all(http.as_bytes());
                let _ = stream.flush();
            }
            scripts
        });
        (endpoint, handle)
    }

    fn stop_mock_server(endpoint: &str) {
        let client = WinrmClient::new(WinrmConfig {
            endpoint: endpoint.to_string(),
            username: "u".into(),
            password: "p".into(),
            timeout_secs: 5,
        });
        let _ = client.run_command(&ps_encoded_command("__STOP__"));
    }

    #[test]
    fn upload_bytes_chunks_large_payload_and_creates_parent() {
        let (endpoint, server) = mock_wsman_server(|_| (String::new(), String::new(), 0));
        let client = WinrmClient::new(WinrmConfig {
            endpoint: endpoint.clone(),
            username: "u".into(),
            password: "p".into(),
            timeout_secs: 5,
        });
        let payload = vec![b'A'; UPLOAD_CHUNK_BYTES + 100];
        let written = client.upload_bytes("C:\\it's\\out.bin", &payload).unwrap();
        assert_eq!(written, payload.len() as u64);
        stop_mock_server(&endpoint);
        let scripts = server.join().unwrap();
        assert_eq!(scripts.len(), 2);
        assert!(scripts[0].contains("WriteAllBytes"));
        assert!(scripts[0].contains("'C:\\it''s\\out.bin'"));
        assert!(scripts[1].contains("FileMode]::Append"));
    }

    #[test]
    fn download_bytes_enforces_limit_and_reassembles_chunks() {
        let data = b"hello winrm download!".to_vec();
        let data_clone = data.clone();
        let (endpoint, server) = mock_wsman_server(move |script| {
            if script.contains("[int64]$i.Length") {
                (data_clone.len().to_string(), String::new(), 0)
            } else {
                let b64 = base64::engine::general_purpose::STANDARD.encode(&data_clone);
                (b64, String::new(), 0)
            }
        });
        let client = WinrmClient::new(WinrmConfig {
            endpoint: endpoint.clone(),
            username: "u".into(),
            password: "p".into(),
            timeout_secs: 5,
        });
        let err = client.download_bytes("C:\\a.bin", 5).err().unwrap();
        assert!(matches!(err, Error::InvalidArgument(_)), "{err}");
        let got = client.download_bytes("C:\\a.bin", 100).unwrap();
        assert_eq!(got, data);
        stop_mock_server(&endpoint);
        let _ = server.join().unwrap();
    }

    #[test]
    fn file_manage_parses_all_actions() {
        let content_b64 = base64::engine::general_purpose::STANDARD.encode("abc");
        let (endpoint, server) = mock_wsman_server(move |script| {
            if script.contains("Get-ChildItem") {
                (
                    r#"{"entries":["a.txt","dir"],"truncated":false}"#.into(),
                    String::new(),
                    0,
                )
            } else if script.contains("SymbolicLink") {
                (r#"{"kind":"file","size":3}"#.into(), String::new(), 0)
            } else if script.contains("$buf=New-Object") {
                (
                    format!(r#"{{"b64":"{content_b64}","bytes":3,"truncated":false}}"#),
                    String::new(),
                    0,
                )
            } else {
                (String::new(), String::new(), 0)
            }
        });
        let client = WinrmClient::new(WinrmConfig {
            endpoint: endpoint.clone(),
            username: "u".into(),
            password: "p".into(),
            timeout_secs: 5,
        });
        let list = client.file_manage("C:\\d", BackendFileOp::List).unwrap();
        assert_eq!(list.entries.unwrap(), vec!["a.txt", "dir"]);
        assert_eq!(list.truncated, Some(false));

        let stat = client
            .file_manage("C:\\a.txt", BackendFileOp::Stat)
            .unwrap();
        assert_eq!(stat.kind.as_deref(), Some("file"));
        assert_eq!(stat.size, Some(3));

        let read = client
            .file_manage("C:\\a.txt", BackendFileOp::Read { max_bytes: 16 })
            .unwrap();
        assert_eq!(read.text.as_deref(), Some("abc"));
        assert_eq!(read.bytes, Some(3));
        assert_eq!(read.truncated, Some(false));

        let write = client
            .file_manage("C:\\a.txt", BackendFileOp::Write { text: "hi".into() })
            .unwrap();
        assert_eq!(write.bytes, Some(2));

        client.file_manage("C:\\new", BackendFileOp::Mkdir).unwrap();
        client
            .file_manage("C:\\new", BackendFileOp::Remove)
            .unwrap();
        let ren = client
            .file_manage(
                "C:\\a.txt",
                BackendFileOp::Rename {
                    to: "C:\\b.txt".into(),
                },
            )
            .unwrap();
        assert_eq!(ren.to.as_deref(), Some("C:\\b.txt"));

        stop_mock_server(&endpoint);
        let _ = server.join().unwrap();
    }
}
