//! Non-interactive SSH for the gateway: run one command, move a file between
//! the transfer directory and the remote host, and tunnel a TCP port.
//!
//! Everything goes through the system `ssh` and `scp` binaries, so the user's
//! `ssh_config`, `ssh-agent` and `known_hosts` apply. Every call passes
//! `-o BatchMode=yes` first, so nothing ever prompts: an unknown or changed
//! host key is an error, not a question. No local shell is involved; arguments
//! reach the binaries as separate `argv` entries.
//!
//! `ARC_SSH` and `ARC_SCP` override the binaries, which otherwise come from
//! `PATH`. This crate never logs.
//!
//! ssh's own failures are [`Error::AuthFailed`] (authentication, or a host key
//! that is unknown or changed), [`Error::ConnectionClosed`] (the host could not
//! be reached or the connection dropped) or [`Error::Unsupported`] (the binary
//! is not installed).

mod backend;
pub use backend::{SshBackend, SshFactory};

use std::{
    io,
    path::{Component, Path, PathBuf},
    pin::Pin,
    process::Stdio,
    sync::{Arc, Mutex},
    time::Duration,
};

use arc_core::{Endpoint, Error, Result};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    net::{TcpListener, TcpStream},
    process::{Child, Command},
    task::JoinHandle,
    time::{self, Instant},
};

/// Passed after the target's own options, so a target can raise it.
const CONNECT_TIMEOUT: &str = "ConnectTimeout=10";
const CHECK_TIMEOUT: Duration = Duration::from_secs(30);
const TUNNEL_TIMEOUT: Duration = Duration::from_secs(20);
const TUNNEL_POLL: Duration = Duration::from_millis(100);
/// A helper ssh started, such as a `ProxyCommand`, can inherit an output pipe
/// and outlive ssh, most notably when ssh is killed. Its output is not ssh's,
/// so it is not waited for.
const READER_GRACE: Duration = Duration::from_millis(500);
/// ssh says why it failed at the end of its stderr; errors quote that part.
const FAILURE_STDERR_BYTES: usize = 64 * 1024;
/// Longest scp download, and the most it may write: a device file such as
/// `/dev/zero` would otherwise fill the disk the device store and audit log are on.
const MAX_DOWNLOAD: Duration = Duration::from_secs(10 * 60);
const MAX_DOWNLOAD_BYTES: u64 = 1 << 30;
const DOWNLOAD_POLL: Duration = Duration::from_millis(250);
const STDERR_TAIL_CHARS: usize = 500;
const LOCK_POISONED: &str = "output capture lock poisoned";
const READER_FAILED: &str = "output reader task failed";

/// Where to connect, with extra `-o Key=Value` options for `ssh` and `scp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshTarget {
    pub destination: String,
    pub options: Vec<String>,
}

impl SshTarget {
    /// Trims `destination`; an empty one is rejected when the target is used.
    pub fn new(destination: impl Into<String>) -> Self {
        Self {
            destination: destination.into().trim().to_owned(),
            options: Vec::new(),
        }
    }

    pub fn with_option(mut self, option: impl Into<String>) -> Self {
        self.options.push(option.into());
        self
    }

    /// Adds the options of a list such as `Port=2222,IdentityFile=/keys/id`. A
    /// comma separates options only when one of the allowed keys follows it,
    /// so a list value such as `Ciphers=a,b,c` stays whole.
    pub fn with_option_list(mut self, list: &str) -> Self {
        self.options.extend(split_options(list));
        self
    }

    fn check(&self) -> Result<()> {
        check_arg("ssh destination", &self.destination)?;
        self.options
            .iter()
            .try_for_each(|option| check_ssh_option(option))
    }
}

/// The ssh options a device may set. Anything that could run a program, load a
/// library, forward the agent or open a control socket is left out on purpose,
/// and so is `BatchMode`: every call runs with `BatchMode=yes` so that it can
/// never wait on a prompt.
const ALLOWED_OPTIONS: &[&str] = &[
    "addressfamily",
    "certificatefile",
    "checkhostip",
    "ciphers",
    "compression",
    "connecttimeout",
    "connectionattempts",
    "globalknownhostsfile",
    "hostkeyalias",
    "hostkeyalgorithms",
    "identitiesonly",
    "identityfile",
    "ipqos",
    "kexalgorithms",
    "macs",
    "port",
    "preferredauthentications",
    "pubkeyacceptedalgorithms",
    "serveralivecountmax",
    "serveraliveinterval",
    "stricthostkeychecking",
    "tcpkeepalive",
    "user",
    "userknownhostsfile",
    "verifyhostkeydns",
];

fn option_key_allowed(key: &str) -> bool {
    !key.is_empty()
        && key.chars().all(|c| c.is_ascii_alphanumeric())
        && ALLOWED_OPTIONS.contains(&key.to_ascii_lowercase().as_str())
}

/// Splits an option list where a comma is followed by an allowed key, compared
/// case-insensitively like ssh itself does.
fn split_options(list: &str) -> Vec<String> {
    let mut options = Vec::new();
    let mut start = 0;
    for (at, _) in list.char_indices().filter(|(_, c)| *c == ',') {
        let key: String = list[at + 1..]
            .trim_start()
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric())
            .collect();
        if option_key_allowed(&key) {
            options.push(list[start..at].trim().to_string());
            start = at + 1;
        }
    }
    options.push(list[start..].trim().to_string());
    options
        .into_iter()
        .filter(|option| !option.is_empty())
        .collect()
}

/// Accepts `Key=Value`, or a bare flag, whose key is one of
/// [`ALLOWED_OPTIONS`].
fn check_ssh_option(option: &str) -> Result<()> {
    check_arg("ssh option", option)?;
    let key = option.split('=').next().unwrap_or_default().trim();
    if !option_key_allowed(key) {
        return Err(Error::InvalidArgument(format!(
            "ssh option {option:?} is not allowed; allowed keys: {}",
            ALLOWED_OPTIONS.join(", ")
        )));
    }
    Ok(())
}

/// Which way a transfer went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Upload,
    Download,
}

/// What one remote command produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub command: String,
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    /// A stream produced more than the output cap.
    pub truncated: bool,
    /// The command was killed for exceeding its timeout; the output is what it had produced by then.
    pub timed_out: bool,
    pub duration_ms: u64,
}

/// A completed file transfer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileTransfer {
    pub direction: Direction,
    pub local: PathBuf,
    pub remote: String,
    pub bytes: u64,
}

/// One directory listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileListing {
    pub entries: Vec<String>,
    /// Names were cut off at the output limit.
    pub truncated: bool,
}

/// What `stat` found at a remote path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteFileInfo {
    /// `file`, `directory` or `symlink`.
    pub kind: String,
    /// Size in bytes for a regular file.
    pub size: Option<u64>,
}

/// A remote file read as bytes-as-text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileContent {
    pub text: String,
    /// Bytes kept in `text` (the whole file unless `truncated`).
    pub bytes: u64,
    pub truncated: bool,
}

/// A live or finished background SSH command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobSnapshot {
    pub command: String,
    /// `true` until the process exits or is stopped.
    pub running: bool,
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    /// Either stream exceeded the output cap.
    pub truncated: bool,
    pub timed_out: bool,
    pub cancelled: bool,
    pub elapsed_ms: u64,
}

const FILE_TIMEOUT: Duration = Duration::from_secs(30);
/// Largest text accepted by [`SshSession::write_file`], to stay well below an
/// argv limit and keep one request bounded.
pub const MAX_WRITE_BYTES: usize = 256 * 1024;

/// Builds an ssh target from a device with the `ssh` protocol: `[user@]host`,
/// an explicit `port` as `Port=`, and the allowed `ssh_options` list.
pub fn target_from_endpoint(endpoint: &Endpoint) -> Result<SshTarget> {
    endpoint.validate()?;
    let host = endpoint.host.trim();
    if host.starts_with('-') {
        return Err(Error::InvalidArgument(format!(
            "ssh host must not start with `-`: {host:?}"
        )));
    }
    let user = endpoint
        .username
        .as_deref()
        .map(str::trim)
        .filter(|user| !user.is_empty());
    if let Some(user) = user
        && (user.contains('@') || user.contains('\0') || user.chars().any(char::is_whitespace))
    {
        return Err(Error::InvalidArgument(format!(
            "ssh username contains whitespace, `@` or NUL: {user:?}"
        )));
    }
    let destination = match user {
        Some(user) => format!("{user}@{host}"),
        None => host.to_owned(),
    };
    let mut target = SshTarget::new(destination);
    if let Some(port) = endpoint.port {
        target = target.with_option(format!("Port={port}"));
    }
    target = target.with_option_list(endpoint.option("ssh_options").unwrap_or_default());
    target.check()?;
    Ok(target)
}

/// Cheap to clone. `files_dir` is the only local directory transfers may touch.
#[derive(Debug, Clone)]
pub struct SshSession(Arc<Inner>);

#[derive(Debug)]
struct Inner {
    target: SshTarget,
    files_dir: PathBuf,
    ssh: PathBuf,
    scp: PathBuf,
}

impl SshSession {
    pub fn new(target: SshTarget, files_dir: impl Into<PathBuf>) -> Self {
        Self::with_binaries(
            target,
            files_dir,
            binary("ARC_SSH", "ssh"),
            binary("ARC_SCP", "scp"),
        )
    }

    fn with_binaries(
        target: SshTarget,
        files_dir: impl Into<PathBuf>,
        ssh: PathBuf,
        scp: PathBuf,
    ) -> Self {
        Self(Arc::new(Inner {
            target,
            files_dir: files_dir.into(),
            ssh,
            scp,
        }))
    }

    /// Verifies non-interactive access with `ssh -o BatchMode=yes -o ConnectTimeout=10 <target> true`.
    pub async fn check(&self) -> Result<()> {
        let destination = self.0.target.destination.as_str();
        let what = format!("ssh check of {destination}");
        let mut ssh = self.ssh()?;
        ssh.args(["--", destination, "true"]);
        let run = execute(&mut ssh, Some(CHECK_TIMEOUT), FAILURE_STDERR_BYTES).await?;
        if run.timed_out {
            return Err(Error::Timeout(what));
        }
        if run.exit_code == Some(0) {
            Ok(())
        } else {
            Err(failure(&run.stderr, run.exit_code, &what))
        }
    }

    /// Runs one command remotely. The command string is passed to ssh as a
    /// single argument after `--`, so the remote shell receives it verbatim.
    ///
    /// ssh's own failures come back as `Err`: it exits with status 255 when it
    /// could not connect, authenticate or trust the host, and that status is
    /// classified from its stderr. Any other exit status, including a non-zero
    /// one, is a [`CommandOutput`]. After a timeout the local ssh is killed;
    /// the remote command notices the closed connection only when it next
    /// writes output or exits, and a `ProxyCommand` helper ssh started is left
    /// to exit on its own.
    pub async fn run(
        &self,
        command: &str,
        timeout: Duration,
        max_output_bytes: usize,
    ) -> Result<CommandOutput> {
        let destination = self.0.target.destination.as_str();
        let what = format!("ssh command on {destination}");
        check_arg("command", command.trim())?;
        let mut ssh = self.ssh()?;
        ssh.args(["--", destination]).arg(command);
        let started = Instant::now();
        let run = execute(&mut ssh, Some(timeout), max_output_bytes).await?;
        if run.exit_code == Some(255) {
            return Err(failure(&run.stderr, run.exit_code, &what));
        }
        Ok(CommandOutput {
            command: command.to_owned(),
            exit_code: run.exit_code,
            stdout: run.stdout,
            stderr: run.stderr,
            truncated: run.truncated,
            timed_out: run.timed_out,
            duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        })
    }

    /// scp a file from `files_dir/<local_name>` to the remote path.
    ///
    /// `local_name` is relative to `files_dir` and may not contain `..` or
    /// follow a symlink out of it. `remote_path` may only contain ASCII
    /// letters, digits and `. _ ~ + @ , : - /`, and must not start with `-`.
    /// Transfers have no overall timeout; `SshTarget::with_option` can add
    /// `ServerAliveInterval` to detect a dead connection.
    pub async fn upload(&self, local_name: &str, remote_path: &str) -> Result<FileTransfer> {
        check_remote_path(remote_path)?;
        let local = self.local_path(local_name)?;
        let bytes = file_len(&local)?;
        let remote = format!("{}:{remote_path}", self.0.target.destination);
        let what = format!("scp upload to {remote}");
        let mut scp = self.scp()?;
        scp.arg("--").arg(&local).arg(&remote);
        let run = execute(&mut scp, None, FAILURE_STDERR_BYTES).await?;
        if run.exit_code != Some(0) {
            return Err(failure(&run.stderr, run.exit_code, &what));
        }
        Ok(FileTransfer {
            direction: Direction::Upload,
            local,
            remote: remote_path.to_owned(),
            bytes,
        })
    }

    /// scp a remote file into `files_dir/<local_name>` (parent directories are
    /// created). A download is stopped after ten minutes or one gibibyte,
    /// and what it wrote until then is removed.
    pub async fn download(&self, remote_path: &str, local_name: &str) -> Result<FileTransfer> {
        self.download_with(remote_path, local_name, MAX_DOWNLOAD_BYTES)
            .await
    }

    async fn download_with(
        &self,
        remote_path: &str,
        local_name: &str,
        max_bytes: u64,
    ) -> Result<FileTransfer> {
        check_remote_path(remote_path)?;
        private_dir(&self.0.files_dir)?;
        let local = self.local_path(local_name)?;
        if local.is_dir() {
            return Err(Error::InvalidArgument(format!(
                "local_name must name a file, not a directory: {local_name:?}"
            )));
        }
        if let Some(parent) = local.parent() {
            private_dir(parent)?;
        }
        let remote = format!("{}:{remote_path}", self.0.target.destination);
        let what = format!("scp download from {remote}");
        let mut scp = self.scp()?;
        scp.arg("--").arg(&remote).arg(&local);
        let run = limited_download(&mut scp, &local, max_bytes).await?;
        if run.exit_code != Some(0) {
            return Err(failure(&run.stderr, run.exit_code, &what));
        }
        let bytes = file_len(&local).map_err(|_| {
            Error::Backend(format!(
                "{what} reported success, but {} is missing",
                local.display()
            ))
        })?;
        // scp gives the file the umask's permissions; the transfer directory
        // may hold anything the device has.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&local, std::fs::Permissions::from_mode(0o600));
        }
        Ok(FileTransfer {
            direction: Direction::Download,
            local,
            remote: remote_path.to_owned(),
            bytes,
        })
    }

    /// Starts a command without waiting for it to finish and returns a handle
    /// that can poll its captured output or cancel it. The child is killed when
    /// all handles are dropped, when `cancel` is called, or after `timeout`.
    pub async fn start_job(
        &self,
        command: &str,
        max_output_bytes: usize,
        timeout: Duration,
    ) -> Result<SshJob> {
        let destination = self.0.target.destination.as_str();
        check_arg("command", command.trim())?;
        if timeout.is_zero() {
            return Err(Error::InvalidArgument(
                "job timeout must be greater than zero".into(),
            ));
        }
        let cap = max_output_bytes.clamp(1, 1 << 20);
        let mut ssh = self.ssh()?;
        ssh.args(["--", destination]).arg(command);
        let mut child = ssh
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| spawn_error(&ssh, error))?;
        let mut stdout = Stream::start(
            child
                .stdout
                .take()
                .ok_or_else(|| Error::Backend("stdout was not piped".into()))?,
            cap,
        );
        let mut stderr = Stream::start(
            child
                .stderr
                .take()
                .ok_or_else(|| Error::Backend("stderr was not piped".into()))?,
            cap,
        );
        let stdout_buffer = Arc::clone(&stdout.buffer);
        let stderr_buffer = Arc::clone(&stderr.buffer);
        let task_stdout = Arc::clone(&stdout_buffer);
        let task_stderr = Arc::clone(&stderr_buffer);
        let status = Arc::new(Mutex::new(JobStatus::default()));
        let task_status = Arc::clone(&status);
        let (cancel, mut cancel_rx) = tokio::sync::watch::channel(false);
        let started = Instant::now();
        tokio::spawn(async move {
            let outcome = tokio::select! {
                waited = child.wait() => JobOutcome {
                    exit_code: waited.ok().and_then(|status| status.code()),
                    timed_out: false,
                    cancelled: false,
                },
                _ = cancel_rx.changed() => {
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                    JobOutcome { exit_code: None, timed_out: false, cancelled: true }
                }
                _ = time::sleep(timeout) => {
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                    JobOutcome { exit_code: None, timed_out: true, cancelled: false }
                }
            };
            let _ = stdout.settle().await;
            let _ = stderr.settle().await;
            let truncated = task_stdout.lock().is_ok_and(|captured| captured.truncated)
                || task_stderr.lock().is_ok_and(|captured| captured.truncated);
            if let Ok(mut guard) = task_status.lock() {
                guard.finished = Some(FinishedJob {
                    exit_code: outcome.exit_code,
                    timed_out: outcome.timed_out,
                    cancelled: outcome.cancelled,
                    truncated,
                });
            }
        });
        Ok(SshJob {
            inner: Arc::new(JobInner {
                command: command.to_owned(),
                stdout: stdout_buffer,
                stderr: stderr_buffer,
                status,
                cancel,
                started,
            }),
        })
    }

    /// Runs a remote file helper command and turns a non-zero exit into an error.
    async fn file_run(
        &self,
        what: &str,
        command: &str,
        max_output_bytes: usize,
    ) -> Result<CommandOutput> {
        let output = self.run(command, FILE_TIMEOUT, max_output_bytes).await?;
        if output.timed_out {
            return Err(Error::Timeout(what.to_owned()));
        }
        if output.exit_code == Some(0) {
            return Ok(output);
        }
        let detail = output
            .stderr
            .lines()
            .map(str::trim)
            .find(|line| !line.is_empty())
            .unwrap_or("");
        Err(Error::Backend(if detail.is_empty() {
            format!(
                "{what} failed with exit status {}",
                output
                    .exit_code
                    .map_or_else(|| "a signal".into(), |code| code.to_string())
            )
        } else {
            format!("{what}: {detail}")
        }))
    }

    /// Lists the entries of a remote directory (one name per line).
    pub async fn list_dir(&self, remote_path: &str) -> Result<FileListing> {
        check_remote_path(remote_path)?;
        let path = shell_quote(remote_path);
        let command = format!(
            "if [ -d {path} ]; then LC_ALL=C ls -A1 {path}; else printf 'not a directory\\n' >&2; exit 2; fi"
        );
        let what = format!("list {remote_path}");
        let output = self.file_run(&what, &command, 64 * 1024).await?;
        Ok(FileListing {
            entries: output
                .stdout
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
                .map(str::to_owned)
                .collect(),
            truncated: output.truncated,
        })
    }

    /// Reports whether a remote path is a file, directory or symlink and its size.
    pub async fn stat_path(&self, remote_path: &str) -> Result<RemoteFileInfo> {
        check_remote_path(remote_path)?;
        let path = shell_quote(remote_path);
        let command = format!(
            "if [ -L {path} ]; then kind=symlink; elif [ -d {path} ]; then kind=directory; elif [ -f {path} ]; then kind=file; else printf 'missing\\n' >&2; exit 3; fi; printf '%s\\n' \"$kind\"; if [ \"$kind\" = file ]; then wc -c < {path}; fi"
        );
        let what = format!("stat {remote_path}");
        let output = self.file_run(&what, &command, 256).await?;
        let mut lines = output.stdout.lines();
        let kind = lines.next().unwrap_or_default().trim().to_owned();
        let size = lines
            .next()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .and_then(|line| line.parse::<u64>().ok());
        Ok(RemoteFileInfo { kind, size })
    }

    /// Reads a remote file; `max_bytes` caps the text kept (1 byte to 1 MiB).
    pub async fn read_file(&self, remote_path: &str, max_bytes: usize) -> Result<FileContent> {
        check_remote_path(remote_path)?;
        let max_bytes = max_bytes.clamp(1, 1 << 20);
        let command = format!("cat {}", shell_quote(remote_path));
        let what = format!("read {remote_path}");
        let output = self.file_run(&what, &command, max_bytes).await?;
        let bytes = u64::try_from(output.stdout.len()).unwrap_or(u64::MAX);
        Ok(FileContent {
            text: output.stdout,
            bytes,
            truncated: output.truncated,
        })
    }

    /// Replaces a small remote file with `text` (at most 256 KiB, no NUL bytes).
    pub async fn write_file(&self, remote_path: &str, text: &str) -> Result<u64> {
        check_remote_path(remote_path)?;
        if text.contains('\0') {
            return Err(Error::InvalidArgument(
                "file text must not contain NUL bytes".into(),
            ));
        }
        if text.len() > MAX_WRITE_BYTES {
            return Err(Error::InvalidArgument(format!(
                "file text is {} bytes, more than the {MAX_WRITE_BYTES}-byte write limit",
                text.len()
            )));
        }
        let command = format!(
            "printf '%s' {} > {}",
            shell_quote(text),
            shell_quote(remote_path)
        );
        let what = format!("write {remote_path}");
        self.file_run(&what, &command, 256).await?;
        Ok(u64::try_from(text.len()).unwrap_or(u64::MAX))
    }

    /// Creates a remote directory and its parents.
    pub async fn make_dir(&self, remote_path: &str) -> Result<()> {
        check_remote_path(remote_path)?;
        let command = format!("mkdir -p {}", shell_quote(remote_path));
        let what = format!("mkdir {remote_path}");
        self.file_run(&what, &command, 256).await?;
        Ok(())
    }

    /// Removes a remote file, symlink or empty directory (never recursively).
    pub async fn remove_path(&self, remote_path: &str) -> Result<()> {
        check_remote_path(remote_path)?;
        let path = shell_quote(remote_path);
        let command = format!(
            "if [ -d {path} ] && [ ! -L {path} ]; then rmdir {path}; else rm -f {path}; fi"
        );
        let what = format!("remove {remote_path}");
        self.file_run(&what, &command, 256).await?;
        Ok(())
    }

    /// Renames or moves a remote path.
    pub async fn rename_path(&self, from: &str, to: &str) -> Result<()> {
        check_remote_path(from)?;
        check_remote_path(to)?;
        let command = format!("mv {} {}", shell_quote(from), shell_quote(to));
        let what = format!("rename {from} to {to}");
        self.file_run(&what, &command, 256).await?;
        Ok(())
    }

    /// Starts `ssh -N -L 127.0.0.1:<free port>:<remote_host>:<remote_port>`
    /// and returns once the local port accepts. The port is picked before ssh
    /// binds it, so another process can take it in between; ssh then exits
    /// (`ExitOnForwardFailure=yes`) and this returns its stderr as the error.
    pub async fn open_tunnel(&self, remote_host: &str, remote_port: u16) -> Result<Tunnel> {
        check_remote_host(remote_host)?;
        if remote_port == 0 {
            return Err(Error::InvalidArgument(
                "remote_port must not be 0".to_owned(),
            ));
        }
        let destination = &self.0.target.destination;
        let what = format!("ssh tunnel to {remote_host}:{remote_port} via {destination}");
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(Error::from_io)?;
        let local_port = listener.local_addr().map_err(Error::from_io)?.port();
        drop(listener);

        let forward = format!("127.0.0.1:{local_port}:{remote_host}:{remote_port}");
        let mut ssh = self.ssh()?;
        ssh.args(["-o", "ExitOnForwardFailure=yes", "-N", "-L"])
            .arg(&forward)
            .arg("--")
            .arg(destination);
        let mut child = ssh
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| spawn_error(&ssh, error))?;
        let mut stderr = Stream::start(
            child
                .stderr
                .take()
                .ok_or_else(|| Error::Backend("stderr was not piped".to_owned()))?,
            FAILURE_STDERR_BYTES,
        );

        let deadline = Instant::now() + TUNNEL_TIMEOUT;
        let exit = loop {
            if let Ok(Ok(_)) =
                time::timeout(TUNNEL_POLL, TcpStream::connect(("127.0.0.1", local_port))).await
            {
                return Ok(Tunnel {
                    local_port,
                    child,
                    stderr,
                });
            }
            tokio::select! {
                biased;
                status = child.wait() => break Some(status.map_err(Error::from_io)?),
                _ = time::sleep_until(deadline) => break None,
                _ = time::sleep(TUNNEL_POLL) => {}
            }
        };
        match exit {
            Some(status) => {
                let stderr = stderr.settle().await?;
                Err(failure(
                    &String::from_utf8_lossy(&stderr.data),
                    status.code(),
                    &what,
                ))
            }
            None => {
                let _ = child.kill().await;
                let _ = stderr.settle().await;
                Err(Error::Timeout(what))
            }
        }
    }

    /// `ssh` with the options every call shares, before any operand.
    fn ssh(&self) -> Result<Command> {
        base_command(&self.0.ssh, &[], &self.0.target)
    }

    fn scp(&self) -> Result<Command> {
        base_command(&self.0.scp, &["-B"], &self.0.target)
    }

    /// Resolves `local_name` under the transfer directory, refusing anything that could leave it.
    fn local_path(&self, local_name: &str) -> Result<PathBuf> {
        let reject = || {
            Error::InvalidArgument(format!(
                "local_name must be a relative file path without `..` inside the transfer directory: {local_name:?}"
            ))
        };
        let mut names = 0;
        for component in Path::new(local_name).components() {
            match component {
                Component::Normal(_) => names += 1,
                Component::CurDir => {}
                _ => return Err(reject()),
            }
        }
        if local_name.contains('\0') || names == 0 {
            return Err(reject());
        }
        let root = std::fs::canonicalize(&self.0.files_dir).map_err(Error::from_io)?;
        let path = root.join(local_name);
        if escapes(&root, &path).map_err(Error::from_io)? {
            return Err(reject());
        }
        Ok(path)
    }
}

/// Runs `scp` while watching the file it writes: a download that runs past
/// [`MAX_DOWNLOAD`] or past `max_bytes` is killed, and a partial file removed.
async fn limited_download(scp: &mut Command, local: &Path, max_bytes: u64) -> Result<Executed> {
    let stamp = std::fs::metadata(local)
        .ok()
        .and_then(|meta| meta.modified().ok());
    let growing = async {
        loop {
            time::sleep(DOWNLOAD_POLL).await;
            if file_len(local).is_ok_and(|len| len > max_bytes) {
                return Err(Error::InvalidArgument(format!(
                    "the download passed {max_bytes} bytes and was stopped"
                )));
            }
        }
    };
    let run = tokio::select! {
        run = execute(scp, Some(MAX_DOWNLOAD), FAILURE_STDERR_BYTES) => run,
        stopped = growing => stopped,
    };
    // A finished transfer is measured too, for a file that grew faster than the poll.
    let run = match run {
        Ok(run) if run.exit_code == Some(0) && file_len(local).is_ok_and(|len| len > max_bytes) => {
            Err(Error::InvalidArgument(format!(
                "the file is larger than {max_bytes} bytes and was not kept"
            )))
        }
        run => run,
    };
    let touched = std::fs::metadata(local)
        .ok()
        .and_then(|meta| meta.modified().ok());
    if run.is_err() && touched != stamp {
        let _ = std::fs::remove_file(local);
    }
    run
}

/// A live handle to one background SSH command.
#[derive(Debug, Clone)]
pub struct SshJob {
    inner: Arc<JobInner>,
}

#[derive(Debug)]
struct JobInner {
    command: String,
    stdout: Arc<Mutex<Captured>>,
    stderr: Arc<Mutex<Captured>>,
    status: Arc<Mutex<JobStatus>>,
    cancel: tokio::sync::watch::Sender<bool>,
    started: Instant,
}

#[derive(Debug, Default)]
struct JobStatus {
    finished: Option<FinishedJob>,
}

#[derive(Debug, Clone, Copy)]
struct FinishedJob {
    exit_code: Option<i32>,
    timed_out: bool,
    cancelled: bool,
    truncated: bool,
}

struct JobOutcome {
    exit_code: Option<i32>,
    timed_out: bool,
    cancelled: bool,
}

impl SshJob {
    pub fn command(&self) -> &str {
        &self.inner.command
    }

    pub fn snapshot(&self) -> JobSnapshot {
        let (stdout, out_truncated) = captured_text(&self.inner.stdout);
        let (stderr, err_truncated) = captured_text(&self.inner.stderr);
        let (running, exit_code, timed_out, cancelled, truncated) = match self.inner.status.lock() {
            Ok(status) => match status.finished {
                Some(finished) => (
                    false,
                    finished.exit_code,
                    finished.timed_out,
                    finished.cancelled,
                    finished.truncated,
                ),
                None => (true, None, false, false, out_truncated || err_truncated),
            },
            Err(_) => (false, None, false, false, out_truncated || err_truncated),
        };
        JobSnapshot {
            command: self.inner.command.clone(),
            running,
            exit_code,
            stdout,
            stderr,
            truncated,
            timed_out,
            cancelled,
            elapsed_ms: u64::try_from(self.inner.started.elapsed().as_millis()).unwrap_or(u64::MAX),
        }
    }

    /// Stops the job if it is still running.
    pub fn cancel(&self) {
        let _ = self.inner.cancel.send_replace(true);
    }
}

fn captured_text(buffer: &Arc<Mutex<Captured>>) -> (String, bool) {
    buffer.lock().map_or_else(
        |_| (String::new(), false),
        |captured| {
            (
                String::from_utf8_lossy(&captured.data).into_owned(),
                captured.truncated,
            )
        },
    )
}

/// A local port forwarded by a running `ssh -N -L` process. Dropping it kills that process.
#[derive(Debug)]
pub struct Tunnel {
    local_port: u16,
    child: Child,
    stderr: Stream,
}

impl Tunnel {
    pub fn local_port(&self) -> u16 {
        self.local_port
    }

    /// Stops the `ssh` process and waits until it and its output reader are gone.
    pub async fn close(mut self) {
        let _ = self.child.kill().await;
        self.stderr.task.abort();
        let _ = Pin::new(&mut self.stderr.task).await;
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        self.stderr.task.abort();
    }
}

/// Quotes `s` for a POSIX shell, for callers that assemble a command for
/// [`SshSession::run`] out of untrusted pieces. Transfer paths are not quoted:
/// see [`SshSession::upload`].
pub fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// `ARC_SSH` / `ARC_SCP` override a binary; otherwise it comes from `PATH`.
fn binary(variable: &str, default: &str) -> PathBuf {
    std::env::var_os(variable)
        .filter(|value| !value.is_empty())
        .map_or_else(|| PathBuf::from(default), PathBuf::from)
}

/// A command line for `binary`: `-o BatchMode=yes` comes first, so no later
/// option can turn prompting back on, and stdin is never a terminal.
fn base_command(binary: &Path, flags: &[&str], target: &SshTarget) -> Result<Command> {
    target.check()?;
    let mut command = Command::new(binary);
    command
        .args(flags)
        .arg("-o")
        .arg("BatchMode=yes")
        .stdin(Stdio::null())
        .kill_on_drop(true);
    for option in &target.options {
        command.arg("-o").arg(option);
    }
    command.arg("-o").arg(CONNECT_TIMEOUT);
    Ok(command)
}

/// Rejects a value that cannot become one `ssh` or `scp` argument.
fn check_arg(kind: &str, value: &str) -> Result<()> {
    if value.is_empty() || value.contains('\0') {
        return Err(Error::InvalidArgument(format!(
            "{kind} must not be empty or contain NUL bytes"
        )));
    }
    Ok(())
}

/// A remote path reaches scp verbatim. OpenSSH 9.0 and later send it over
/// SFTP, where shell quoting would become part of the name; older versions and
/// `-O` hand it to the remote shell, where these characters are inert.
fn check_remote_path(remote_path: &str) -> Result<()> {
    check_arg("remote_path", remote_path)?;
    let inert = |c: char| {
        c.is_ascii_alphanumeric()
            || matches!(c, '.' | '_' | '~' | '+' | '@' | ',' | ':' | '-' | '/')
    };
    if remote_path.starts_with('-') || !remote_path.chars().all(inert) {
        return Err(Error::InvalidArgument(format!(
            "remote_path may only contain ASCII letters, digits and `. _ ~ + @ , : - /`, and must not start with `-`: {remote_path:?}"
        )));
    }
    Ok(())
}

/// ssh parses the host of an `-L` specification itself, so it is passed
/// unquoted and has to be a plain name or address.
fn check_remote_host(remote_host: &str) -> Result<()> {
    let safe = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':');
    if remote_host.is_empty() || !remote_host.chars().all(safe) {
        return Err(Error::InvalidArgument(format!(
            "remote_host may only contain ASCII letters, digits and `. - _ :`: {remote_host:?}"
        )));
    }
    Ok(())
}

/// `true` when a symlink on the way to `path` leads out of `root`.
fn escapes(root: &Path, path: &Path) -> io::Result<bool> {
    let mut existing = path;
    loop {
        match std::fs::symlink_metadata(existing) {
            Ok(_) => break,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                existing = existing.parent().ok_or(error)?;
            }
            Err(error) => return Err(error),
        }
    }
    Ok(!std::fs::canonicalize(existing)?.starts_with(root))
}

/// Size of the regular file at `path`; anything else is an argument error.
fn file_len(path: &Path) -> Result<u64> {
    let metadata = std::fs::metadata(path).map_err(|error| {
        Error::InvalidArgument(format!(
            "{} is not a readable file: {error}",
            path.display()
        ))
    })?;
    if !metadata.is_file() {
        return Err(Error::InvalidArgument(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    Ok(metadata.len())
}

/// The start of one output stream, up to its cap.
#[derive(Debug, Default, Clone)]
struct Captured {
    data: Vec<u8>,
    truncated: bool,
}

impl Captured {
    fn push(&mut self, chunk: &[u8], cap: usize) {
        let kept = chunk.len().min(cap.saturating_sub(self.data.len()));
        self.data.extend_from_slice(&chunk[..kept]);
        self.truncated |= kept < chunk.len();
    }
}

/// One output pipe, drained by its own task into a shared buffer.
#[derive(Debug)]
struct Stream {
    buffer: Arc<Mutex<Captured>>,
    task: JoinHandle<Result<()>>,
}

impl Stream {
    fn start<R: AsyncRead + Unpin + Send + 'static>(reader: R, cap: usize) -> Self {
        let buffer = Arc::new(Mutex::new(Captured::default()));
        Self {
            buffer: Arc::clone(&buffer),
            task: tokio::spawn(drain(reader, cap, buffer)),
        }
    }

    /// Waits for EOF, giving up after [`READER_GRACE`], and returns what was captured.
    async fn settle(&mut self) -> Result<Captured> {
        match time::timeout(READER_GRACE, Pin::new(&mut self.task)).await {
            Ok(joined) => joined.map_err(|_| Error::Backend(READER_FAILED.into()))??,
            Err(_elapsed) => {
                self.task.abort();
                let _ = Pin::new(&mut self.task).await;
            }
        }
        self.buffer
            .lock()
            .map(|captured| captured.clone())
            .map_err(|_| Error::Backend(LOCK_POISONED.into()))
    }
}

/// Reads `reader` to EOF, keeping only the first `cap` bytes.
async fn drain<R: AsyncRead + Unpin>(
    mut reader: R,
    cap: usize,
    buffer: Arc<Mutex<Captured>>,
) -> Result<()> {
    let mut chunk = [0u8; 8192];
    loop {
        let read = match reader.read(&mut chunk).await {
            Ok(0) => return Ok(()),
            Ok(read) => read,
            Err(error) => return Err(Error::from_io(error)),
        };
        buffer
            .lock()
            .map_err(|_| Error::Backend(LOCK_POISONED.into()))?
            .push(&chunk[..read], cap);
    }
}

/// What a finished `ssh` or `scp` process produced.
#[derive(Debug)]
struct Executed {
    exit_code: Option<i32>,
    stdout: String,
    stderr: String,
    truncated: bool,
    timed_out: bool,
}

/// A started process with both output pipes being captured.
#[derive(Debug)]
struct Running {
    child: Child,
    stdout: Stream,
    stderr: Stream,
}

impl Running {
    fn start(command: &mut Command, cap: usize) -> Result<Self> {
        let mut child = command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| spawn_error(command, error))?;
        let unpiped = |stream: &str| Error::Backend(format!("{stream} was not piped"));
        Ok(Self {
            stdout: Stream::start(child.stdout.take().ok_or_else(|| unpiped("stdout"))?, cap),
            stderr: Stream::start(child.stderr.take().ok_or_else(|| unpiped("stderr"))?, cap),
            child,
        })
    }

    /// Waits for the process. Past `limit` it is killed and `timed_out` is
    /// set; the output gathered by then is kept.
    async fn finish(mut self, limit: Option<Duration>) -> Result<Executed> {
        let (exit_code, timed_out) = match limit {
            Some(limit) => match time::timeout(limit, self.child.wait()).await {
                Ok(status) => (status.map_err(Error::from_io)?.code(), false),
                Err(_elapsed) => {
                    let _ = self.child.kill().await;
                    (None, true)
                }
            },
            None => (
                self.child.wait().await.map_err(Error::from_io)?.code(),
                false,
            ),
        };
        let stdout = self.stdout.settle().await?;
        let stderr = self.stderr.settle().await?;
        Ok(Executed {
            exit_code,
            stdout: String::from_utf8_lossy(&stdout.data).into_owned(),
            stderr: String::from_utf8_lossy(&stderr.data).into_owned(),
            truncated: stdout.truncated || stderr.truncated,
            timed_out,
        })
    }
}

/// Starts `command` with both output streams captured and waits for it.
async fn execute(command: &mut Command, limit: Option<Duration>, cap: usize) -> Result<Executed> {
    Running::start(command, cap)?.finish(limit).await
}

/// Creates a directory, with its parents, readable by the gateway user only:
/// transfers may hold anything the device has.
fn private_dir(dir: &Path) -> Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    #[cfg(not(unix))]
    let _ = dir;
    builder.create(dir).map_err(Error::from_io)
}

/// A missing binary means this host cannot offer SSH; anything else is an I/O error.
fn spawn_error(command: &Command, error: io::Error) -> Error {
    if error.kind() == io::ErrorKind::NotFound {
        let program = command.as_std().get_program().to_string_lossy();
        Error::Unsupported("ssh", format!("{program} not found: {error}"))
    } else {
        Error::from_io(error)
    }
}

/// Recognises the failures ssh reports about itself. `None` leaves the
/// decision to the exit status.
fn classify(stderr: &str, what: &str) -> Option<Error> {
    let has = |patterns: &[&str]| patterns.iter().any(|pattern| stderr.contains(pattern));
    // ssh prints one of the first two forms when it cannot authenticate. A bare
    // "Permission denied" comes from scp or the command: a file problem.
    if has(&["Permission denied (", "Permission denied."])
        || has(&[
            "Host key verification failed",
            "REMOTE HOST IDENTIFICATION HAS CHANGED",
        ])
    {
        return Some(Error::AuthFailed(format!("{what}: {}", tail(stderr))));
    }
    if has(&[
        "Could not resolve hostname",
        "Connection refused",
        "Connection timed out",
        "No route to host",
        "Operation timed out",
    ]) {
        return Some(Error::ConnectionClosed(format!("{what}: {}", tail(stderr))));
    }
    None
}

/// The last [`STDERR_TAIL_CHARS`] characters of ssh's stderr.
fn tail(stderr: &str) -> String {
    let mut start = stderr.len().saturating_sub(STDERR_TAIL_CHARS);
    while !stderr.is_char_boundary(start) {
        start += 1;
    }
    stderr[start..].replace("\r\n", "\n").trim().to_owned()
}

/// The error a caller should see when `ssh` or `scp` exited unsuccessfully.
fn failure(stderr: &str, exit_code: Option<i32>, what: &str) -> Error {
    if let Some(error) = classify(stderr, what) {
        return error;
    }
    let tail = tail(stderr);
    let status = exit_code.map_or("a signal".to_owned(), |code| code.to_string());
    let reason = if tail.is_empty() {
        format!("it exited with {status}")
    } else {
        tail
    };
    // ssh exits with 255 whenever it could not run the command, e.g. the connection dropped.
    if exit_code == Some(255) {
        Error::ConnectionClosed(format!("{what}: {reason}"))
    } else {
        Error::Backend(format!("{what} failed: {reason}"))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn rejected<T: std::fmt::Debug>(result: Result<T>, what: &str) {
        assert!(
            matches!(result, Err(Error::InvalidArgument(_))),
            "{what:?} should be rejected, got {result:?}"
        );
    }

    #[test]
    fn shell_quote_wraps_and_escapes() {
        assert_eq!(shell_quote("a.txt"), "'a.txt'");
        assert_eq!(shell_quote("it's"), "'it'\\''s'");
        assert_eq!(shell_quote("$(rm -rf /)"), "'$(rm -rf /)'");
        assert_eq!(shell_quote(""), "''");
    }

    #[test]
    fn target_is_trimmed() {
        let target = SshTarget::new("  host\n").with_option("Port=2222");
        assert_eq!(target.destination, "host");
        assert_eq!(target.options, ["Port=2222"]);
        assert!(target.check().is_ok());
        rejected(SshTarget::new("  ").check(), "empty destination");
        rejected(
            SshTarget::new("host").with_option("").check(),
            "empty option",
        );
    }

    #[tokio::test]
    async fn local_name_must_stay_inside_the_transfer_directory() {
        let dir = tempfile::tempdir().unwrap();
        let session = SshSession::new(SshTarget::new("host"), dir.path());
        let root = std::fs::canonicalize(dir.path()).unwrap();
        for ok in ["a.txt", "sub/a.txt", "./a.txt", "a/./b/c"] {
            let path = session.local_path(ok).unwrap();
            assert!(path.starts_with(&root), "{ok} left the directory");
            assert!(path.ends_with(ok.trim_start_matches("./")), "{ok}");
        }
        for bad in [
            "",
            ".",
            "..",
            "a/..",
            "a/../b",
            "a/../../b",
            "/etc/passwd",
            "//x",
            "a\0b",
        ] {
            rejected(session.local_path(bad), bad);
        }
        rejected(session.upload("..", "x").await, "upload ..");
        rejected(
            session.download("x", "/etc/passwd").await,
            "download /etc/passwd",
        );
    }

    #[tokio::test]
    async fn upload_needs_an_existing_regular_file() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        let session = SshSession::with_binaries(
            SshTarget::new("host"),
            dir.path(),
            PathBuf::from("ssh"),
            PathBuf::from("scp"),
        );
        rejected(
            session.upload("missing.txt", "/tmp/a.txt").await,
            "missing file",
        );
        rejected(session.upload("sub", "/tmp/a.txt").await, "directory");
    }

    #[cfg(unix)]
    #[test]
    fn local_name_may_not_follow_a_symlink_out_of_the_transfer_directory() {
        let outside = tempfile::tempdir().unwrap();
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret"), b"x").unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("link")).unwrap();
        let session = SshSession::new(SshTarget::new("host"), dir.path());
        rejected(session.local_path("link/secret"), "symlinked directory");
        rejected(session.local_path("link"), "symlink itself");
    }

    #[test]
    fn remote_host_is_restricted_to_one_word() {
        for ok in ["localhost", "127.0.0.1", "::1", "db-1_internal.example"] {
            assert!(check_remote_host(ok).is_ok(), "{ok}");
        }
        for bad in ["", "a b", "host;rm", "$(x)", "a/b", "a\nb", "héllo"] {
            rejected(check_remote_host(bad), bad);
        }
    }

    #[test]
    fn remote_path_is_restricted_to_characters_no_shell_reads() {
        for ok in [
            "/tmp/a.txt",
            "~/a-b_c.d",
            "dir/sub,e+f@g",
            "C:/Users/andy/a.txt",
        ] {
            assert!(check_remote_path(ok).is_ok(), "{ok}");
        }
        for bad in [
            "", "-x", "a b", "a;b", "$(x)", "a'b", "a\"b", "a\\b", "a|b", "a\nb", "*.log",
        ] {
            rejected(check_remote_path(bad), bad);
        }
    }

    #[test]
    fn ssh_failures_are_classified_from_stderr() {
        for stderr in [
            "andy@h: Permission denied (publickey).",
            "andy@h: Permission denied.",
            "No ED25519 host key is known for h.\nHost key verification failed.",
            "WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!",
        ] {
            assert!(
                matches!(classify(stderr, "x"), Some(Error::AuthFailed(_))),
                "{stderr:?}"
            );
        }
        for stderr in [
            "ssh: Could not resolve hostname nope: nodename nor servname provided, or not known",
            "ssh: connect to host 10.0.0.1 port 22: Connection refused",
            "ssh: connect to host 10.0.0.1 port 22: Connection timed out",
            "ssh: connect to host 10.0.0.1 port 22: No route to host",
            "ssh: connect to host 10.0.0.1 port 22: Operation timed out",
        ] {
            assert!(
                matches!(classify(stderr, "x"), Some(Error::ConnectionClosed(_))),
                "{stderr:?}"
            );
        }
        for stderr in [
            "",
            "scp: dest open \"ro/x.txt\": Permission denied\nscp: failed to upload file a",
        ] {
            assert!(classify(stderr, "x").is_none(), "{stderr:?}");
        }
    }

    #[test]
    fn failure_quotes_the_end_of_stderr() {
        let stderr = "x".repeat(2000) + "ssh: connect to host h port 22: Connection refused";
        match failure(&stderr, Some(255), "ssh command on h") {
            Error::ConnectionClosed(message) => {
                assert!(message.starts_with("ssh command on h: "));
                assert!(message.ends_with("Connection refused"));
                assert_eq!(
                    message.len(),
                    "ssh command on h: ".len() + STDERR_TAIL_CHARS
                );
            }
            error => panic!("unexpected error {error:?}"),
        }
        assert!(matches!(
            failure("", Some(255), "ssh command on h"),
            Error::ConnectionClosed(_)
        ));
        assert!(matches!(
            failure(
                "scp: stat x: No such file or directory",
                Some(1),
                "scp download from h:x"
            ),
            Error::Backend(_)
        ));
        assert!(matches!(
            failure("", None, "scp upload to h:x"),
            Error::Backend(_)
        ));
        // scp ends its messages with CRLF; the message keeps plain lines.
        match classify(
            "andy@h: Permission denied (publickey).\r\nscp: Connection closed",
            "scp upload to h:x",
        ) {
            Some(Error::AuthFailed(message)) => assert_eq!(
                message,
                "scp upload to h:x: andy@h: Permission denied (publickey).\nscp: Connection closed"
            ),
            other => panic!("unexpected error {other:?}"),
        }
    }

    #[test]
    fn captured_output_keeps_the_head_up_to_the_cap() {
        let mut captured = Captured::default();
        captured.push(b"abcd", 4);
        assert!(!captured.truncated);
        captured.push(b"efg", 4);
        assert_eq!(captured.data, b"abcd");
        assert!(captured.truncated);
        let mut captured = Captured::default();
        captured.push(b"abc", 0);
        assert!(captured.data.is_empty());
        assert!(captured.truncated);
    }

    #[tokio::test]
    async fn missing_binary_is_unsupported() {
        let dir = tempfile::tempdir().unwrap();
        let session = SshSession::with_binaries(
            SshTarget::new("host"),
            dir.path(),
            PathBuf::from("/nonexistent/arc-ssh-test"),
            PathBuf::from("scp"),
        );
        match session.check().await {
            Err(Error::Unsupported("ssh", message)) => {
                assert!(message.contains("/nonexistent/arc-ssh-test"), "{message}")
            }
            other => panic!("unexpected result {other:?}"),
        }
    }

    #[cfg(unix)]
    fn fake_bin(dir: &Path, name: &str, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;

        let path = dir.join(name);
        // With ARC_FAKE_PROBE set the script does nothing: the helper runs it
        // until the kernel accepts it, because some CI disks answer "Text file
        // busy" (ETXTBSY) for a script that was written a moment ago.
        std::fs::write(
            &path,
            format!("#!/bin/sh\n[ -n \"${{ARC_FAKE_PROBE:-}}\" ] && exit 0\n{body}\n"),
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        for _ in 0..200 {
            match std::process::Command::new(&path)
                .env("ARC_FAKE_PROBE", "1")
                .status()
            {
                Ok(_) => break,
                Err(error) if error.raw_os_error() == Some(26) => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("{}: {error}", path.display()),
            }
        }
        path
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn run_passes_the_command_as_one_argument_after_the_shared_options() {
        let dir = tempfile::tempdir().unwrap();
        let ssh = fake_bin(
            dir.path(),
            "ssh",
            r#"for arg in "$@"; do printf '%s\n' "$arg"; done"#,
        );
        let session = SshSession::with_binaries(
            SshTarget::new(" host ").with_option("Port=2222"),
            dir.path(),
            ssh,
            PathBuf::from("scp"),
        );
        let output = session
            .run("echo a; echo $(b)  c", Duration::from_secs(5), 1 << 16)
            .await
            .unwrap();
        assert_eq!(output.exit_code, Some(0));
        assert!(!output.timed_out && !output.truncated);
        assert_eq!(
            output.stdout.lines().collect::<Vec<_>>(),
            [
                "-o",
                "BatchMode=yes",
                "-o",
                "Port=2222",
                "-o",
                "ConnectTimeout=10",
                "--",
                "host",
                "echo a; echo $(b)  c",
            ]
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn transfers_pass_the_remote_operand_verbatim() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.txt"), b"data").unwrap();
        let argv = dir.path().join("argv");
        let scp = fake_bin(
            dir.path(),
            "scp",
            &format!(
                "printf '%s\\n' \"$@\" > '{}'\nfor arg; do case $arg in /*) [ -e \"$arg\" ] || : > \"$arg\";; esac; done",
                argv.display()
            ),
        );
        let session = SshSession::with_binaries(
            SshTarget::new("host"),
            dir.path(),
            PathBuf::from("ssh"),
            scp,
        );
        session.upload("a.txt", "/tmp/a.txt").await.unwrap();
        let local = std::fs::canonicalize(dir.path()).unwrap();
        assert_eq!(
            std::fs::read_to_string(&argv).unwrap(),
            format!(
                "-B\n-o\nBatchMode=yes\n-o\nConnectTimeout=10\n--\n{}\nhost:/tmp/a.txt\n",
                local.join("a.txt").display()
            )
        );
        session.download("/tmp/a.txt", "sub/b.txt").await.unwrap();
        let local = local.join("sub/b.txt");
        assert_eq!(
            std::fs::read_to_string(&argv).unwrap(),
            format!(
                "-B\n-o\nBatchMode=yes\n-o\nConnectTimeout=10\n--\nhost:/tmp/a.txt\n{}\n",
                local.display()
            )
        );
        assert!(local.is_file());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn execute_reads_both_streams_together_and_caps_them() {
        let dir = tempfile::tempdir().unwrap();
        // 128 KiB on each stream, more than a pipe holds, so the streams have to drain concurrently.
        let program = fake_bin(
            dir.path(),
            "both",
            "printf '%131072s\\n' a\nprintf '%131072s\\n' b >&2\nprintf 'tail\\n'\nexit 3",
        );
        let mut command = Command::new(&program);
        command.stdin(Stdio::null());
        let run = execute(&mut command, Some(Duration::from_secs(10)), 10)
            .await
            .unwrap();
        assert_eq!(run.exit_code, Some(3));
        assert!(!run.timed_out);
        assert!(run.truncated);
        assert_eq!(run.stdout, " ".repeat(10));
        assert_eq!(run.stderr, " ".repeat(10));

        let run = execute(&mut command, Some(Duration::from_secs(10)), 400_000)
            .await
            .unwrap();
        assert!(!run.truncated);
        assert_eq!(run.stdout.len(), 131073 + "tail\n".len());
        assert_eq!(run.stderr.len(), 131073);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn finish_kills_a_process_that_exceeds_its_limit() {
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("pid");
        // The pid file appears after the first line was written, so the test
        // knows the process has started before its limit begins.
        let program = fake_bin(
            dir.path(),
            "slow",
            &format!(
                "printf 'partial\\n'\necho $$ > '{}'\nexec sleep 30",
                pid_file.display()
            ),
        );
        let mut command = Command::new(&program);
        command.stdin(Stdio::null());
        let running = Running::start(&mut command, 1 << 16).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while !pid_file.exists() {
            assert!(Instant::now() < deadline, "the process never started");
            time::sleep(Duration::from_millis(10)).await;
        }
        let run = running
            .finish(Some(Duration::from_millis(300)))
            .await
            .unwrap();
        assert!(run.timed_out);
        assert_eq!(run.exit_code, None);
        assert_eq!(run.stdout, "partial\n");
        let pid = std::fs::read_to_string(&pid_file).unwrap();
        let mut alive = Command::new("sh");
        alive.args(["-c", &format!("kill -0 {}", pid.trim())]);
        let alive = alive.status().await;
        assert!(
            !matches!(alive, Ok(status) if status.success()),
            "still running"
        );
    }

    #[test]
    fn ssh_options_are_limited_to_a_safe_allowlist() {
        let mut target = SshTarget::new("box");
        for option in [
            "Port=2222",
            "IdentityFile=/keys/id",
            "StrictHostKeyChecking=no",
            "Ciphers=a,b,c",
            "port=2222",
            "UserKnownHostsFile=/config/known_hosts",
        ] {
            target = target.with_option(option);
        }
        assert!(target.check().is_ok());
        for option in [
            "ProxyCommand=sh -c id",
            "proxycommand=sh -c id",
            "BatchMode=no",
            "LocalCommand=id",
            "PermitLocalCommand=yes",
            "ProxyJump=other",
            "ForwardAgent=yes",
            "RemoteCommand=id",
            "IdentityAgent=/tmp/sock",
            "PKCS11Provider=/lib/evil.so",
            "ControlPath=/tmp/sock",
            "SendEnv=LANG",
            "-oProxyCommand=id",
        ] {
            assert!(
                SshTarget::new("box").with_option(option).check().is_err(),
                "{option}"
            );
        }
    }

    #[test]
    fn an_option_list_splits_only_before_an_allowed_key() {
        let target = SshTarget::new("box").with_option_list(
            " Port=2222, IdentityFile=/keys/id ,Ciphers=a,b,c,StrictHostKeyChecking=no",
        );
        assert_eq!(
            target.options,
            [
                "Port=2222",
                "IdentityFile=/keys/id",
                "Ciphers=a,b,c",
                "StrictHostKeyChecking=no",
            ]
        );
        assert!(target.check().is_ok());
        // A comma inside a value only splits when an allowed key follows it.
        let target = SshTarget::new("box").with_option_list("IdentityFile=/a,b/c,port=2222");
        assert_eq!(target.options, ["IdentityFile=/a,b/c", "port=2222"]);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_download_past_the_limit_is_discarded() {
        let dir = tempfile::tempdir().unwrap();
        // The last argument is the local file: write 2 MiB and succeed.
        let scp = fake_bin(
            dir.path(),
            "scp",
            r#"for last; do :; done; dd if=/dev/zero of="$last" bs=65536 count=32 2>/dev/null"#,
        );
        let session = SshSession::with_binaries(
            SshTarget::new("host"),
            dir.path(),
            PathBuf::from("ssh"),
            scp,
        );
        let local = session.local_path("big.bin").unwrap();
        let err = match session
            .download_with("remote/big.bin", "big.bin", 1 << 20)
            .await
        {
            Err(error) => error,
            Ok(_) => panic!("the download was not refused"),
        };
        assert!(matches!(err, Error::InvalidArgument(_)), "{err}");
        assert!(!local.exists(), "the partial file was kept");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn background_jobs_stream_output_cancel_and_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let ssh = fake_bin(
            dir.path(),
            "ssh-once",
            r#"printf 'first\n'; sleep 0.15; printf 'second\n' >&2; exit 4"#,
        );
        let session = SshSession::with_binaries(
            SshTarget::new("host"),
            dir.path(),
            ssh,
            PathBuf::from("scp"),
        );
        let job = session
            .start_job("do-work", 1024, Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(job.command(), "do-work");
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let snapshot = job.snapshot();
            if !snapshot.running {
                assert_eq!(snapshot.exit_code, Some(4));
                assert_eq!(snapshot.stdout, "first\n");
                assert_eq!(snapshot.stderr, "second\n");
                assert!(!snapshot.truncated && !snapshot.cancelled && !snapshot.timed_out);
                break;
            }
            assert!(Instant::now() < deadline, "job did not finish in time");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        let sleeper = fake_bin(
            dir.path(),
            "ssh-sleep",
            "printf 'started\\n'; exec sleep 30",
        );
        let session = SshSession::with_binaries(
            SshTarget::new("host"),
            dir.path(),
            sleeper.clone(),
            PathBuf::from("scp"),
        );
        let job = session
            .start_job("sleep", 1024, Duration::from_secs(30))
            .await
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while job.snapshot().stdout.is_empty() {
            assert!(Instant::now() < deadline, "job never wrote output");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        job.cancel();
        loop {
            let snapshot = job.snapshot();
            if !snapshot.running {
                assert!(snapshot.cancelled);
                assert!(!snapshot.timed_out);
                assert_eq!(snapshot.exit_code, None);
                break;
            }
            assert!(Instant::now() < deadline, "job was not cancelled");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        let session = SshSession::with_binaries(
            SshTarget::new("host"),
            dir.path(),
            sleeper,
            PathBuf::from("scp"),
        );
        let job = session
            .start_job("sleep", 1024, Duration::from_millis(150))
            .await
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let snapshot = job.snapshot();
            if !snapshot.running {
                assert!(snapshot.timed_out);
                assert!(!snapshot.cancelled);
                break;
            }
            assert!(Instant::now() < deadline, "job did not time out");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn file_operations_send_safe_remote_commands() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("command");
        let ssh = fake_bin(
            dir.path(),
            "ssh",
            &format!(
                r#"for last; do :; done
printf '%s' "$last" > '{}'
case "$last" in
  *"ls -A1"*) printf 'one\ntwo\n' ;;
  *"wc -c"*) printf 'file\n12\n' ;;
  *"cat "*) printf 'hello' ;;
esac"#,
                log.display()
            ),
        );
        let session = SshSession::with_binaries(
            SshTarget::new("host"),
            dir.path(),
            ssh,
            PathBuf::from("scp"),
        );
        let listing = session.list_dir("/tmp/x").await.unwrap();
        assert_eq!(listing.entries, ["one", "two"]);
        assert!(!listing.truncated);
        assert!(
            std::fs::read_to_string(&log)
                .unwrap()
                .contains("LC_ALL=C ls -A1 '/tmp/x'")
        );

        let info = session.stat_path("/tmp/f").await.unwrap();
        assert_eq!(info.kind, "file");
        assert_eq!(info.size, Some(12));
        assert!(
            std::fs::read_to_string(&log)
                .unwrap()
                .contains("wc -c < '/tmp/f'")
        );

        let content = session.read_file("/tmp/f", 1024).await.unwrap();
        assert_eq!(content.text, "hello");
        assert_eq!(content.bytes, 5);
        assert!(!content.truncated);

        let bytes = session.write_file("/tmp/f", "it's $(x)").await.unwrap();
        assert_eq!(bytes, 9);
        let command = std::fs::read_to_string(&log).unwrap();
        assert!(
            command.contains("printf '%s' 'it'\\''s $(x)' > '/tmp/f'"),
            "{command}"
        );

        session.make_dir("/tmp/d").await.unwrap();
        assert!(
            std::fs::read_to_string(&log)
                .unwrap()
                .contains("mkdir -p '/tmp/d'")
        );
        session.remove_path("/tmp/f").await.unwrap();
        assert!(
            std::fs::read_to_string(&log)
                .unwrap()
                .contains("rmdir '/tmp/f'")
        );
        session.rename_path("/tmp/f", "/tmp/g").await.unwrap();
        assert!(
            std::fs::read_to_string(&log)
                .unwrap()
                .contains("mv '/tmp/f' '/tmp/g'")
        );

        assert!(matches!(
            session.list_dir("/tmp/bad;path").await,
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            session.write_file("/tmp/f", "a\0b").await,
            Err(Error::InvalidArgument(_))
        ));
        let big = "x".repeat(MAX_WRITE_BYTES + 1);
        assert!(matches!(
            session.write_file("/tmp/f", &big).await,
            Err(Error::InvalidArgument(_))
        ));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn file_operations_report_remote_failures() {
        let dir = tempfile::tempdir().unwrap();
        let ssh = fake_bin(dir.path(), "ssh", "printf 'missing\\n' >&2\nexit 2");
        let session = SshSession::with_binaries(
            SshTarget::new("host"),
            dir.path(),
            ssh,
            PathBuf::from("scp"),
        );
        let err = session.list_dir("/tmp/x").await.unwrap_err();
        assert!(
            matches!(&err, Error::Backend(message) if message.contains("missing")),
            "{err}"
        );
    }

    #[test]
    fn ssh_protocol_endpoint_builds_a_validated_target() {
        let mut endpoint = Endpoint {
            protocol: arc_core::Protocol::Ssh,
            host: "box".into(),
            port: Some(2222),
            username: Some("alice".into()),
            password: None,
            options: std::collections::BTreeMap::from([(
                "ssh_options".into(),
                "IdentityFile=/keys/id,StrictHostKeyChecking=no".into(),
            )]),
        };
        let target = target_from_endpoint(&endpoint).unwrap();
        assert_eq!(target.destination, "alice@box");
        assert_eq!(
            target.options,
            [
                "Port=2222",
                "IdentityFile=/keys/id",
                "StrictHostKeyChecking=no"
            ]
        );
        // Without a user name the destination is just the host.
        endpoint.username = None;
        endpoint.port = None;
        endpoint.options.clear();
        assert_eq!(target_from_endpoint(&endpoint).unwrap().destination, "box");
        // An option that could run a program is refused.
        endpoint
            .options
            .insert("ssh_options".into(), "ProxyCommand=id".into());
        assert!(matches!(
            target_from_endpoint(&endpoint),
            Err(Error::InvalidArgument(_))
        ));
        endpoint.options.clear();
        endpoint.username = Some("alice smith".into());
        assert!(matches!(
            target_from_endpoint(&endpoint),
            Err(Error::InvalidArgument(_))
        ));
        endpoint.username = None;
        endpoint.host = "-box".into();
        assert!(matches!(
            target_from_endpoint(&endpoint),
            Err(Error::InvalidArgument(_))
        ));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn ssh_backend_checks_and_closes_without_a_display() {
        use arc_core::backend::SessionBackend;
        let dir = tempfile::tempdir().unwrap();
        let ssh = fake_bin(dir.path(), "ssh", "exit 0");
        let session = SshSession::with_binaries(
            SshTarget::new("host"),
            dir.path(),
            ssh,
            PathBuf::from("scp"),
        );
        let backend = Arc::new(SshBackend::new(session, "host".into()));
        assert!(backend.frame().is_none());
        backend.connect().await.unwrap();
        assert!(matches!(
            backend.refresh(Duration::from_secs(1)).await,
            Err(Error::Unsupported("ssh", _))
        ));
        assert!(matches!(
            backend.displays().await,
            Err(Error::Unsupported("ssh", _))
        ));
        assert!(
            tokio::time::timeout(Duration::from_millis(50), backend.wait_until_closed())
                .await
                .is_err()
        );
        backend.disconnect().await;
        tokio::time::timeout(Duration::from_secs(1), backend.wait_until_closed())
            .await
            .unwrap();
    }
}
