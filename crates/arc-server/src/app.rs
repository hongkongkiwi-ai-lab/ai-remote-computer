//! Shared state: device store, policy and sessions, attributed to agents.
//!
//! Each session can carry an SSH companion for its device (options `ssh` and
//! `ssh_options`): it provides `terminal` and file transfers, and for VNC,
//! Screen Sharing and RDP devices the display connection itself runs through
//! its tunnel.

use std::collections::HashMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arc_core::Protocol;
use arc_core::backend::{BackendFileOp, Endpoint};
use arc_core::coords::Rect;
use arc_core::error::{Error, Result};
use arc_core::{Frame, SessionHandle, SessionManager, StepRecord};
use arc_ocr::{OcrEngine, TextBox, center, draw_marks, find};
use arc_policy::{Capability, Policy};
use arc_ssh::{
    CommandOutput, Direction, FileTransfer, JobSnapshot, SshJob, SshSession, SshTarget, Tunnel,
    target_from_endpoint,
};
use arc_store::{DeviceStore, DeviceSummary};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;

use crate::approval::{ApprovalQuestion, Refusal, ask_blocking};
use crate::audit::{AuditEntry, AuditLog};

/// Who is asking. Comes from `--agent` (stdio) or a bearer token (HTTP).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Agent {
    pub name: String,
}

impl Agent {
    pub fn new(name: impl Into<String>) -> Self {
        Self { name: name.into() }
    }
}

/// Non-display capabilities a device gets through its SSH companion.
struct Companion {
    ssh: Arc<SshSession>,
    /// Kept alive with the session; dropping it closes the tunnel.
    _tunnel: Option<Tunnel>,
}

/// Human handoff pause state for a session.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HandoffState {
    pub paused: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requested_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub since_ms: Option<u64>,
}

struct SessionMeta {
    agent: Agent,
    endpoint: Endpoint,
    companion: Option<Arc<Companion>>,
    handoff: HandoffState,
}

/// One located word or phrase, in frame pixels.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct TextMatch {
    pub text: String,
    /// 0.0..=1.0, as reported by the OCR engine.
    pub confidence: f32,
    /// Bounding box on the remote display.
    pub rect: Rect,
    /// Centre of the box: where a click lands.
    pub x: i32,
    pub y: i32,
}

/// What text recognition found on one frame.
#[derive(Debug, Clone, PartialEq, Serialize, JsonSchema)]
pub struct TextMatches {
    pub generation: u64,
    pub frame_width: u32,
    pub frame_height: u32,
    /// Best first: top to bottom, then left to right.
    pub matches: Vec<TextMatch>,
}

/// The matches together with the frame they were found on.
#[derive(Debug, Clone)]
pub struct FoundText {
    pub frame: Frame,
    pub matches: TextMatches,
}

/// Postconditions checked after `input` or `click_text`, once the action ran.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct Expectation {
    /// Wait until OCR sees this text on screen.
    pub text: Option<String>,
    /// Wait until OCR no longer sees this text on screen.
    pub absent: Option<String>,
    /// Match a whole word or phrase instead of a substring.
    pub exact: Option<bool>,
    /// Require at least this fraction (0-1) of the screen to have changed.
    pub min_change_ratio: Option<f64>,
    /// Seconds to wait for `text` and `absent` (default 10, at most 300).
    pub timeout_s: Option<f64>,
}

impl Expectation {
    /// Rejects an empty expectation or non-finite thresholds before any input runs.
    pub fn validate(&self) -> Result<()> {
        if self.text.is_none() && self.absent.is_none() && self.min_change_ratio.is_none() {
            return Err(Error::InvalidArgument(
                "expect needs at least one of text, absent or min_change_ratio".into(),
            ));
        }
        for (name, value) in [("text", &self.text), ("absent", &self.absent)] {
            if let Some(value) = value
                && value.trim().is_empty()
            {
                return Err(Error::InvalidArgument(format!(
                    "expect.{name} must not be empty"
                )));
            }
        }
        if let Some(ratio) = self.min_change_ratio
            && (!ratio.is_finite() || !(0.0..=1.0).contains(&ratio))
        {
            return Err(Error::InvalidArgument(
                "expect.min_change_ratio must be between 0 and 1".into(),
            ));
        }
        if let Some(timeout) = self.timeout_s
            && (!timeout.is_finite() || timeout < 0.0)
        {
            return Err(Error::InvalidArgument(
                "expect.timeout_s must be 0 or more".into(),
            ));
        }
        Ok(())
    }
}

/// What the postconditions of an action found.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ExpectationReport {
    pub passed: bool,
    pub elapsed_ms: u64,
    /// Matches for the text or absent check that ran, if any.
    pub matches: Vec<TextMatch>,
    /// Which condition did not hold; `None` when `passed`.
    pub failure: Option<String>,
}

/// All text on the screen, grouped into lines, without an image.
#[derive(Debug, Clone, PartialEq, Serialize, JsonSchema)]
pub struct DigestLine {
    pub text: String,
    pub confidence: f32,
    pub rect: Rect,
    pub x: i32,
    pub y: i32,
}

#[derive(Debug, Clone, PartialEq, Serialize, JsonSchema)]
pub struct ScreenDigest {
    pub generation: u64,
    pub frame_width: u32,
    pub frame_height: u32,
    /// The lines joined by newlines, reading order.
    pub text: String,
    pub lines: Vec<DigestLine>,
}

/// What [`App::file_manage`] does on an SSH device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FileAction {
    List,
    Stat,
    Read,
    Write,
    Mkdir,
    Remove,
    Rename,
}

impl FileAction {
    pub fn label(self) -> &'static str {
        match self {
            FileAction::List => "list",
            FileAction::Stat => "stat",
            FileAction::Read => "read",
            FileAction::Write => "write",
            FileAction::Mkdir => "mkdir",
            FileAction::Remove => "remove",
            FileAction::Rename => "rename",
        }
    }

    pub fn is_mutating(self) -> bool {
        !matches!(self, FileAction::List | FileAction::Stat | FileAction::Read)
    }
}

/// Result of one file management action; only the fields of that action are set.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct FileReport {
    pub action: FileAction,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entries: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub truncated: Option<bool>,
}

/// Request for [`App::file_manage`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct FileRequest {
    pub action: FileAction,
    pub path: String,
    #[serde(default)]
    pub to: Option<String>,
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub max_bytes: Option<usize>,
}

impl FileReport {
    fn new(action: FileAction, path: &str) -> Self {
        Self {
            action,
            path: Some(path.to_owned()),
            to: None,
            entries: None,
            kind: None,
            size: None,
            text: None,
            bytes: None,
            truncated: None,
        }
    }
}

/// What a wait for a screen change found.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct ChangeReport {
    /// `true` when the screen changed within the timeout.
    pub changed: bool,
    /// Generation of the newest frame.
    pub generation: u64,
    /// Fraction of pixels that differ from the frame at the start of the wait.
    pub changed_ratio: Option<f64>,
    /// Bounding box of the changed pixels, in frame pixels.
    pub bounds: Option<Rect>,
    pub elapsed_ms: u64,
}

/// State shared by every transport.
#[derive(Clone)]
pub struct App {
    pub sessions: Arc<SessionManager>,
    pub devices: Arc<DeviceStore>,
    pub policy: Arc<Policy>,
    /// The only local directory file transfers may touch.
    pub files_dir: Arc<PathBuf>,
    /// Default parent directory for recordings.
    pub recordings_dir: Arc<PathBuf>,
    pub ocr: Option<Arc<dyn OcrEngine>>,
    pub audit: Option<Arc<AuditLog>>,
    meta: Arc<Mutex<HashMap<String, SessionMeta>>>,
    idempotency: IdempotencyCache,
    jobs: Arc<Mutex<HashMap<String, JobEntry>>>,
}

struct JobEntry {
    agent: Agent,
    session: String,
    job: JobKind,
}

enum JobKind {
    Ssh(SshJob),
    Backend(Arc<BackendJob>),
}

impl JobKind {
    fn snapshot(&self) -> JobSnapshot {
        match self {
            JobKind::Ssh(job) => job.snapshot(),
            JobKind::Backend(job) => job.snapshot(),
        }
    }

    fn cancel(&self) {
        match self {
            JobKind::Ssh(job) => job.cancel(),
            JobKind::Backend(job) => job.cancel(),
        }
    }
}

struct BackendJob {
    started: Instant,
    state: Mutex<JobSnapshot>,
    task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl BackendJob {
    fn start(
        handle: Arc<SessionHandle>,
        command: String,
        timeout: Duration,
        max_output_bytes: usize,
    ) -> Arc<Self> {
        let initial = JobSnapshot {
            command: command.clone(),
            running: true,
            exit_code: None,
            stdout: String::new(),
            stderr: String::new(),
            truncated: false,
            timed_out: false,
            cancelled: false,
            elapsed_ms: 0,
        };
        let job = Arc::new(Self {
            started: Instant::now(),
            state: Mutex::new(initial),
            task: Mutex::new(None),
        });
        let worker = job.clone();
        let join = tokio::spawn(async move {
            let result = handle.terminal(&command, timeout, max_output_bytes).await;
            let elapsed_ms = worker.started.elapsed().as_millis() as u64;
            if let Ok(mut state) = worker.state.lock() {
                if state.cancelled {
                    return;
                }
                state.running = false;
                state.elapsed_ms = elapsed_ms;
                match result {
                    Ok(out) => {
                        state.exit_code = Some(out.exit_code);
                        state.stdout = out.stdout;
                        state.stderr = out.stderr;
                        state.truncated = out.truncated;
                        state.timed_out = out.timed_out;
                    }
                    Err(err) => {
                        state.stderr = err.to_string();
                    }
                }
            }
        });
        if let Ok(mut task) = job.task.lock() {
            *task = Some(join);
        }
        job
    }

    fn snapshot(&self) -> JobSnapshot {
        let mut snapshot = self
            .state
            .lock()
            .map(|s| s.clone())
            .unwrap_or_else(|_| JobSnapshot {
                command: String::new(),
                running: false,
                exit_code: None,
                stdout: String::new(),
                stderr: "terminal job state lock poisoned".into(),
                truncated: false,
                timed_out: false,
                cancelled: false,
                elapsed_ms: self.started.elapsed().as_millis() as u64,
            });
        if snapshot.running {
            snapshot.elapsed_ms = self.started.elapsed().as_millis() as u64;
        }
        snapshot
    }

    fn cancel(&self) {
        if let Ok(mut state) = self.state.lock()
            && state.running
        {
            state.running = false;
            state.cancelled = true;
            state.elapsed_ms = self.started.elapsed().as_millis() as u64;
        }
        if let Ok(mut task) = self.task.lock()
            && let Some(handle) = task.take()
        {
            handle.abort();
        }
    }
}

/// Running jobs kept per session; finished ones are pruned on the next start.
const MAX_TERMINAL_JOBS: usize = 16;
/// Maximum file size transferred natively via a backend (e.g. WinRM SOAP).
const MAX_NATIVE_DOWNLOAD_BYTES: u64 = 16 * 1024 * 1024;
static NEXT_JOB: AtomicU64 = AtomicU64::new(1);

/// Result of starting, polling or cancelling a background SSH command.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct TerminalJobReport {
    pub job_id: String,
    pub command: String,
    pub running: bool,
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
    pub timed_out: bool,
    pub cancelled: bool,
    pub elapsed_ms: u64,
}

/// One completed idempotent result and when it finished.
struct CachedResult {
    at: Instant,
    value: Value,
}

type IdempotencySlot = Arc<tokio::sync::Mutex<Option<CachedResult>>>;
type IdempotencyCache = Arc<Mutex<HashMap<String, IdempotencySlot>>>;

/// Idempotent results kept per agent, action, target and key.
const IDEMPOTENCY_CAP: usize = 64;
const IDEMPOTENCY_TTL: Duration = Duration::from_secs(600);

impl App {
    pub fn new(
        sessions: Arc<SessionManager>,
        devices: Arc<DeviceStore>,
        policy: Arc<Policy>,
    ) -> Self {
        Self {
            sessions,
            devices,
            policy,
            files_dir: Arc::new(std::env::temp_dir().join("arc-files")),
            recordings_dir: Arc::new(std::env::temp_dir().join("arc-recordings")),
            ocr: None,
            audit: None,
            meta: Arc::new(Mutex::new(HashMap::new())),
            idempotency: Arc::new(Mutex::new(HashMap::new())),
            jobs: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn with_files_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.files_dir = Arc::new(dir.into());
        self
    }

    pub fn with_recordings_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.recordings_dir = Arc::new(dir.into());
        self
    }

    pub fn with_ocr(mut self, engine: Arc<dyn OcrEngine>) -> Self {
        self.ocr = Some(engine);
        self
    }

    pub fn with_audit(mut self, audit: AuditLog) -> Self {
        self.audit = Some(Arc::new(audit));
        self
    }

    /// Applies the policy for one request.
    pub fn check(&self, agent: &Agent, device: Option<&str>, capability: Capability) -> Result<()> {
        self.policy
            .check(&agent.name, device, capability)
            .map_err(|denial| Error::AccessDenied {
                agent: agent.name.clone(),
                reason: denial.reason,
            })
    }

    /// Asks the approval endpoint when the capability needs one. `summary` is
    /// what a reviewer reads; `arguments` is the raw call for context.
    pub async fn approve(
        &self,
        agent: &Agent,
        device: &str,
        capability: Capability,
        summary: &str,
        action: &str,
        arguments: &Value,
    ) -> Result<()> {
        if !self
            .policy
            .access(&agent.name)
            .approval
            .contains(&capability)
        {
            return Ok(());
        }
        let Some(config) = self.policy.approval.clone() else {
            return Err(self.refused(agent, Refusal::NotConfigured));
        };
        let question = ApprovalQuestion {
            agent: agent.name.clone(),
            device: device.to_string(),
            capability,
            summary: summary.to_string(),
        };
        let (action, arguments) = (action.to_string(), arguments.clone());
        let outcome = tokio::task::spawn_blocking(move || {
            ask_blocking(&config, question, &action, &arguments)
        })
        .await
        .unwrap_or_else(|join_error| {
            Err(Refusal::Unusable(format!(
                "the approval task failed: {join_error}"
            )))
        });
        match outcome {
            Ok(()) => Ok(()),
            Err(refusal) => Err(self.refused(agent, refusal)),
        }
    }

    fn refused(&self, agent: &Agent, refusal: Refusal) -> Error {
        Error::AccessDenied {
            agent: agent.name.clone(),
            reason: format!("approval required: {refusal}"),
        }
    }

    /// Devices the agent may connect to.
    pub fn visible_devices(&self, agent: &Agent) -> Vec<DeviceSummary> {
        let allowed = self
            .policy
            .visible_devices(&agent.name, &self.devices.names());
        self.devices
            .list()
            .into_iter()
            .filter(|device| allowed.contains(&device.name))
            .collect()
    }

    fn lock_meta(&self) -> Result<std::sync::MutexGuard<'_, HashMap<String, SessionMeta>>> {
        self.meta
            .lock()
            .map_err(|_| Error::Backend("session metadata lock poisoned".into()))
    }

    fn idempotency_slot(&self, key: String) -> Result<IdempotencySlot> {
        let mut map = self
            .idempotency
            .lock()
            .map_err(|_| Error::Backend("idempotency cache lock poisoned".into()))?;
        let now = Instant::now();
        let stale: Vec<String> = map
            .iter()
            .filter_map(|(name, slot)| {
                let state = slot.try_lock().ok()?;
                state
                    .as_ref()
                    .filter(|cached| now.duration_since(cached.at) >= IDEMPOTENCY_TTL)
                    .map(|_| name.clone())
            })
            .collect();
        for name in stale {
            map.remove(&name);
        }
        if map.len() >= IDEMPOTENCY_CAP && !map.contains_key(&key) {
            let mut completed: Vec<(Instant, String)> = map
                .iter()
                .filter_map(|(name, slot)| {
                    let state = slot.try_lock().ok()?;
                    let cached = state.as_ref()?;
                    Some((cached.at, name.clone()))
                })
                .collect();
            completed.sort_by_key(|(at, _)| *at);
            for (_, name) in completed {
                if map.len() < IDEMPOTENCY_CAP {
                    break;
                }
                map.remove(&name);
            }
        }
        let slot = map
            .entry(key)
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(None)))
            .clone();
        Ok(slot)
    }

    /// Runs a destructive action once per `idempotency_key` and replays its
    /// stored result for repeats, including concurrent repeats.
    pub async fn idempotent<T>(
        &self,
        agent: &Agent,
        action: &str,
        target: &str,
        key: Option<&str>,
        run: impl Future<Output = Result<T>> + Send,
    ) -> Result<T>
    where
        T: Serialize + DeserializeOwned + Send,
    {
        let Some(key) = key else {
            return run.await;
        };
        let key = key.trim();
        if key.is_empty() {
            return Err(Error::InvalidArgument(
                "`idempotency_key` must not be empty".into(),
            ));
        }
        if key.chars().count() > 200 {
            return Err(Error::InvalidArgument(
                "`idempotency_key` must be at most 200 characters".into(),
            ));
        }
        let slot_key = format!("{}\u{1f}{action}\u{1f}{target}\u{1f}{key}", agent.name);
        let slot = self.idempotency_slot(slot_key)?;
        let mut guard = slot.lock().await;
        if let Some(cached) = guard.as_ref() {
            if cached.at.elapsed() < IDEMPOTENCY_TTL {
                return serde_json::from_value(cached.value.clone()).map_err(|error| {
                    Error::Backend(format!("caching an idempotent result: {error}"))
                });
            }
            *guard = None;
        }
        let result = run.await?;
        let value = serde_json::to_value(&result)
            .map_err(|error| Error::Backend(format!("caching an idempotent result: {error}")))?;
        *guard = Some(CachedResult {
            at: Instant::now(),
            value,
        });
        Ok(result)
    }

    /// Opens a session to a saved device or an ad-hoc endpoint, reusing a live
    /// session to the same target when the agent already has one.
    ///
    /// With an `ssh` option the session gets an SSH companion. For VNC and
    /// Screen Sharing devices the display connection is tunnelled through it,
    /// so the display never crosses the network in plain text.
    pub async fn connect(
        &self,
        agent: &Agent,
        device: Option<&str>,
        endpoint: Option<Endpoint>,
    ) -> Result<Arc<SessionHandle>> {
        let endpoint = match (device, endpoint) {
            (Some(name), _) => {
                self.check(agent, Some(name), Capability::Connect)?;
                self.devices
                    .endpoint(name)
                    .map_err(|_| Error::DeviceNotFound(name.to_string()))?
            }
            (None, Some(endpoint)) => {
                // Ad-hoc endpoints bypass the device allowlist, so only agents
                // with unrestricted device access may use them.
                self.check(agent, None, Capability::Connect)?;
                if self.policy.access(&agent.name).devices.is_some() {
                    return Err(Error::AccessDenied {
                        agent: agent.name.clone(),
                        reason:
                            "connect to ad-hoc endpoints; this agent is limited to named devices"
                                .into(),
                    });
                }
                // An SSH companion runs the gateway's `ssh`, and `binary` names
                // the RustDesk sidecar program: only an operator who saved the
                // device may configure what runs on this machine.
                if ["ssh", "ssh_options", "binary"]
                    .iter()
                    .any(|key| endpoint.option(key).is_some())
                {
                    return Err(Error::InvalidArgument(
                        "an ad-hoc endpoint may not set `ssh`, `ssh_options` or `binary`; save the device to use them".into(),
                    ));
                }
                endpoint
            }
            (None, None) => {
                return Err(Error::InvalidArgument(
                    "provide either `device` or `endpoint`".into(),
                ));
            }
        };
        let address = endpoint.address();
        // One live session controls a target at a time. Another agent waits
        // for it to close; the owner is named without revealing its session id.
        let blocked = {
            let metas = self.lock_meta()?;
            metas.iter().find_map(|(id, meta)| {
                let other_active = meta.agent != *agent
                    && meta.endpoint.address() == address
                    && self
                        .sessions
                        .get(id)
                        .is_ok_and(|handle| handle.state().is_active());
                other_active.then(|| meta.agent.name.clone())
            })
        };
        if let Some(owner) = blocked {
            return Err(Error::AccessDenied {
                agent: agent.name.clone(),
                reason: format!(
                    "take control of {address}: agent {owner:?} already has an active session; use another device or wait for that session to close"
                ),
            });
        }
        let live = {
            let metas = self.lock_meta()?;
            metas
                .iter()
                .find(|(id, meta)| {
                    meta.agent == *agent
                        && meta.endpoint.address() == address
                        && self
                            .sessions
                            .get(id)
                            .is_ok_and(|handle| handle.state().is_connected())
                })
                .map(|(id, _)| id.clone())
        };
        if let Some(id) = live {
            return self.sessions.get(&id);
        }
        let companion = match ssh_target(&endpoint)? {
            Some(target) => {
                if endpoint.protocol == Protocol::Rustdesk {
                    return Err(Error::Unsupported(
                        "rustdesk",
                        "an SSH companion on a RustDesk device".into(),
                    ));
                }
                let ssh = Arc::new(SshSession::new(target, &*self.files_dir));
                if matches!(
                    endpoint.protocol,
                    Protocol::Vnc | Protocol::Ard | Protocol::Rdp
                ) {
                    let port = endpoint.effective_port().unwrap_or(5900);
                    let tunnel = ssh.open_tunnel(&endpoint.host, port).await?;
                    Some(Arc::new(Companion {
                        ssh,
                        _tunnel: Some(tunnel),
                    }))
                } else {
                    Some(Arc::new(Companion { ssh, _tunnel: None }))
                }
            }
            None => None,
        };
        let dialled = match &companion {
            Some(companion)
                if matches!(
                    endpoint.protocol,
                    Protocol::Vnc | Protocol::Ard | Protocol::Rdp
                ) =>
            {
                Endpoint {
                    host: "127.0.0.1".into(),
                    port: companion._tunnel.as_ref().map(Tunnel::local_port),
                    ..endpoint.clone()
                }
            }
            _ => endpoint.clone(),
        };
        let connected = self.sessions.connect(dialled).await;
        self.forget_evicted();
        let handle = connected?;
        let mut unclaimed = Unclaimed {
            handle: handle.clone(),
            armed: true,
        };
        self.lock_meta()?.insert(
            handle.id.clone(),
            SessionMeta {
                agent: agent.clone(),
                endpoint,
                companion,
                handoff: HandoffState::default(),
            },
        );
        unclaimed.armed = false;
        Ok(handle)
    }

    /// Drops what the app keeps for sessions the manager no longer lists: a
    /// failed session is evicted there by the next connect, which also stops
    /// its SSH tunnel.
    fn forget_evicted(&self) {
        let live: Vec<String> = self
            .sessions
            .list()
            .into_iter()
            .map(|summary| summary.id)
            .collect();
        if let Ok(mut metas) = self.lock_meta() {
            metas.retain(|id, _| live.iter().any(|live| live == id));
        }
        if let Ok(mut jobs) = self.lock_jobs() {
            jobs.retain(|_, entry| live.iter().any(|live| live == &entry.session));
        }
    }

    /// A session the agent opened.
    pub fn session(&self, agent: &Agent, id: &str) -> Result<Arc<SessionHandle>> {
        let handle = self.sessions.get(id)?;
        if self.owner(id).as_ref() != Some(agent) {
            return Err(Error::AccessDenied {
                agent: agent.name.clone(),
                reason: format!("use session {id}"),
            });
        }
        Ok(handle)
    }

    /// Sessions the agent opened.
    pub fn sessions_of(&self, agent: &Agent) -> Vec<arc_core::SessionSummary> {
        let owned: Vec<String> = self
            .lock_meta()
            .map(|metas| {
                metas
                    .iter()
                    .filter(|(_, meta)| meta.agent == *agent)
                    .map(|(id, _)| id.clone())
                    .collect()
            })
            .unwrap_or_default();
        self.sessions
            .list()
            .into_iter()
            .filter(|summary| owned.contains(&summary.id))
            .collect()
    }

    /// The device's address (or ID) a session points at.
    pub fn target(&self, id: &str) -> String {
        self.lock_meta()
            .ok()
            .and_then(|metas| metas.get(id).map(|meta| meta.endpoint.address()))
            .unwrap_or_else(|| id.to_string())
    }

    /// The saved device a session was opened for, if any.
    fn device_name(&self, id: &str) -> Option<String> {
        let endpoint = self
            .lock_meta()
            .ok()
            .and_then(|metas| metas.get(id).map(|meta| meta.endpoint.clone()))?;
        self.devices
            .list()
            .into_iter()
            .find(|device| {
                device.host == endpoint.host
                    && device.port == endpoint.effective_port()
                    && device.protocol == endpoint.protocol
            })
            .map(|device| device.name)
    }

    /// Policy check for a capability on one of the agent's sessions.
    pub fn check_session(
        &self,
        agent: &Agent,
        id: &str,
        capability: Capability,
    ) -> Result<Arc<SessionHandle>> {
        let handle = self.session(agent, id)?;
        let device = self.device_name(id);
        // A session for a saved device keeps its grant only while that device
        // exists: an agent limited to named devices may not keep using a
        // device that was deleted or re-addressed meanwhile.
        if device.is_none() && self.policy.access(&agent.name).devices.is_some() {
            return Err(Error::AccessDenied {
                agent: agent.name.clone(),
                reason: "use this session: it is no longer bound to a saved device".into(),
            });
        }
        self.check(agent, device.as_deref(), capability)?;
        if matches!(
            capability,
            Capability::Input | Capability::Terminal | Capability::FileTransfer
        ) {
            self.check_not_paused(agent, id)?;
        }
        Ok(handle)
    }

    /// Rejects mutating actions while a session is paused for human handoff.
    pub fn check_not_paused(&self, agent: &Agent, id: &str) -> Result<()> {
        let handoff = self
            .lock_meta()?
            .get(id)
            .map(|meta| meta.handoff.clone())
            .unwrap_or_default();
        if handoff.paused {
            let reason = handoff
                .reason
                .as_deref()
                .unwrap_or("human operator has control");
            return Err(Error::AccessDenied {
                agent: agent.name.clone(),
                reason: format!("session {id} is paused for human handoff: {reason}"),
            });
        }
        Ok(())
    }

    /// Returns the current human handoff state for a session.
    pub fn handoff_status(&self, agent: &Agent, id: &str) -> Result<HandoffState> {
        let _ = self.session(agent, id)?;
        Ok(self
            .lock_meta()?
            .get(id)
            .map(|meta| meta.handoff.clone())
            .unwrap_or_default())
    }

    /// Pauses agent input, terminal, file-transfer, and clipboard-write calls on a session
    /// so a human operator can take over safely.
    pub fn request_handoff(
        &self,
        agent: &Agent,
        id: &str,
        reason: Option<String>,
    ) -> Result<HandoffState> {
        let _ = self.session(agent, id)?;
        let since_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .ok();
        let state = HandoffState {
            paused: true,
            reason: reason.and_then(|r| {
                let trimmed = r.trim().to_string();
                (!trimmed.is_empty()).then_some(trimmed)
            }),
            requested_by: Some(agent.name.clone()),
            since_ms,
        };
        if let Some(meta) = self.lock_meta()?.get_mut(id) {
            meta.handoff = state.clone();
        }
        Ok(state)
    }

    /// Clears a human handoff pause so the agent can resume acting on the session.
    pub fn resume_handoff(&self, agent: &Agent, id: &str) -> Result<HandoffState> {
        let _ = self.session(agent, id)?;
        let state = HandoffState::default();
        if let Some(meta) = self.lock_meta()?.get_mut(id) {
            meta.handoff = state.clone();
        }
        Ok(state)
    }

    /// Queries DOM elements matching a CSS selector on a DOM-capable session (e.g. CDP).
    pub async fn dom_query(
        &self,
        agent: &Agent,
        id: &str,
        selector: &str,
    ) -> Result<serde_json::Value> {
        let handle = self.check_session(agent, id, Capability::Screenshot)?;
        handle.dom_query(selector).await
    }

    /// Captures a simplified accessibility / DOM tree snapshot on a DOM-capable session.
    pub async fn ax_snapshot(
        &self,
        agent: &Agent,
        id: &str,
    ) -> Result<Vec<arc_core::backend::DomNode>> {
        let handle = self.check_session(agent, id, Capability::Screenshot)?;
        handle.ax_snapshot().await
    }

    /// Navigates the active page on a DOM-capable session to `url`.
    pub async fn dom_navigate(
        &self,
        agent: &Agent,
        id: &str,
        url: &str,
    ) -> Result<serde_json::Value> {
        let handle = self.check_session(agent, id, Capability::Input)?;
        self.check_not_paused(agent, id)?;
        handle.dom_navigate(url).await
    }

    /// Evaluates a JavaScript expression in the active page on a DOM-capable session.
    pub async fn dom_eval(
        &self,
        agent: &Agent,
        id: &str,
        expression: &str,
        await_promise: bool,
    ) -> Result<serde_json::Value> {
        let handle = self.check_session(agent, id, Capability::Input)?;
        self.check_not_paused(agent, id)?;
        handle.dom_eval(expression, await_promise).await
    }

    /// Connects a closed or failed session again, keeping its id. The policy
    /// is applied to the saved device, as for every other call.
    pub async fn reconnect(&self, agent: &Agent, id: &str) -> Result<arc_core::SessionSummary> {
        self.check_session(agent, id, Capability::Manage)?;
        self.check(agent, self.device_name(id).as_deref(), Capability::Connect)?;
        Ok(self.sessions.reconnect(id).await?.summary())
    }

    /// Closes a session and drops its SSH companion.
    pub async fn close(&self, agent: &Agent, id: &str) -> Result<()> {
        self.session(agent, id)?;
        self.lock_meta()?.remove(id);
        if let Ok(mut jobs) = self.lock_jobs() {
            let removed: Vec<String> = jobs
                .iter()
                .filter(|(_, entry)| entry.session == id)
                .map(|(job_id, _)| job_id.clone())
                .collect();
            for job_id in removed {
                if let Some(entry) = jobs.remove(&job_id) {
                    entry.job.cancel();
                }
            }
        }
        self.sessions.close(id).await
    }

    /// Closes every session the agent opened. Returns how many.
    pub async fn close_all(&self, agent: &Agent) -> usize {
        let ids: Vec<String> = self
            .lock_meta()
            .map(|mut metas| {
                let ids: Vec<String> = metas
                    .iter()
                    .filter(|(_, meta)| meta.agent == *agent)
                    .map(|(id, _)| id.clone())
                    .collect();
                for id in &ids {
                    metas.remove(id);
                }
                ids
            })
            .unwrap_or_default();
        if let Ok(mut jobs) = self.lock_jobs() {
            let removed: Vec<String> = jobs
                .iter()
                .filter(|(_, entry)| entry.agent == *agent)
                .map(|(job_id, _)| job_id.clone())
                .collect();
            for job_id in removed {
                if let Some(entry) = jobs.remove(&job_id) {
                    entry.job.cancel();
                }
            }
        }
        for id in &ids {
            let _ = self.sessions.close(id).await;
        }
        ids.len()
    }

    /// Checks that this agent may run `command` on the device's terminal,
    /// including its terminal allow/deny globs.
    pub fn check_terminal(&self, agent: &Agent, id: &str, command: &str) -> Result<()> {
        let _ = self.check_session(agent, id, Capability::Terminal)?;
        self.policy
            .check_terminal(&agent.name, command)
            .map_err(|denial| Error::AccessDenied {
                agent: agent.name.clone(),
                reason: denial.reason,
            })
    }

    /// Checks that this agent may transfer a file at `remote`, including its file allow/deny globs.
    pub fn check_file(&self, agent: &Agent, id: &str, remote: &str) -> Result<()> {
        let _ = self.check_session(agent, id, Capability::FileTransfer)?;
        self.policy
            .check_file(&agent.name, remote)
            .map_err(|denial| Error::AccessDenied {
                agent: agent.name.clone(),
                reason: denial.reason,
            })
    }

    /// Runs one command on the device over SSH, or directly on the backend
    /// (e.g. WinRM) when the backend reports native `terminal` capability.
    pub async fn terminal(
        &self,
        agent: &Agent,
        id: &str,
        command: &str,
        timeout: Duration,
        max_output_bytes: usize,
    ) -> Result<CommandOutput> {
        self.check_terminal(agent, id, command)?;
        let handle = self.check_session(agent, id, Capability::Terminal)?;
        let companion = self
            .lock_meta()?
            .get(id)
            .and_then(|meta| meta.companion.clone());
        if let Some(companion) = companion {
            return companion.ssh.run(command, timeout, max_output_bytes).await;
        }
        if handle.backend().capabilities().terminal {
            let out = handle.terminal(command, timeout, max_output_bytes).await?;
            return Ok(CommandOutput {
                command: command.to_owned(),
                exit_code: Some(out.exit_code),
                stdout: out.stdout,
                stderr: out.stderr,
                truncated: out.truncated,
                timed_out: out.timed_out,
                duration_ms: out.duration_ms,
            });
        }
        Err(Error::Unsupported(
            "ssh",
            format!("device {} has no `ssh` option", self.target(id)),
        ))
    }

    /// Starts one background command on the device over SSH, or directly on a
    /// backend with native `terminal` capability (e.g. WinRM), keeping a handle
    /// in the gateway for polling or cancelling.
    pub async fn terminal_start(
        &self,
        agent: &Agent,
        id: &str,
        command: &str,
        timeout: Duration,
        max_output_bytes: usize,
    ) -> Result<TerminalJobReport> {
        self.check_terminal(agent, id, command)?;
        let handle = self.check_session(agent, id, Capability::Terminal)?;
        let companion = self
            .lock_meta()?
            .get(id)
            .and_then(|meta| meta.companion.clone());
        let use_native = companion.is_none() && handle.backend().capabilities().terminal;
        if companion.is_none() && !use_native {
            return Err(Error::Unsupported(
                "ssh",
                format!("device {} has no `ssh` option", self.target(id)),
            ));
        }
        {
            let mut jobs = self.lock_jobs()?;
            let finished: Vec<String> = jobs
                .iter()
                .filter(|(_, entry)| {
                    entry.agent == *agent && entry.session == id && !entry.job.snapshot().running
                })
                .map(|(job_id, _)| job_id.clone())
                .collect();
            for job_id in finished {
                jobs.remove(&job_id);
            }
            let active = jobs
                .values()
                .filter(|entry| entry.agent == *agent && entry.session == id)
                .count();
            if active >= MAX_TERMINAL_JOBS {
                return Err(Error::InvalidArgument(format!(
                    "too many running terminal jobs for this session (limit {MAX_TERMINAL_JOBS})"
                )));
            }
        }
        let job = if let Some(companion) = companion {
            JobKind::Ssh(
                companion
                    .ssh
                    .start_job(command, max_output_bytes, timeout)
                    .await?,
            )
        } else {
            JobKind::Backend(BackendJob::start(
                handle,
                command.to_owned(),
                timeout,
                max_output_bytes,
            ))
        };
        let snapshot = job.snapshot();
        let job_id = format!(
            "j-{:x}-{:x}",
            unix_millis(),
            NEXT_JOB.fetch_add(1, Ordering::Relaxed)
        );
        self.lock_jobs()?.insert(
            job_id.clone(),
            JobEntry {
                agent: agent.clone(),
                session: id.to_owned(),
                job,
            },
        );
        Ok(job_report(job_id, snapshot))
    }

    /// Polls one background terminal job owned by this agent and session.
    pub fn terminal_status(
        &self,
        agent: &Agent,
        id: &str,
        job_id: &str,
    ) -> Result<TerminalJobReport> {
        let job = self.terminal_job(agent, id, job_id)?;
        Ok(job_report(job_id.to_owned(), job.snapshot()))
    }

    /// Cancels one background terminal job if it is still running.
    pub fn terminal_cancel(
        &self,
        agent: &Agent,
        id: &str,
        job_id: &str,
    ) -> Result<TerminalJobReport> {
        let job = self.terminal_job(agent, id, job_id)?;
        job.cancel();
        Ok(job_report(job_id.to_owned(), job.snapshot()))
    }

    fn terminal_job(&self, agent: &Agent, id: &str, job_id: &str) -> Result<JobKind> {
        let _ = self.check_session(agent, id, Capability::Terminal)?;
        let jobs = self.lock_jobs()?;
        jobs.get(job_id)
            .filter(|entry| entry.agent == *agent && entry.session == id)
            .map(|entry| match &entry.job {
                JobKind::Ssh(job) => JobKind::Ssh(job.clone()),
                JobKind::Backend(job) => JobKind::Backend(job.clone()),
            })
            .ok_or_else(|| {
                Error::InvalidArgument(format!(
                    "terminal job {job_id:?} was not found in session {id:?}"
                ))
            })
    }

    fn lock_jobs(&self) -> Result<std::sync::MutexGuard<'_, HashMap<String, JobEntry>>> {
        self.jobs
            .lock()
            .map_err(|_| Error::Backend("terminal jobs lock poisoned".into()))
    }

    /// Resolves `local_name` under `files_dir`, refusing traversal or symlink escapes.
    fn resolve_local_file(&self, local_name: &str) -> Result<PathBuf> {
        let reject = || {
            Error::InvalidArgument(format!(
                "local_name must be a relative file path without `..` inside the transfer directory: {local_name:?}"
            ))
        };
        let mut names = 0;
        for component in Path::new(local_name).components() {
            match component {
                std::path::Component::Normal(_) => names += 1,
                std::path::Component::CurDir => {}
                _ => return Err(reject()),
            }
        }
        if local_name.contains('\0') || names == 0 {
            return Err(reject());
        }
        let root = std::fs::canonicalize(&*self.files_dir).map_err(Error::from_io)?;
        let path = root.join(local_name);
        if local_escapes(&root, &path).map_err(Error::from_io)? {
            return Err(reject());
        }
        Ok(path)
    }

    /// Copies one file between the transfer directory and the device.
    pub async fn file_transfer(
        &self,
        agent: &Agent,
        id: &str,
        direction: Direction,
        local: &str,
        remote: &str,
    ) -> Result<FileTransfer> {
        self.check_file(agent, id, remote)?;
        let handle = self.check_session(agent, id, Capability::FileTransfer)?;
        let companion = self
            .lock_meta()?
            .get(id)
            .and_then(|meta| meta.companion.clone());
        if let Some(companion) = companion {
            return match direction {
                Direction::Upload => companion.ssh.upload(local, remote).await,
                Direction::Download => companion.ssh.download(remote, local).await,
            };
        }
        if !handle.backend().capabilities().file_transfer {
            return Err(Error::Unsupported(
                "ssh",
                format!("device {} has no `ssh` option", self.target(id)),
            ));
        }
        match direction {
            Direction::Upload => {
                let local_path = self.resolve_local_file(local)?;
                let meta = std::fs::metadata(&local_path).map_err(|error| {
                    Error::InvalidArgument(format!(
                        "{} is not a readable file: {error}",
                        local_path.display()
                    ))
                })?;
                if !meta.is_file() {
                    return Err(Error::InvalidArgument(format!(
                        "{} is not a regular file",
                        local_path.display()
                    )));
                }
                let bytes = std::fs::read(&local_path).map_err(Error::from_io)?;
                let transferred = handle.file_upload(remote, &bytes).await?;
                Ok(FileTransfer {
                    direction,
                    local: local_path,
                    remote: remote.to_owned(),
                    bytes: transferred,
                })
            }
            Direction::Download => {
                std::fs::create_dir_all(&*self.files_dir).map_err(Error::from_io)?;
                let local_path = self.resolve_local_file(local)?;
                let bytes = handle
                    .file_download(remote, MAX_NATIVE_DOWNLOAD_BYTES)
                    .await?;
                if let Some(parent) = local_path.parent() {
                    std::fs::create_dir_all(parent).map_err(Error::from_io)?;
                }
                let root = std::fs::canonicalize(&*self.files_dir).map_err(Error::from_io)?;
                if local_escapes(&root, &local_path).map_err(Error::from_io)? {
                    return Err(Error::InvalidArgument(format!(
                        "local_name escapes transfer directory: {local:?}"
                    )));
                }
                std::fs::write(&local_path, &bytes).map_err(Error::from_io)?;
                Ok(FileTransfer {
                    direction,
                    local: local_path,
                    remote: remote.to_owned(),
                    bytes: bytes.len() as u64,
                })
            }
        }
    }

    /// Manages one remote path over the device's SSH companion or native
    /// backend (list, stat, read, write, mkdir, remove or rename). File
    /// allow/deny globs apply to every path this touches.
    pub async fn file_manage(
        &self,
        agent: &Agent,
        id: &str,
        request: FileRequest,
    ) -> Result<FileReport> {
        let path = request.path.trim();
        if path.is_empty() {
            return Err(Error::InvalidArgument("`path` must not be empty".into()));
        }
        self.check_file(agent, id, path)?;
        if let Some(to) = request.to.as_deref().map(str::trim)
            && !to.is_empty()
        {
            self.check_file(agent, id, to)?;
        }
        let (action, to) = (request.action, request.to.as_deref());
        let handle = self.check_session(agent, id, Capability::FileTransfer)?;
        let companion = self
            .lock_meta()?
            .get(id)
            .and_then(|meta| meta.companion.clone());
        let mut report = FileReport::new(action, path);
        if let Some(companion) = companion {
            let ssh = &companion.ssh;
            match action {
                FileAction::List => {
                    let listing = ssh.list_dir(path).await?;
                    report.entries = Some(listing.entries);
                    report.truncated = Some(listing.truncated);
                }
                FileAction::Stat => {
                    let info = ssh.stat_path(path).await?;
                    report.kind = Some(info.kind);
                    report.size = info.size;
                }
                FileAction::Read => {
                    let content = ssh
                        .read_file(path, request.max_bytes.unwrap_or(64 * 1024))
                        .await?;
                    report.text = Some(content.text);
                    report.bytes = Some(content.bytes);
                    report.truncated = Some(content.truncated);
                }
                FileAction::Write => {
                    let text = request.text.as_deref().ok_or_else(|| {
                        Error::InvalidArgument("`text` is required for write".into())
                    })?;
                    report.bytes = Some(ssh.write_file(path, text).await?);
                }
                FileAction::Mkdir => ssh.make_dir(path).await?,
                FileAction::Remove => ssh.remove_path(path).await?,
                FileAction::Rename => {
                    let to = to
                        .map(str::trim)
                        .filter(|to| !to.is_empty())
                        .ok_or_else(|| {
                            Error::InvalidArgument("`to` is required for rename".into())
                        })?;
                    ssh.rename_path(path, to).await?;
                    report.to = Some(to.to_owned());
                }
            }
            return Ok(report);
        }
        if !handle.backend().capabilities().file_transfer {
            return Err(Error::Unsupported(
                "ssh",
                format!("device {} has no `ssh` option", self.target(id)),
            ));
        }
        let op = match action {
            FileAction::List => BackendFileOp::List,
            FileAction::Stat => BackendFileOp::Stat,
            FileAction::Read => BackendFileOp::Read {
                max_bytes: request.max_bytes.unwrap_or(64 * 1024),
            },
            FileAction::Write => {
                let text = request
                    .text
                    .ok_or_else(|| Error::InvalidArgument("`text` is required for write".into()))?;
                BackendFileOp::Write { text }
            }
            FileAction::Mkdir => BackendFileOp::Mkdir,
            FileAction::Remove => BackendFileOp::Remove,
            FileAction::Rename => {
                let to = to
                    .map(str::trim)
                    .filter(|to| !to.is_empty())
                    .ok_or_else(|| Error::InvalidArgument("`to` is required for rename".into()))?;
                BackendFileOp::Rename { to: to.to_owned() }
            }
        };
        let res = handle.file_manage(path, op).await?;
        report.entries = res.entries;
        report.kind = res.kind;
        report.size = res.size;
        report.text = res.text;
        report.bytes = res.bytes;
        report.truncated = res.truncated;
        report.to = res.to;
        Ok(report)
    }

    /// The session's recent actions.
    pub fn history(&self, agent: &Agent, id: &str) -> Result<Vec<StepRecord>> {
        Ok(self.session(agent, id)?.history())
    }

    /// Starts, or restarts, a recording. Returns its directory and whether a
    /// recording was already running.
    pub fn start_recording(
        &self,
        agent: &Agent,
        id: &str,
        dir: Option<PathBuf>,
    ) -> Result<(PathBuf, bool)> {
        // A recording is a stream of screenshots, so it needs that capability.
        let handle = self.check_session(agent, id, Capability::Screenshot)?;
        let dir = self.recording_dir(id, dir)?;
        handle.start_recording(Some(dir))
    }

    /// The directory a recording goes to: a new one under the recordings
    /// directory, or a subdirectory of it named by the caller. Each level is
    /// created and resolved in turn, so a symlink inside cannot lead out.
    fn recording_dir(&self, id: &str, dir: Option<PathBuf>) -> Result<PathBuf> {
        let default = || self.recordings_dir.join(format!("{}-{id}", unix_millis()));
        let Some(dir) = dir else {
            return Ok(default());
        };
        let (mut names, mut relative) = (0, !dir.is_absolute());
        for component in dir.components() {
            match component {
                std::path::Component::Normal(_) => names += 1,
                std::path::Component::CurDir => {}
                _ => relative = false,
            }
        }
        if !relative || names == 0 {
            return Err(Error::InvalidArgument(
                "`dir` must be a relative subdirectory of the recordings directory".into(),
            ));
        }
        std::fs::create_dir_all(&*self.recordings_dir).map_err(Error::from_io)?;
        let root = self.recordings_dir.canonicalize().map_err(Error::from_io)?;
        let mut path = root.clone();
        for name in dir.components() {
            if let std::path::Component::Normal(name) = name {
                path.push(name);
                if private_dir(&path).is_ok() || path.is_dir() {
                    let resolved = path.canonicalize().map_err(Error::from_io)?;
                    if !resolved.starts_with(&root) {
                        return Err(Error::InvalidArgument(
                            "`dir` leads outside the recordings directory".into(),
                        ));
                    }
                }
            }
        }
        Ok(path)
    }

    pub fn stop_recording(&self, agent: &Agent, id: &str) -> Result<Option<PathBuf>> {
        Ok(self.session(agent, id)?.stop_recording())
    }

    /// Waits for the screen to change and reports how much it did, compared
    /// with the frame that was current when the wait began.
    pub async fn wait_for_change(
        &self,
        agent: &Agent,
        id: &str,
        timeout: Duration,
        min_change_ratio: Option<f64>,
    ) -> Result<ChangeReport> {
        let handle = self.check_session(agent, id, Capability::Screenshot)?;
        let waited = Instant::now();
        let before = handle.frame();
        let frame = handle.wait_for_change(timeout, min_change_ratio).await?;
        let (changed, ratio, bounds) = match (&before, &frame) {
            (Some(before), Some(frame)) if frame.generation > before.generation => {
                let diff = arc_core::image::diff(before, frame);
                (true, Some(diff.changed_ratio), diff.bounds)
            }
            _ => (false, None, None),
        };
        Ok(ChangeReport {
            changed,
            // After a timeout the newest frame is still the one from before.
            generation: frame.or(before).map_or(0, |frame| frame.generation),
            changed_ratio: ratio,
            bounds,
            elapsed_ms: waited.elapsed().as_millis() as u64,
        })
    }

    fn ocr_language(&self, id: &str) -> Result<String> {
        Ok(self
            .lock_meta()?
            .get(id)
            .and_then(|meta| meta.endpoint.option("ocr_language").map(str::to_string))
            .unwrap_or_else(|| "eng".into()))
    }

    /// Recognises all words on `frame` with the device's OCR language.
    async fn recognize(&self, frame: &Frame, language: String) -> Result<Vec<TextBox>> {
        let engine = self.ocr.clone().ok_or_else(|| {
            Error::Unsupported(
                "ocr",
                "no OCR engine; install tesseract (brew install tesseract, apt install tesseract-ocr)".into(),
            )
        })?;
        let (width, height) = (frame.width, frame.height);
        let pixels = frame.pixels.clone();
        tokio::task::spawn_blocking(move || engine.recognize(width, height, &pixels, &language))
            .await
            .map_err(|join_error| Error::Backend(format!("OCR task failed: {join_error}")))?
    }

    /// Looks for `query` on a fresh frame.
    pub async fn find_text(
        &self,
        agent: &Agent,
        id: &str,
        query: &str,
        exact: bool,
    ) -> Result<FoundText> {
        let handle = self.check_session(agent, id, Capability::Screenshot)?;
        let language = self.ocr_language(id)?;
        let frame = handle.fresh_frame().await?;
        let matches = self.matches_in(&frame, language, query, exact).await?;
        Ok(FoundText { frame, matches })
    }

    /// All OCR text on a fresh frame as lines, without an image.
    pub async fn screen_digest(&self, agent: &Agent, id: &str) -> Result<ScreenDigest> {
        let handle = self.check_session(agent, id, Capability::Screenshot)?;
        let language = self.ocr_language(id)?;
        let frame = handle.fresh_frame().await?;
        let boxes = self.recognize(&frame, language).await?;
        let lines: Vec<DigestLine> = arc_ocr::lines(&boxes)
            .into_iter()
            .map(|line| {
                let (x, y) = center(line.rect);
                DigestLine {
                    text: line.text,
                    confidence: line.confidence,
                    rect: line.rect,
                    x,
                    y,
                }
            })
            .collect();
        let text = lines
            .iter()
            .map(|line| line.text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        Ok(ScreenDigest {
            generation: frame.generation,
            frame_width: frame.width,
            frame_height: frame.height,
            text,
            lines,
        })
    }

    /// Polls until `query` appears; `None` when it does not within `timeout`.
    pub async fn wait_for_text(
        &self,
        agent: &Agent,
        id: &str,
        query: &str,
        exact: bool,
        timeout: Duration,
    ) -> Result<Option<FoundText>> {
        let handle = self.check_session(agent, id, Capability::Screenshot)?;
        let language = self.ocr_language(id)?;
        let deadline = Instant::now() + timeout;
        loop {
            let frame = handle.fresh_frame().await?;
            let matches = self
                .matches_in(&frame, language.clone(), query, exact)
                .await?;
            if !matches.matches.is_empty() {
                return Ok(Some(FoundText { frame, matches }));
            }
            let budget = deadline.saturating_duration_since(Instant::now());
            if budget.is_zero() || handle.wait_for_change(budget, None).await?.is_none() {
                return Ok(None);
            }
        }
    }

    /// Rejects an invalid expectation before the action runs. Reads the screen
    /// with OCR when a text condition is set, so it needs that capability too.
    pub fn validate_expectation(
        &self,
        agent: &Agent,
        id: &str,
        expect: &Expectation,
    ) -> Result<()> {
        expect.validate()?;
        if expect.text.is_some() || expect.absent.is_some() {
            let _ = self.check_session(agent, id, Capability::Screenshot)?;
            if self.ocr.is_none() {
                return Err(Error::Unsupported(
                    "ocr",
                    "no OCR engine; install tesseract (brew install tesseract, apt install tesseract-ocr)".into(),
                ));
            }
        }
        Ok(())
    }

    /// Checks the expectation after an action changed the screen by `changed_ratio`.
    /// A failed expectation is reported in its `passed` and `failure` fields, not
    /// as an error: the action already ran and retrying it could repeat it.
    pub async fn satisfy_expectation(
        &self,
        agent: &Agent,
        id: &str,
        expect: &Expectation,
        changed_ratio: Option<f64>,
    ) -> Result<ExpectationReport> {
        let started = Instant::now();
        self.validate_expectation(agent, id, expect)?;
        if let Some(minimum) = expect.min_change_ratio {
            let actual = changed_ratio.unwrap_or(0.0);
            if actual < minimum {
                return Ok(ExpectationReport {
                    passed: false,
                    elapsed_ms: started.elapsed().as_millis() as u64,
                    matches: Vec::new(),
                    failure: Some(format!(
                        "screen changed by {actual}, below expect.min_change_ratio {minimum}"
                    )),
                });
            }
        }
        if expect.text.is_none() && expect.absent.is_none() {
            return Ok(ExpectationReport {
                passed: true,
                elapsed_ms: started.elapsed().as_millis() as u64,
                matches: Vec::new(),
                failure: None,
            });
        }
        let handle = self.check_session(agent, id, Capability::Screenshot)?;
        let language = self.ocr_language(id)?;
        let exact = expect.exact.unwrap_or(false);
        let timeout = Duration::from_secs_f64(expect.timeout_s.unwrap_or(10.0).clamp(0.0, 300.0));
        let deadline = Instant::now() + timeout;
        let mut last_matches = Vec::new();
        loop {
            let frame = handle.fresh_frame().await?;
            let boxes = self.recognize(&frame, language.clone()).await?;
            let mut failures = Vec::new();
            if let Some(query) = &expect.text {
                let found = find(&boxes, query, exact);
                let matches: Vec<TextMatch> = found.into_iter().map(text_match).collect();
                if matches.is_empty() {
                    failures.push(format!("text {query:?} is not on screen"));
                } else {
                    last_matches = matches;
                }
            }
            if let Some(query) = &expect.absent {
                let found = find(&boxes, query, exact);
                let matches: Vec<TextMatch> = found.into_iter().map(text_match).collect();
                if matches.is_empty() {
                    if expect.text.is_none() {
                        last_matches.clear();
                    }
                } else {
                    last_matches = matches;
                    failures.push(format!("text {query:?} is still on screen"));
                }
            }
            if failures.is_empty() {
                return Ok(ExpectationReport {
                    passed: true,
                    elapsed_ms: started.elapsed().as_millis() as u64,
                    matches: last_matches,
                    failure: None,
                });
            }
            let budget = deadline.saturating_duration_since(Instant::now());
            if budget.is_zero() || handle.wait_for_change(budget, None).await?.is_none() {
                return Ok(ExpectationReport {
                    passed: false,
                    elapsed_ms: started.elapsed().as_millis() as u64,
                    matches: last_matches,
                    failure: Some(failures.join("; ")),
                });
            }
        }
    }

    async fn matches_in(
        &self,
        frame: &Frame,
        language: String,
        query: &str,
        exact: bool,
    ) -> Result<TextMatches> {
        let boxes = self.recognize(frame, language).await?;
        let found = find(&boxes, query, exact);
        Ok(TextMatches {
            generation: frame.generation,
            frame_width: frame.width,
            frame_height: frame.height,
            matches: found.into_iter().map(text_match).collect(),
        })
    }

    /// Writes one audit line for an action that just finished.
    pub async fn audit(
        &self,
        transport: &str,
        agent: &Agent,
        action: &str,
        target: &str,
        error: Option<&str>,
        started: Instant,
    ) {
        let Some(audit) = &self.audit else {
            return;
        };
        audit
            .record(AuditEntry {
                transport,
                agent: &agent.name,
                action,
                target,
                ok: error.is_none(),
                error,
                duration_ms: started.elapsed().as_millis() as u64,
            })
            .await;
    }

    fn owner(&self, id: &str) -> Option<Agent> {
        self.lock_meta()
            .ok()
            .and_then(|metas| metas.get(id).map(|meta| meta.agent.clone()))
    }
}

/// Converts an SSH job snapshot to the public report.
fn job_report(job_id: String, snapshot: JobSnapshot) -> TerminalJobReport {
    TerminalJobReport {
        job_id,
        command: snapshot.command,
        running: snapshot.running,
        exit_code: snapshot.exit_code,
        stdout: snapshot.stdout,
        stderr: snapshot.stderr,
        truncated: snapshot.truncated,
        timed_out: snapshot.timed_out,
        cancelled: snapshot.cancelled,
        elapsed_ms: snapshot.elapsed_ms,
    }
}

/// One OCR match in the server's schema, with the point to click.
fn text_match(found: arc_ocr::Match) -> TextMatch {
    let (x, y) = center(found.rect);
    TextMatch {
        text: found.text,
        confidence: found.confidence,
        rect: found.rect,
        x,
        y,
    }
}

/// A copy of `frame` with numbered marks over every match.
pub fn frame_with_marks(frame: &Frame, matches: &[TextMatch]) -> Result<Frame> {
    let mut pixels = frame.pixels.to_vec();
    let rects: Vec<Rect> = matches.iter().map(|found| found.rect).collect();
    draw_marks(frame.width, frame.height, &mut pixels, &rects);
    Frame::new(frame.width, frame.height, frame.generation, pixels.into())
}

/// The SSH target named by a saved device: its own endpoint for an `ssh`
/// device, or the `ssh` option for a device with a display.
fn ssh_target(endpoint: &Endpoint) -> Result<Option<SshTarget>> {
    if endpoint.protocol == Protocol::Ssh {
        return target_from_endpoint(endpoint).map(Some);
    }
    let Some(destination) = endpoint.option("ssh") else {
        return Ok(None);
    };
    Ok(Some(SshTarget::new(destination).with_option_list(
        endpoint.option("ssh_options").unwrap_or_default(),
    )))
}

fn unix_millis() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis())
}

/// `true` when a symlink on the way to `path` leads out of `root`.
fn local_escapes(root: &Path, path: &Path) -> std::io::Result<bool> {
    let mut existing = path;
    loop {
        match std::fs::symlink_metadata(existing) {
            Ok(_) => break,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                existing = existing.parent().ok_or(error)?;
            }
            Err(error) => return Err(error),
        }
    }
    Ok(!std::fs::canonicalize(existing)?.starts_with(root))
}

/// Creates a directory readable by its owner only, where the platform has
/// file modes.
fn private_dir(path: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    #[cfg(not(unix))]
    let _ = path;
    builder.create(path)
}

/// Closes a session that was connected but never handed out, when the
/// `connect` call is cancelled in between.
struct Unclaimed {
    handle: Arc<SessionHandle>,
    armed: bool,
}

impl Drop for Unclaimed {
    fn drop(&mut self) {
        if self.armed {
            let handle = self.handle.clone();
            tokio::spawn(async move {
                handle.close().await;
                tracing::info!(session = %handle.id, "closed a session whose connect was cancelled");
            });
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::err_expect)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use arc_core::Frame;
    use arc_core::Protocol;
    use arc_core::ScreenshotOptions;
    use arc_core::backend::{
        BackendCapabilities, BackendFactory, ClipboardOp, DisplayInfo, Endpoint, SessionBackend,
    };
    use arc_core::coords::Rect;
    use arc_core::input::{Command, CoordSpace, InputEvent, InputOptions};
    use arc_ocr::TextBox;
    use arc_policy::{ApprovalConfig, Capability};
    use arc_store::{Device, MasterKey};
    use async_trait::async_trait;
    use tokio::sync::Notify;

    use super::*;
    use serde_json::json;

    /// A backend whose frames are driven by the test through a `SharedFrame`.
    type SharedFrame = Arc<Mutex<Option<Frame>>>;

    struct FakeBackend {
        up: bool,
        frame: SharedFrame,
        closed: Notify,
        log: Arc<Mutex<Vec<InputEvent>>>,
    }

    #[async_trait]
    impl SessionBackend for FakeBackend {
        fn protocol(&self) -> Protocol {
            Protocol::Vnc
        }
        fn capabilities(&self) -> BackendCapabilities {
            BackendCapabilities::default()
        }
        fn describe(&self) -> String {
            "fake".into()
        }
        async fn connect(&self) -> Result<()> {
            if !self.up {
                return Err(Error::AuthFailed("bad password".into()));
            }
            Ok(())
        }
        async fn wait_until_closed(&self) {
            self.closed.notified().await;
        }
        fn last_error(&self) -> Option<Error> {
            None
        }
        fn frame(&self) -> Option<Frame> {
            self.frame.lock().unwrap().clone()
        }
        async fn refresh(&self, _: Duration) -> Result<Frame> {
            self.frame
                .lock()
                .unwrap()
                .clone()
                .ok_or_else(|| Error::NotConnected("down".into()))
        }
        async fn displays(&self) -> Result<Vec<DisplayInfo>> {
            Ok(vec![])
        }
        async fn input(&self, events: &[InputEvent]) -> Result<()> {
            self.log.lock().unwrap().extend_from_slice(events);
            Ok(())
        }
        async fn clipboard(&self, op: ClipboardOp) -> Result<Option<String>> {
            Ok(match op {
                ClipboardOp::Get => None,
                ClipboardOp::Set { text } => Some(text),
            })
        }
        async fn disconnect(&self) {}
    }

    struct Factory {
        up: Arc<AtomicBool>,
        frame: SharedFrame,
        log: Arc<Mutex<Vec<InputEvent>>>,
    }

    #[async_trait]
    impl BackendFactory for Factory {
        fn protocol(&self) -> Protocol {
            Protocol::Vnc
        }
        async fn create(&self, _: &Endpoint) -> Result<Arc<dyn SessionBackend>> {
            Ok(Arc::new(FakeBackend {
                up: self.up.load(Ordering::SeqCst),
                frame: self.frame.clone(),
                closed: Notify::new(),
                log: self.log.clone(),
            }))
        }
    }

    /// An OCR engine that reports one fixed box per call.
    struct FixedOcr;

    impl OcrEngine for FixedOcr {
        fn name(&self) -> &'static str {
            "fixed"
        }
        fn recognize(&self, _: u32, _: u32, _: &[u8], _: &str) -> Result<Vec<TextBox>> {
            Ok(vec![
                TextBox {
                    text: "Save".into(),
                    confidence: 0.9,
                    rect: Rect {
                        x: 10,
                        y: 10,
                        width: 40,
                        height: 20,
                    },
                },
                TextBox {
                    text: "Cancel".into(),
                    confidence: 0.8,
                    rect: Rect {
                        x: 100,
                        y: 10,
                        width: 60,
                        height: 20,
                    },
                },
            ])
        }
    }

    /// An HTTP approval endpoint that answers with a fixed status and body.
    async fn approval_server(status: u16, body: &'static str) -> String {
        use axum::{Router, routing::post};
        let router = Router::new().route(
            "/decide",
            post(move || async move { (axum::http::StatusCode::from_u16(status).unwrap(), body) }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        format!("http://{address}/decide")
    }

    /// A manager with a backend whose connect succeeds only when `up` is set.
    fn make_app(policy: &str, ocr: bool) -> App {
        make_app_from(policy, ocr, white(), Arc::new(Mutex::new(Vec::new())))
    }

    /// A white 200x100 frame, generation 1.
    fn white() -> SharedFrame {
        Arc::new(Mutex::new(Some(
            Frame::new(200, 100, 1, Arc::from(vec![255u8; 200 * 100 * 4])).unwrap(),
        )))
    }

    /// `make_app` around a frame and an input log the test holds on to.
    fn make_app_from(
        policy: &str,
        ocr: bool,
        frame: SharedFrame,
        log: Arc<Mutex<Vec<InputEvent>>>,
    ) -> App {
        let dir = tempfile::tempdir().unwrap();
        let mut devices = DeviceStore::open(
            dir.path().join("devices.enc"),
            &MasterKey::random().unwrap(),
        )
        .unwrap();
        devices
            .upsert(Device::new("box", Endpoint::new(Protocol::Vnc, "10.0.0.5")).unwrap())
            .unwrap();
        let mut registry = arc_core::backend::BackendRegistry::new();
        registry.register(
            Arc::new(Factory {
                up: Arc::new(AtomicBool::new(true)),
                frame,
                log,
            }),
            &[],
        );
        let app = App::new(
            Arc::new(SessionManager::new(Arc::new(registry))),
            Arc::new(devices),
            Arc::new(Policy::from_toml(policy).unwrap()),
        );
        if ocr {
            app.with_ocr(Arc::new(FixedOcr))
        } else {
            app
        }
    }

    fn endpoint() -> Endpoint {
        Endpoint::new(Protocol::Vnc, "10.0.0.9")
    }

    #[tokio::test]
    async fn waiting_for_a_change_compares_with_the_frame_from_before_the_wait() {
        let frame = white();
        let app = make_app_from("", false, frame.clone(), Arc::new(Mutex::new(Vec::new())));
        let agent = Agent::new("a");
        let session = app.connect(&agent, None, Some(endpoint())).await.unwrap();
        let still = app
            .wait_for_change(&agent, &session.id, Duration::from_millis(100), None)
            .await
            .unwrap();
        assert!(!still.changed);
        assert_eq!(still.generation, 1);
        let updater = frame.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            *updater.lock().unwrap() =
                Some(Frame::new(200, 100, 2, Arc::from(vec![0u8; 200 * 100 * 4])).unwrap());
        });
        let moved = app
            .wait_for_change(&agent, &session.id, Duration::from_secs(5), None)
            .await
            .unwrap();
        assert!(moved.changed);
        assert_eq!(moved.generation, 2);
        assert!((moved.changed_ratio.unwrap_or(0.0) - 1.0).abs() < 1e-9);
        assert_eq!(
            moved.bounds.map(|bounds| (bounds.width, bounds.height)),
            Some((200, 100))
        );
    }

    #[tokio::test]
    async fn reading_text_leaves_the_last_screenshot_alone() {
        let log: Arc<Mutex<Vec<InputEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let app = make_app_from("", true, white(), log.clone());
        let agent = Agent::new("a");
        let session = app.connect(&agent, None, Some(endpoint())).await.unwrap();
        // Shown at half size, so image pixel (50, 25) is frame pixel (100, 50).
        session
            .screenshot(&ScreenshotOptions {
                max_width: Some(100),
                ..ScreenshotOptions::default()
            })
            .await
            .unwrap();
        app.find_text(&agent, &session.id, "save", false)
            .await
            .unwrap();
        session
            .input_traced(
                &[Command::Click {
                    x: Some(50),
                    y: Some(25),
                    button: None,
                    count: None,
                }],
                &InputOptions {
                    coord_space: CoordSpace::Image,
                    wait_settle_ms: Some(10),
                },
            )
            .await
            .unwrap();
        let events = log.lock().unwrap().clone();
        assert!(
            events.contains(&InputEvent::Move { x: 100, y: 50 }),
            "{events:?}"
        );
    }

    #[tokio::test]
    async fn recording_needs_the_screenshot_capability() {
        let app = make_app("[agents.a]\ndeny = [\"screenshot\"]\n", false);
        let agent = Agent::new("a");
        let session = app.connect(&agent, None, Some(endpoint())).await.unwrap();
        assert!(matches!(
            app.start_recording(&agent, &session.id, None),
            Err(Error::AccessDenied { .. })
        ));
    }

    #[tokio::test]
    async fn a_device_bound_session_stops_working_once_its_device_is_gone() {
        let mut app = make_app("[agents.alice]\ndevices = [\"box\"]\n", false);
        let alice = Agent::new("alice");
        let session = app.connect(&alice, Some("box"), None).await.unwrap();
        assert!(
            app.check_session(&alice, &session.id, Capability::Screenshot)
                .is_ok()
        );
        Arc::get_mut(&mut app.devices)
            .unwrap()
            .remove("box")
            .unwrap();
        let err = app
            .check_session(&alice, &session.id, Capability::Screenshot)
            .err()
            .unwrap();
        assert!(matches!(err, Error::AccessDenied { .. }), "{err}");
    }

    #[tokio::test]
    async fn policy_limits_devices_capabilities_and_session_access() {
        let app = make_app(
            "[agents.alice]\ndevices = [\"box\"]\ndeny = [\"input\"]\n[agents.bob]\n",
            false,
        );
        let alice = Agent::new("alice");
        let bob = Agent::new("bob");
        assert!(matches!(
            app.connect(&alice, Some("other"), None).await,
            Err(Error::AccessDenied { .. })
        ));
        assert!(matches!(
            app.connect(&alice, None, Some(endpoint())).await,
            Err(Error::AccessDenied { .. })
        ));
        let session = app.connect(&alice, Some("box"), None).await.unwrap();
        assert_eq!(app.target(&session.id), "10.0.0.5:5900");
        // The same agent reuses its live session.
        assert_eq!(
            app.connect(&alice, Some("box"), None).await.unwrap().id,
            session.id
        );
        assert!(matches!(
            app.session(&bob, &session.id),
            Err(Error::AccessDenied { .. })
        ));
        assert!(
            app.check_session(&alice, &session.id, Capability::Input)
                .is_err()
        );
        assert!(
            app.check_session(&alice, &session.id, Capability::Screenshot)
                .is_ok()
        );
        assert_eq!(app.visible_devices(&alice).len(), 1);
        app.close(&alice, &session.id).await.unwrap();
        assert!(app.sessions_of(&alice).is_empty());
        assert!(app.sessions.list().is_empty());
    }

    #[tokio::test]
    async fn one_live_session_per_target_across_agents() {
        let app = make_app("[agents.alice]\n[agents.bob]\n", false);
        let alice = Agent::new("alice");
        let bob = Agent::new("bob");
        let session = app.connect(&alice, None, Some(endpoint())).await.unwrap();
        let err = app
            .connect(&bob, None, Some(endpoint()))
            .await
            .err()
            .unwrap();
        assert!(matches!(err, Error::AccessDenied { .. }), "{err}");
        assert!(err.to_string().contains("alice"), "{err}");
        let other = Endpoint::new(Protocol::Vnc, "10.0.0.10");
        assert!(app.connect(&bob, None, Some(other)).await.is_ok());
        app.close(&alice, &session.id).await.unwrap();
        assert!(app.connect(&bob, None, Some(endpoint())).await.is_ok());
    }

    #[tokio::test]
    async fn connect_failures_name_the_cause() {
        let app = make_app("", false);
        assert!(matches!(
            app.connect(&Agent::new("a"), None, None).await,
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            app.connect(&Agent::new("a"), Some("ghost"), None).await,
            Err(Error::DeviceNotFound(_))
        ));
        let session = app
            .connect(&Agent::new("a"), None, Some(endpoint()))
            .await
            .unwrap();
        assert_eq!(app.close_all(&Agent::new("a")).await, 1);
        assert!(app.sessions.list().is_empty());
        let _ = session;
    }

    #[tokio::test]
    async fn find_text_reports_frame_positions_and_needs_an_engine() {
        let app = make_app("", true);
        let agent = Agent::new("a");
        let session = app.connect(&agent, None, Some(endpoint())).await.unwrap();
        let found = app
            .find_text(&agent, &session.id, "save", true)
            .await
            .unwrap();
        assert_eq!(found.matches.frame_width, 200);
        assert_eq!(found.matches.matches.len(), 1);
        assert_eq!(
            (found.matches.matches[0].x, found.matches.matches[0].y),
            (29, 19)
        );
        let marked = frame_with_marks(&found.frame, &found.matches.matches).unwrap();
        // The marker outline sits on the box border; the frame itself is white.
        assert_ne!(marked.pixel(10, 10), Some([255, 255, 255, 255]));
        assert_eq!(marked.pixel(0, 0), Some([255, 255, 255, 255]));
        let none = app
            .find_text(&agent, &session.id, "Save Me", true)
            .await
            .unwrap();
        assert!(none.matches.matches.is_empty());
        let any = app
            .find_text(&agent, &session.id, "cancel", false)
            .await
            .unwrap();
        assert_eq!(any.matches.matches[0].text, "Cancel");
        let waited = app
            .wait_for_text(&agent, &session.id, "save", true, Duration::from_secs(2))
            .await
            .unwrap()
            .expect("the word is on the frame");
        assert_eq!(waited.matches.matches.len(), 1);
        app.close(&agent, &session.id).await.unwrap();

        let app = make_app("", false);
        let session = app.connect(&agent, None, Some(endpoint())).await.unwrap();
        let err = app
            .find_text(&agent, &session.id, "save", true)
            .await
            .err()
            .unwrap();
        assert!(matches!(err, Error::Unsupported("ocr", _)), "{err}");
    }

    #[tokio::test]
    async fn approvals_are_asked_only_when_the_policy_requires_them() {
        let url = approval_server(200, r#"{"decision":"allow"}"#).await;
        let policy =
            format!("require_approval = [\"input\"]\n[approval]\nurl = \"{url}\"\ntimeout_s = 5\n");
        let app = make_app(&policy, false);
        let agent = Agent::new("a");
        let args = json!({"commands": [{"type": "click", "x": 1, "y": 2}]});
        // A capability that needs no approval passes without a request.
        app.approve(
            &agent,
            "box",
            Capability::Screenshot,
            "look",
            "screenshot",
            &args,
        )
        .await
        .unwrap();
        app.approve(&agent, "box", Capability::Input, "click", "input", &args)
            .await
            .unwrap();
        assert_eq!(
            app.policy.approval,
            Some(ApprovalConfig {
                url,
                timeout_s: 5,
                ..Default::default()
            })
        );
    }

    #[tokio::test]
    async fn denied_missing_and_unreadable_approvals_refuse() {
        let agent = Agent::new("a");
        let args = json!({"command": "rm -rf /tmp/x"});
        async fn ask(app: &App, agent: &Agent, args: &Value) -> String {
            app.approve(
                agent,
                "box",
                Capability::Terminal,
                "run rm",
                "terminal",
                args,
            )
            .await
            .err()
            .expect("refused")
            .to_string()
        }

        let deny_url = approval_server(200, r#"{"decision":"deny"}"#).await;
        let app = make_app(
            &format!("require_approval = [\"terminal\"]\n[approval]\nurl = \"{deny_url}\"\n"),
            false,
        );
        let refusal = ask(&app, &agent, &args).await;
        assert!(refusal.contains("denied the action"), "{refusal}");

        let status_url = approval_server(403, "no").await;
        let app = make_app(
            &format!("require_approval = [\"terminal\"]\n[approval]\nurl = \"{status_url}\"\n"),
            false,
        );
        let refusal = ask(&app, &agent, &args).await;
        assert!(refusal.contains("HTTP 403"), "{refusal}");

        let garbled_url = approval_server(200, "yes please").await;
        let app = make_app(
            &format!("require_approval = [\"terminal\"]\n[approval]\nurl = \"{garbled_url}\"\n"),
            false,
        );
        let refusal = ask(&app, &agent, &args).await;
        assert!(refusal.contains("not a JSON decision"), "{refusal}");

        let app = make_app("require_approval = [\"terminal\"]\n", false);
        let refusal = ask(&app, &agent, &args).await;
        assert!(refusal.contains("no [approval] url"), "{refusal}");
    }

    #[tokio::test]
    async fn a_hanging_approval_endpoint_times_out() {
        use axum::{Router, routing::post};
        let router = Router::new().route(
            "/decide",
            post(|| async {
                tokio::time::sleep(Duration::from_secs(30)).await;
                "late"
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let app = make_app(
            &format!(
                "require_approval = [\"terminal\"]\n[approval]\nurl = \"http://{address}/decide\"\ntimeout_s = 1\n"
            ),
            false,
        );
        let started = Instant::now();
        let err = app
            .approve(
                &Agent::new("a"),
                "box",
                Capability::Terminal,
                "run",
                "terminal",
                &json!({}),
            )
            .await
            .err()
            .expect("timeout");
        assert!(err.to_string().contains("did not answer in time"), "{err}");
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[tokio::test]
    async fn ad_hoc_endpoints_get_no_ssh_companion() {
        let app = make_app("", false);
        let agent = Agent::new("a");
        for option in ["ssh", "ssh_options", "binary"] {
            let mut ad_hoc = endpoint();
            ad_hoc.options.insert(option.to_string(), "box".to_string());
            let err = app.connect(&agent, None, Some(ad_hoc)).await.err().unwrap();
            assert!(matches!(err, Error::InvalidArgument(_)), "{err}");
        }
    }

    #[tokio::test]
    async fn terminal_uses_native_backend_without_ssh() {
        use arc_core::backend::{
            BackendCapabilities, BackendCommandOutput, BackendFactory, BackendFileResult,
            ClipboardOp, DisplayInfo, SessionBackend,
        };
        use arc_core::frame::Frame;
        use arc_core::input::InputEvent;
        use async_trait::async_trait;

        struct NativeTermBackend {
            files: Arc<Mutex<HashMap<String, Vec<u8>>>>,
        }
        #[async_trait]
        impl SessionBackend for NativeTermBackend {
            fn protocol(&self) -> Protocol {
                Protocol::Winrm
            }
            fn capabilities(&self) -> BackendCapabilities {
                BackendCapabilities {
                    terminal: true,
                    file_transfer: true,
                    ..BackendCapabilities::default()
                }
            }
            fn describe(&self) -> String {
                "native-term".into()
            }
            async fn connect(&self) -> Result<()> {
                Ok(())
            }
            async fn wait_until_closed(&self) {
                std::future::pending::<()>().await;
            }
            fn last_error(&self) -> Option<Error> {
                None
            }
            fn frame(&self) -> Option<Frame> {
                None
            }
            async fn frame_after(&self, _after: u64, _timeout: Duration) -> Result<Option<Frame>> {
                Ok(None)
            }
            async fn refresh(&self, _timeout: Duration) -> Result<Frame> {
                Err(Error::Unsupported("winrm", "no display".into()))
            }
            async fn displays(&self) -> Result<Vec<DisplayInfo>> {
                Err(Error::Unsupported("winrm", "no display".into()))
            }
            async fn input(&self, _events: &[InputEvent]) -> Result<()> {
                Err(Error::Unsupported("winrm", "no display".into()))
            }
            async fn clipboard(&self, _op: ClipboardOp) -> Result<Option<String>> {
                Err(Error::Unsupported("winrm", "no display".into()))
            }
            async fn terminal(
                &self,
                command: &str,
                _timeout: Duration,
                _max_output_bytes: usize,
            ) -> Result<BackendCommandOutput> {
                if command == "slow" {
                    tokio::time::sleep(Duration::from_secs(10)).await;
                }
                Ok(BackendCommandOutput {
                    stdout: format!("ran:{command}"),
                    stderr: String::new(),
                    exit_code: 0,
                    truncated: false,
                    timed_out: false,
                    duration_ms: 1,
                })
            }
            async fn file_upload(&self, remote: &str, bytes: &[u8]) -> Result<u64> {
                self.files
                    .lock()
                    .unwrap()
                    .insert(remote.to_string(), bytes.to_vec());
                Ok(bytes.len() as u64)
            }
            async fn file_download(&self, remote: &str, _max_bytes: u64) -> Result<Vec<u8>> {
                self.files
                    .lock()
                    .unwrap()
                    .get(remote)
                    .cloned()
                    .ok_or_else(|| Error::Backend("not found".into()))
            }
            async fn file_manage(
                &self,
                path: &str,
                op: BackendFileOp,
            ) -> Result<BackendFileResult> {
                let mut files = self.files.lock().unwrap();
                match op {
                    BackendFileOp::List => {
                        let mut entries: Vec<String> = files.keys().cloned().collect();
                        entries.sort();
                        Ok(BackendFileResult {
                            entries: Some(entries),
                            truncated: Some(false),
                            ..BackendFileResult::default()
                        })
                    }
                    BackendFileOp::Stat => {
                        let size = files.get(path).map(|b| b.len() as u64);
                        Ok(BackendFileResult {
                            kind: Some("file".into()),
                            size,
                            ..BackendFileResult::default()
                        })
                    }
                    BackendFileOp::Read { max_bytes } => {
                        let data = files.get(path).cloned().unwrap_or_default();
                        let truncated = data.len() > max_bytes;
                        let slice = &data[..data.len().min(max_bytes)];
                        Ok(BackendFileResult {
                            text: Some(String::from_utf8_lossy(slice).into_owned()),
                            bytes: Some(slice.len() as u64),
                            truncated: Some(truncated),
                            ..BackendFileResult::default()
                        })
                    }
                    BackendFileOp::Write { text } => {
                        let len = text.len() as u64;
                        files.insert(path.to_string(), text.into_bytes());
                        Ok(BackendFileResult {
                            bytes: Some(len),
                            ..BackendFileResult::default()
                        })
                    }
                    BackendFileOp::Mkdir => Ok(BackendFileResult::default()),
                    BackendFileOp::Remove => {
                        files.remove(path);
                        Ok(BackendFileResult::default())
                    }
                    BackendFileOp::Rename { to } => {
                        let data = files.remove(path).unwrap_or_default();
                        files.insert(to.clone(), data);
                        Ok(BackendFileResult {
                            to: Some(to),
                            ..BackendFileResult::default()
                        })
                    }
                }
            }
            async fn disconnect(&self) {}
        }

        struct NativeTermFactory {
            files: Arc<Mutex<HashMap<String, Vec<u8>>>>,
        }
        #[async_trait]
        impl BackendFactory for NativeTermFactory {
            fn protocol(&self) -> Protocol {
                Protocol::Winrm
            }
            async fn create(&self, _ep: &Endpoint) -> Result<Arc<dyn SessionBackend>> {
                Ok(Arc::new(NativeTermBackend {
                    files: self.files.clone(),
                }))
            }
        }

        let files = Arc::new(Mutex::new(HashMap::new()));
        let mut backends = arc_core::backend::BackendRegistry::new();
        backends.register(Arc::new(NativeTermFactory { files }), &[]);
        let dir = tempfile::tempdir().unwrap();
        let devices =
            DeviceStore::open(dir.path().join("devices.db"), &MasterKey::random().unwrap())
                .unwrap();
        let sessions = SessionManager::new(Arc::new(backends));
        let app = App::new(
            Arc::new(sessions),
            Arc::new(devices),
            Arc::new(Policy::default()),
        )
        .with_files_dir(dir.path())
        .with_recordings_dir(dir.path());
        let agent = Agent::new("a");
        let mut ep = Endpoint::new(Protocol::Winrm, "win.example");
        ep.username = Some("admin".into());
        ep.password = Some(arc_core::SecretString::new("secret"));
        let session = app.connect(&agent, None, Some(ep)).await.unwrap();

        // Synchronous terminal
        let out = app
            .terminal(&agent, &session.id, "whoami", Duration::from_secs(5), 1024)
            .await
            .unwrap();
        assert_eq!(out.stdout, "ran:whoami");
        assert_eq!(out.exit_code, Some(0));

        // Background terminal_start + terminal_status completion
        let job = app
            .terminal_start(&agent, &session.id, "bg-ok", Duration::from_secs(5), 1024)
            .await
            .unwrap();
        let mut done = job.clone();
        for _ in 0..50 {
            done = app
                .terminal_status(&agent, &session.id, &job.job_id)
                .unwrap();
            if !done.running {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(!done.running);
        assert_eq!(done.stdout, "ran:bg-ok");
        assert_eq!(done.exit_code, Some(0));

        // Background terminal_start + terminal_cancel
        let slow = app
            .terminal_start(&agent, &session.id, "slow", Duration::from_secs(30), 1024)
            .await
            .unwrap();
        assert!(slow.running);
        let cancelled = app
            .terminal_cancel(&agent, &session.id, &slow.job_id)
            .unwrap();
        assert!(!cancelled.running);
        assert!(cancelled.cancelled);

        // Native file_transfer upload + download + traversal rejection
        std::fs::write(dir.path().join("up.txt"), b"payload-123").unwrap();
        let up = app
            .file_transfer(
                &agent,
                &session.id,
                Direction::Upload,
                "up.txt",
                "C:\\remote\\up.txt",
            )
            .await
            .unwrap();
        assert_eq!(up.bytes, 11);
        let down = app
            .file_transfer(
                &agent,
                &session.id,
                Direction::Download,
                "sub/down.txt",
                "C:\\remote\\up.txt",
            )
            .await
            .unwrap();
        assert_eq!(down.bytes, 11);
        assert_eq!(
            std::fs::read(dir.path().join("sub/down.txt")).unwrap(),
            b"payload-123"
        );
        let traversal = app
            .file_transfer(
                &agent,
                &session.id,
                Direction::Download,
                "../escape.txt",
                "C:\\remote\\up.txt",
            )
            .await
            .err()
            .unwrap();
        assert!(
            matches!(traversal, Error::InvalidArgument(_)),
            "{traversal}"
        );

        // Native file_manage (all 7 actions)
        let write = app
            .file_manage(
                &agent,
                &session.id,
                FileRequest {
                    action: FileAction::Write,
                    path: "C:\\a.txt".into(),
                    to: None,
                    text: Some("hello".into()),
                    max_bytes: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(write.bytes, Some(5));
        let stat = app
            .file_manage(
                &agent,
                &session.id,
                FileRequest {
                    action: FileAction::Stat,
                    path: "C:\\a.txt".into(),
                    to: None,
                    text: None,
                    max_bytes: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(stat.kind.as_deref(), Some("file"));
        assert_eq!(stat.size, Some(5));
        let read = app
            .file_manage(
                &agent,
                &session.id,
                FileRequest {
                    action: FileAction::Read,
                    path: "C:\\a.txt".into(),
                    to: None,
                    text: None,
                    max_bytes: Some(4),
                },
            )
            .await
            .unwrap();
        assert_eq!(read.text.as_deref(), Some("hell"));
        assert_eq!(read.truncated, Some(true));
        let list = app
            .file_manage(
                &agent,
                &session.id,
                FileRequest {
                    action: FileAction::List,
                    path: "C:\\".into(),
                    to: None,
                    text: None,
                    max_bytes: None,
                },
            )
            .await
            .unwrap();
        assert!(list.entries.unwrap().contains(&"C:\\a.txt".to_string()));
        app.file_manage(
            &agent,
            &session.id,
            FileRequest {
                action: FileAction::Mkdir,
                path: "C:\\dir".into(),
                to: None,
                text: None,
                max_bytes: None,
            },
        )
        .await
        .unwrap();
        let ren = app
            .file_manage(
                &agent,
                &session.id,
                FileRequest {
                    action: FileAction::Rename,
                    path: "C:\\a.txt".into(),
                    to: Some("C:\\b.txt".into()),
                    text: None,
                    max_bytes: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(ren.to.as_deref(), Some("C:\\b.txt"));
        app.file_manage(
            &agent,
            &session.id,
            FileRequest {
                action: FileAction::Remove,
                path: "C:\\b.txt".into(),
                to: None,
                text: None,
                max_bytes: None,
            },
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn terminal_and_files_need_a_device_with_ssh() {
        let app = make_app("", false);
        let agent = Agent::new("a");
        let session = app.connect(&agent, None, Some(endpoint())).await.unwrap();
        let err = app
            .terminal(&agent, &session.id, "ls", Duration::from_secs(5), 1024)
            .await
            .err()
            .unwrap();
        assert!(matches!(err, Error::Unsupported("ssh", _)), "{err}");
        let err = app
            .file_transfer(
                &agent,
                &session.id,
                Direction::Upload,
                "a.txt",
                "/tmp/a.txt",
            )
            .await
            .err()
            .unwrap();
        assert!(matches!(err, Error::Unsupported("ssh", _)), "{err}");
    }

    #[tokio::test]
    async fn audit_log_records_agent_actions() {
        let dir = tempfile::tempdir().unwrap();
        let audit = AuditLog::open(&dir.path().join("audit.log")).await.unwrap();
        let app = make_app("", false).with_audit(audit);
        let agent = Agent::new("audited");
        let started = Instant::now();
        app.audit("mcp-stdio", &agent, "list_devices", "-", None, started)
            .await;
        app.audit(
            "mcp-stdio",
            &agent,
            "connect",
            "box",
            Some("authentication failed"),
            started,
        )
        .await;
        let text = std::fs::read_to_string(dir.path().join("audit.log")).unwrap();
        assert_eq!(text.lines().count(), 2, "{text}");
        assert!(text.contains("\"agent\":\"audited\""));
        assert!(text.contains("\"action\":\"connect\""));
        assert!(text.contains("authentication failed"));
    }

    #[tokio::test]
    async fn idempotent_keys_replay_results_and_do_not_rerun() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let app = make_app("", false);
        let agent = Agent::new("a");
        let calls = Arc::new(AtomicUsize::new(0));
        let run = |calls: Arc<AtomicUsize>| async move {
            let count = calls.fetch_add(1, Ordering::SeqCst) + 1;
            Ok::<_, Error>(json!({ "call": count }))
        };
        let first: Value = app
            .idempotent(&agent, "test", "t", Some("key-1"), run(calls.clone()))
            .await
            .unwrap();
        let second: Value = app
            .idempotent(&agent, "test", "t", Some("key-1"), run(calls.clone()))
            .await
            .unwrap();
        assert_eq!(first, json!({ "call": 1 }));
        assert_eq!(second, first);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let other: Value = app
            .idempotent(&agent, "test", "t", Some("key-2"), run(calls.clone()))
            .await
            .unwrap();
        assert_eq!(other, json!({ "call": 2 }));
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        // A failure is not cached: the next call with the same key runs again.
        let failed: Result<Value> = app
            .idempotent(&agent, "test", "t", Some("key-3"), async {
                Err(Error::Backend("boom".into()))
            })
            .await;
        assert!(failed.is_err());
        let retried: Value = app
            .idempotent(&agent, "test", "t", Some("key-3"), run(calls.clone()))
            .await
            .unwrap();
        assert_eq!(retried, json!({ "call": 3 }));
        // An empty key is rejected before the action runs.
        let rejected: Result<Value> = app
            .idempotent(&agent, "test", "t", Some("  "), run(calls.clone()))
            .await;
        assert!(matches!(rejected, Err(Error::InvalidArgument(_))));
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn digest_and_expectations_read_the_screen_without_an_image() {
        let app = make_app("", true);
        let agent = Agent::new("a");
        let session = app.connect(&agent, None, Some(endpoint())).await.unwrap();
        let digest = app.screen_digest(&agent, &session.id).await.unwrap();
        assert_eq!(digest.generation, 1);
        assert_eq!(digest.text, "Save Cancel");
        assert_eq!(digest.lines.len(), 1);
        assert_eq!((digest.lines[0].x, digest.lines[0].y), (84, 19));

        let expect = Expectation {
            text: Some("save".into()),
            absent: Some("missing".into()),
            exact: Some(false),
            ..Expectation::default()
        };
        app.validate_expectation(&agent, &session.id, &expect)
            .unwrap();
        let report = app
            .satisfy_expectation(&agent, &session.id, &expect, None)
            .await
            .unwrap();
        assert!(report.passed, "{report:?}");
        assert_eq!(report.matches.len(), 1);
        assert_eq!(report.matches[0].text, "Save");

        let missing = Expectation {
            text: Some("Done".into()),
            timeout_s: Some(0.0),
            ..Expectation::default()
        };
        let report = app
            .satisfy_expectation(&agent, &session.id, &missing, None)
            .await
            .unwrap();
        assert!(!report.passed);
        assert!(
            report
                .failure
                .as_deref()
                .is_some_and(|reason| reason.contains("Done")),
            "{report:?}"
        );

        let unchanged = Expectation {
            min_change_ratio: Some(0.5),
            ..Expectation::default()
        };
        let report = app
            .satisfy_expectation(&agent, &session.id, &unchanged, None)
            .await
            .unwrap();
        assert!(!report.passed);
        assert!(report.failure.is_some());

        let invalid = Expectation::default();
        assert!(matches!(
            app.validate_expectation(&agent, &session.id, &invalid),
            Err(Error::InvalidArgument(_))
        ));
        let app_without_ocr = make_app("", false);
        let session = app_without_ocr
            .connect(&agent, None, Some(endpoint()))
            .await
            .unwrap();
        assert!(matches!(
            app_without_ocr.validate_expectation(&agent, &session.id, &expect),
            Err(Error::Unsupported("ocr", _))
        ));
    }

    #[tokio::test]
    async fn history_and_recording_go_through_the_session() {
        let dir = tempfile::tempdir().unwrap();
        let app = make_app("", false).with_recordings_dir(dir.path().to_path_buf());
        let agent = Agent::new("a");
        let session = app.connect(&agent, None, Some(endpoint())).await.unwrap();
        assert_eq!(app.history(&agent, &session.id).unwrap().len(), 1);
        let (recording, was_running) = app.start_recording(&agent, &session.id, None).unwrap();
        assert!(!was_running);
        assert!(recording.starts_with(dir.path()));
        assert_eq!(
            app.stop_recording(&agent, &session.id).unwrap(),
            Some(recording)
        );
        // A named directory has to stay inside the recordings directory.
        let outside = tempfile::tempdir().unwrap();
        assert!(
            app.start_recording(&agent, &session.id, Some(outside.path().join("qa")))
                .is_err()
        );
        assert!(
            app.start_recording(&agent, &session.id, Some(PathBuf::from("../escape")))
                .is_err()
        );
        let (inside, was_running) = app
            .start_recording(&agent, &session.id, Some(PathBuf::from("run/1")))
            .unwrap();
        assert!(!was_running);
        // A directory that already holds a recording is never reused.
        std::fs::write(inside.join("0001-before.png"), b"earlier").unwrap();
        assert!(
            app.start_recording(&agent, &session.id, Some(PathBuf::from("run/1")))
                .is_err()
        );
        assert_eq!(
            std::fs::read(inside.join("0001-before.png")).unwrap(),
            b"earlier"
        );
        assert!(
            inside
                .canonicalize()
                .unwrap()
                .starts_with(dir.path().canonicalize().unwrap())
        );
        assert_eq!(
            app.stop_recording(&agent, &session.id).unwrap(),
            Some(inside)
        );
        assert!(
            app.history(&Agent::new("someone-else"), &session.id)
                .is_err()
        );
    }
}
