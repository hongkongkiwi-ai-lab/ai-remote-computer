//! Shared state: device store, policy and sessions, attributed to agents.
//!
//! Each session can carry an SSH companion for its device (options `ssh` and
//! `ssh_options`): it provides `terminal` and file transfers, and for VNC
//! devices the display connection itself runs through its tunnel.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arc_core::Protocol;
use arc_core::backend::Endpoint;
use arc_core::coords::Rect;
use arc_core::error::{Error, Result};
use arc_core::{Frame, SessionHandle, SessionManager, StepRecord};
use arc_ocr::{OcrEngine, center, draw_marks, find};
use arc_policy::{Capability, Policy};
use arc_ssh::{CommandOutput, Direction, FileTransfer, SshSession, SshTarget, Tunnel};
use arc_store::{DeviceStore, DeviceSummary};
use schemars::JsonSchema;
use serde::Serialize;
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

struct SessionMeta {
    agent: Agent,
    endpoint: Endpoint,
    companion: Option<Arc<Companion>>,
}

/// One located word or phrase, in frame pixels.
#[derive(Debug, Clone, PartialEq, Serialize, JsonSchema)]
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
}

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
        let companion = match ssh_target(&endpoint) {
            Some(target) => {
                if endpoint.protocol == Protocol::Rustdesk {
                    return Err(Error::Unsupported(
                        "rustdesk",
                        "an SSH companion on a RustDesk device".into(),
                    ));
                }
                let ssh = Arc::new(SshSession::new(target, &*self.files_dir));
                if matches!(endpoint.protocol, Protocol::Vnc | Protocol::Ard) {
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
            Some(companion) if matches!(endpoint.protocol, Protocol::Vnc | Protocol::Ard) => {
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
        Ok(handle)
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
        for id in &ids {
            let _ = self.sessions.close(id).await;
        }
        ids.len()
    }

    fn ssh(
        &self,
        agent: &Agent,
        id: &str,
        capability: Capability,
    ) -> Result<(Arc<SessionHandle>, Arc<Companion>)> {
        let handle = self.check_session(agent, id, capability)?;
        let companion = self
            .lock_meta()?
            .get(id)
            .and_then(|meta| meta.companion.clone());
        // The lock is released above: `target` takes it again.
        let companion = companion.ok_or_else(|| {
            Error::Unsupported(
                "ssh",
                format!("device {} has no `ssh` option", self.target(id)),
            )
        })?;
        Ok((handle, companion))
    }

    /// Runs one command on the device over SSH.
    pub async fn terminal(
        &self,
        agent: &Agent,
        id: &str,
        command: &str,
        timeout: Duration,
        max_output_bytes: usize,
    ) -> Result<CommandOutput> {
        let (_, companion) = self.ssh(agent, id, Capability::Terminal)?;
        companion.ssh.run(command, timeout, max_output_bytes).await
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
        let (_, companion) = self.ssh(agent, id, Capability::FileTransfer)?;
        match direction {
            Direction::Upload => companion.ssh.upload(local, remote).await,
            Direction::Download => companion.ssh.download(remote, local).await,
        }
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

    /// Looks for `query` on a fresh frame.
    pub async fn find_text(
        &self,
        agent: &Agent,
        id: &str,
        query: &str,
        exact: bool,
    ) -> Result<FoundText> {
        let handle = self.check_session(agent, id, Capability::Screenshot)?;
        let language = self
            .lock_meta()?
            .get(id)
            .and_then(|meta| meta.endpoint.option("ocr_language").map(str::to_string))
            .unwrap_or_else(|| "eng".into());
        let frame = handle.fresh_frame().await?;
        let matches = self.matches_in(&frame, language, query, exact).await?;
        Ok(FoundText { frame, matches })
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
        let language = self
            .lock_meta()?
            .get(id)
            .and_then(|meta| meta.endpoint.option("ocr_language").map(str::to_string))
            .unwrap_or_else(|| "eng".into());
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

    async fn matches_in(
        &self,
        frame: &Frame,
        language: String,
        query: &str,
        exact: bool,
    ) -> Result<TextMatches> {
        let engine = self.ocr.clone().ok_or_else(|| {
            Error::Unsupported(
                "ocr",
                "no OCR engine; install tesseract (brew install tesseract, apt install tesseract-ocr)".into(),
            )
        })?;
        let (width, height) = (frame.width, frame.height);
        let pixels = frame.pixels.clone();
        let (query, exact) = (query.trim().to_string(), exact);
        let found = tokio::task::spawn_blocking(move || {
            let boxes = engine.recognize(width, height, &pixels, &language)?;
            Ok::<_, Error>(find(&boxes, &query, exact))
        })
        .await
        .map_err(|join_error| Error::Backend(format!("OCR task failed: {join_error}")))??;
        Ok(TextMatches {
            generation: frame.generation,
            frame_width: width,
            frame_height: height,
            matches: found
                .into_iter()
                .map(|found| {
                    let (x, y) = center(found.rect);
                    TextMatch {
                        text: found.text,
                        confidence: found.confidence,
                        rect: found.rect,
                        x,
                        y,
                    }
                })
                .collect(),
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

/// A copy of `frame` with numbered marks over every match.
pub fn frame_with_marks(frame: &Frame, matches: &[TextMatch]) -> Result<Frame> {
    let mut pixels = frame.pixels.to_vec();
    let rects: Vec<Rect> = matches.iter().map(|found| found.rect).collect();
    draw_marks(frame.width, frame.height, &mut pixels, &rects);
    Frame::new(frame.width, frame.height, frame.generation, pixels.into())
}

/// The SSH target named by a device's `ssh` option.
fn ssh_target(endpoint: &Endpoint) -> Option<SshTarget> {
    let destination = endpoint.option("ssh")?;
    Some(
        SshTarget::new(destination)
            .with_option_list(endpoint.option("ssh_options").unwrap_or_default()),
    )
}

fn unix_millis() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis())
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
