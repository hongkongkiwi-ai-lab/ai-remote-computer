//! Windows Remote Desktop backend built on IronRDP's client engine.
//!
//! The backend negotiates CredSSP (NLA, optionally with Kerberos/IAKerb) or TLS
//! with the server, renders the graphics pipeline (MS-RDPEGFX, optional H.264)
//! or the classic bitmap path, supports RemoteApp (RAIL) and optional RDPDR
//! device/drive redirection, forwards pointer and keyboard input, and exchanges
//! plain-text clipboard contents over CLIPRDR.
//! Unlike VNC, RDP pushes every desktop change, so a frame is always current and
//! `refresh` simply returns the newest one.

mod cliprdr;
mod keys;

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime};

use arc_core::Protocol;
use arc_core::SecretString;
use arc_core::backend::{
    BackendCapabilities, BackendFactory, ClipboardOp, DisplayInfo, Endpoint, SessionBackend,
};
use arc_core::coords::Point;
use arc_core::error::{Error, Result};
use arc_core::frame::{Frame, buffer_len};
use arc_core::input::{ButtonState, InputEvent, Key, PointerButton};
use async_trait::async_trait;
use cliprdr::{ClipEvent, ClipboardProxy, HeadlessCliprdrFactory, PendingPaste};
use ironrdp::client::config::{ClipboardType, ConfigBuilder, Destination};
use ironrdp::client::h264::H264DecoderFactory;
use ironrdp::client::output_channel;
use ironrdp::client::rdp::{
    AutoReconnectDecision, RdpClient, RdpInputEvent, RdpInputSender, RdpOutputEvent,
};
use ironrdp::cliprdr::backend::ClipboardMessage;
use ironrdp::cliprdr::pdu::{ClipboardFormat, ClipboardFormatId};
use ironrdp::connector::credssp::KerberosConfig;
use ironrdp::connector::{ConnectorError, ConnectorErrorKind};
use ironrdp::pdu::input::fast_path::{FastPathInputEvent, KeyboardFlags};
use ironrdp::pdu::input::mouse::{MousePdu, PointerFlags};
use ironrdp::pdu::rdp::capability_sets::MajorPlatformType;
use ironrdp::pdu::rdp::capability_sets::RailSupportLevel;
use ironrdp::pdu::rdp::session_info::LogonErrorNotificationType;
use keys::{Plan, Scan};
use smallvec::SmallVec;
use tokio::sync::{mpsc, watch};

/// How soon after a successful connection a server-initiated disconnect counts as a refused logon.
const LOGON_DROP_WINDOW: Duration = Duration::from_secs(10);
/// Computer name sent to the server (GCC allows 16 characters).
const CLIENT_NAME: &str = "ARC-GATEWAY";
/// How long the first frame may take after the connection attempt starts.
const FIRST_FRAME_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_WHEEL_NOTCHES: i32 = 200;
/// One wheel notch is 120 rotation units (MS-RDPBCGR).
const WHEEL_UNITS: i16 = 120;
const SHIFT: Scan = Scan {
    code: 0x2a,
    prefix: keys::Prefix::None,
};

fn lock<'a, T>(mutex: &'a Mutex<T>, what: &str) -> Result<MutexGuard<'a, T>> {
    mutex
        .lock()
        .map_err(|_| Error::Backend(format!("{what} lock poisoned")))
}

#[derive(Debug, Clone)]
enum RdpState {
    Connecting,
    Connected,
    Reconnecting,
    Ended(Error),
}

/// Desktop pixels: the decode buffer always mirrors the newest frame.
struct Framebuffer {
    width: u32,
    height: u32,
    decode: Vec<u8>,
    published: Option<Arc<Frame>>,
    generation: u64,
}

impl Framebuffer {
    fn new() -> Self {
        Self {
            width: 0,
            height: 0,
            decode: Vec::new(),
            published: None,
            generation: 0,
        }
    }

    /// Resets to a blank desktop of `width` x `height`.
    fn resize(&mut self, width: u32, height: u32) -> Result<()> {
        self.width = width;
        self.height = height;
        self.decode = vec![0u8; buffer_len(width, height)?];
        self.published = None;
        Ok(())
    }

    /// Paints a region of `0x00RRGGBB` pixels. `desktop` is the full desktop size
    /// the update was laid out for; `pixels` holds `region.1` rows of `region.0`
    /// pixels each.
    fn apply(
        &mut self,
        x: u16,
        y: u16,
        desktop: (u16, u16),
        region: (u16, u16),
        pixels: &[u32],
    ) -> Result<()> {
        if (self.width, self.height) != (u32::from(desktop.0), u32::from(desktop.1)) {
            self.resize(u32::from(desktop.0), u32::from(desktop.1))?;
        }
        let (x, y) = (usize::from(x), usize::from(y));
        let (rw, rh) = (usize::from(region.0), usize::from(region.1));
        let (w, h) = (self.width as usize, self.height as usize);
        if pixels.len() < rw * rh {
            return Err(Error::Protocol(format!(
                "RDP update has {} pixels for a {rw}x{rh} region",
                pixels.len()
            )));
        }
        let rows = pixels.chunks_exact(rw).take(rh);
        for (row, source) in rows.enumerate().filter(|(row, _)| y + row < h) {
            let start = ((y + row) * w + x) * 4;
            let dst = self
                .decode
                .get_mut(start..start + rw * 4)
                .ok_or_else(|| Error::Protocol("RDP update lies outside the desktop".into()))?;
            for (dst, value) in dst.as_chunks_mut::<4>().0.iter_mut().zip(source) {
                *dst = [(value >> 16) as u8, (value >> 8) as u8, *value as u8, 255];
            }
        }
        self.publish()
    }

    /// Publishes the decoded pixels as the newest frame. While nobody else holds
    /// the published frame it is updated in place; otherwise a new frame with a
    /// copy is created.
    fn publish(&mut self) -> Result<()> {
        self.generation += 1;
        if let Some(frame) = self.published.as_mut().and_then(Arc::get_mut)
            && let Some(buffer) = Arc::get_mut(&mut frame.pixels)
        {
            buffer.copy_from_slice(&self.decode);
            frame.generation = self.generation;
            frame.captured_at = SystemTime::now();
            return Ok(());
        }
        self.published = Some(Arc::new(Frame::new(
            self.width,
            self.height,
            self.generation,
            Arc::from(self.decode.clone()),
        )?));
        Ok(())
    }
}

struct Shared {
    fb: Mutex<Framebuffer>,
    generation: watch::Sender<u64>,
    clipboard: watch::Sender<Option<Arc<String>>>,
    state: watch::Sender<RdpState>,
    description: Mutex<String>,
    /// The session's input queue, present while a connection is being driven.
    input: Mutex<Option<RdpInputSender>>,
    /// When the server declared the session active; reset on every reconnect.
    connected_at: Mutex<Option<Instant>>,
    /// The last logon error the server reported, formatted.
    logon_error: Mutex<Option<String>>,
    /// Whether any input was sent, which rules out "dropped right after logon".
    input_sent: AtomicBool,
}

impl Shared {
    fn new() -> Self {
        Self {
            fb: Mutex::new(Framebuffer::new()),
            generation: watch::channel(0).0,
            clipboard: watch::channel(None).0,
            state: watch::channel(RdpState::Connecting).0,
            description: Mutex::new(String::new()),
            input: Mutex::new(None),
            connected_at: Mutex::new(None),
            logon_error: Mutex::new(None),
            input_sent: AtomicBool::new(false),
        }
    }

    fn state(&self) -> RdpState {
        self.state.borrow().clone()
    }

    fn frame(&self) -> Option<Frame> {
        lock(&self.fb, "framebuffer")
            .ok()?
            .published
            .as_deref()
            .cloned()
    }

    fn apply(
        &self,
        x: u16,
        y: u16,
        desktop: (u16, u16),
        region: (u16, u16),
        pixels: &[u32],
    ) -> Result<()> {
        let mut fb = lock(&self.fb, "framebuffer")?;
        let result = fb.apply(x, y, desktop, region, pixels);
        let generation = fb.generation;
        drop(fb);
        let _ = self.generation.send_replace(generation);
        result
    }

    fn end(&self, error: Error) {
        let _ = self.state.send_if_modified(|state| {
            if matches!(state, RdpState::Ended(_)) {
                false
            } else {
                *state = RdpState::Ended(error.clone());
                true
            }
        });
    }
}

/// Windows Remote Desktop backend.
pub struct RdpBackend {
    host: String,
    port: u16,
    username: String,
    domain: Option<String>,
    password: SecretString,
    strict_tls: bool,
    /// Windows keyboard layout identifier (KLID) advertised to the server.
    keyboard_layout: Option<u32>,
    /// Desktop size requested through Display Control when both are set.
    desktop: Option<(u16, u16)>,
    /// Advertises the graphics pipeline (MS-RDPEGFX); without it the server sends classic bitmaps.
    graphics_pipeline: bool,
    /// Enable H.264 decoding via platform default decoder (Media Foundation on Windows, OpenH264 when compiled).
    h264: bool,
    /// RemoteApp (RAIL) executable path/alias to launch instead of the desktop shell.
    remote_app: Option<String>,
    /// Working directory for the RemoteApp / alternate shell.
    work_dir: Option<String>,
    /// Optional Kerberos authentication strategy (`iakerb`, `auto`, or KDC proxy URL).
    kerberos: Option<KerberosMode>,
    /// Optional RDPDR (device/drive redirection) toggle.
    #[cfg(feature = "rdpdr")]
    rdpdr: bool,
    /// Drive redirection selector (`all`, `none`, or comma-separated drive letters) when `rdpdr` is enabled.
    #[cfg(feature = "rdpdr")]
    drives: Option<String>,
    /// Optional serial/parallel COM port redirection when `rdpdr` is enabled.
    #[cfg(feature = "rdpdr")]
    ports: bool,
    shared: Arc<Shared>,
    /// Text announced to the remote clipboard, served when the remote pastes.
    pending_paste: PendingPaste,
    /// The task forwarding session events; it ends when the session thread does.
    driver: Mutex<Option<tokio::task::JoinHandle<()>>>,
    pressed: Mutex<Pressed>,
}

#[derive(Default)]
struct Pressed {
    scans: HashSet<Scan>,
    unicode: HashSet<u16>,
    /// How each held key was sent, so the release matches the press.
    kinds: HashMap<Key, Plan>,
    /// The key for which Shift was pressed on the caller's behalf.
    synthetic_shift: Option<Key>,
    buttons: u8,
    x: u16,
    y: u16,
}

impl Pressed {
    fn shift_held(&self) -> bool {
        self.scans.contains(&SHIFT)
            || self.scans.contains(&Scan {
                code: 0x36,
                prefix: keys::Prefix::None,
            })
    }

    fn shortcut_held(&self) -> bool {
        const CTRL_L: Scan = Scan {
            code: 0x1d,
            prefix: keys::Prefix::None,
        };
        const CTRL_R: Scan = Scan {
            code: 0x1d,
            prefix: keys::Prefix::Extended,
        };
        const ALT_L: Scan = Scan {
            code: 0x38,
            prefix: keys::Prefix::None,
        };
        const ALT_R: Scan = Scan {
            code: 0x38,
            prefix: keys::Prefix::Extended,
        };
        const META_L: Scan = Scan {
            code: 0x5b,
            prefix: keys::Prefix::Extended,
        };
        const META_R: Scan = Scan {
            code: 0x5c,
            prefix: keys::Prefix::Extended,
        };
        [CTRL_L, CTRL_R, ALT_L, ALT_R, META_L, META_R]
            .iter()
            .any(|scan| self.scans.contains(scan))
    }
}

impl fmt::Debug for RdpBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RdpBackend")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .finish()
    }
}

impl RdpBackend {
    /// Builds an unconnected backend from a device endpoint.
    pub fn new(endpoint: &Endpoint) -> Result<Self> {
        endpoint.validate()?;
        let port = endpoint
            .effective_port()
            .ok_or_else(|| Error::InvalidArgument("rdp devices need a port".into()))?;
        let username = endpoint
            .username
            .clone()
            .filter(|u| !u.is_empty())
            .ok_or_else(|| Error::InvalidArgument("rdp devices need a username".into()))?;
        let password = endpoint
            .password
            .clone()
            .filter(|p| !p.is_empty())
            .ok_or_else(|| Error::InvalidArgument("rdp devices need a password".into()))?;
        let strict_tls = match endpoint.option("tls") {
            None | Some("accept-untrusted") => false,
            Some("strict") => true,
            Some(other) => {
                return Err(Error::InvalidArgument(format!(
                    "unknown rdp tls option {other:?} (strict or accept-untrusted)"
                )));
            }
        };
        let desktop = match (endpoint.option("width"), endpoint.option("height")) {
            (Some(width), Some(height)) => {
                let dimension = |value: &str, name: &str| -> Result<u16> {
                    let parsed: u16 = value.trim().parse().map_err(|_| {
                        Error::InvalidArgument(format!("rdp option {name} must be a number"))
                    })?;
                    if !(640..=8192).contains(&parsed) {
                        return Err(Error::InvalidArgument(format!(
                            "rdp option {name} must be between 640 and 8192"
                        )));
                    }
                    Ok(parsed)
                };
                Some((dimension(width, "width")?, dimension(height, "height")?))
            }
            _ => None,
        };
        let graphics_pipeline = match endpoint.option("graphics") {
            None | Some("pipeline") => true,
            Some("bitmap") => false,
            Some(other) => {
                return Err(Error::InvalidArgument(format!(
                    "unknown rdp graphics option {other:?} (pipeline or bitmap)"
                )));
            }
        };
        let h264 = match endpoint.option("h264") {
            None | Some("false") | Some("off") | Some("0") => false,
            Some("true") | Some("on") | Some("1") | Some("auto") => true,
            Some(other) => {
                return Err(Error::InvalidArgument(format!(
                    "unknown rdp h264 option {other:?} (auto, true or false)"
                )));
            }
        };
        let remote_app = endpoint
            .option("remote-app")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let work_dir = endpoint
            .option("work-dir")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let kerberos = parse_kerberos(endpoint.option("kerberos"), endpoint.option("kdc-url"))?;
        let rdpdr = parse_bool_option(endpoint.option("rdpdr"), "rdpdr")?;
        let ports = parse_bool_option(endpoint.option("ports"), "ports")?;
        let drives = endpoint
            .option("drives")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        #[cfg(not(feature = "rdpdr"))]
        if rdpdr || ports || drives.is_some() {
            return Err(Error::InvalidArgument(
                "rdpdr/drives/ports require building arc-backend-rdp with feature \"rdpdr\"".into(),
            ));
        }
        Ok(Self {
            host: endpoint.host.clone(),
            port,
            username,
            domain: endpoint.option("domain").map(str::to_string),
            password,
            strict_tls,
            keyboard_layout: match endpoint.option("layout") {
                Some(value) => Some(parse_layout(value)?),
                None => None,
            },
            desktop,
            graphics_pipeline,
            h264,
            remote_app,
            work_dir,
            kerberos,
            #[cfg(feature = "rdpdr")]
            rdpdr,
            #[cfg(feature = "rdpdr")]
            drives,
            #[cfg(feature = "rdpdr")]
            ports,
            shared: Arc::new(Shared::new()),
            pending_paste: Arc::new(Mutex::new(None)),
            driver: Mutex::new(None),
            pressed: Mutex::new(Pressed::default()),
        })
    }

    fn build_config(&self) -> Result<ironrdp::client::config::Config> {
        let destination = Destination::new(format!("{}:{}", self.host, self.port))
            .map_err(|e| Error::InvalidArgument(format!("rdp host {:?}: {e}", self.host)))?;
        let mut builder = ConfigBuilder::new()
            .with_destination(destination)
            .with_username(self.username.clone())
            .with_password(self.password.expose().to_string())
            // Identity reported to the server; the build number is the
            // Windows 10 2004 value most servers expect.
            .with_client_build(19041)
            .with_client_dir("C:\\Windows\\System32\\mstscax.dll")
            .with_client_name(CLIENT_NAME)
            .with_platform(MajorPlatformType::WINDOWS)
            // Agents pass explicit credentials, so the server should not show a logon prompt.
            .with_autologon(true)
            // Only advertise AVC when the caller enables `h264=auto|true`; otherwise
            // keep to codecs IronRDP decodes itself.
            .with_h264_decoder(if self.h264 {
                H264DecoderFactory::platform_default()
            } else {
                None
            })
            .with_graphics_pipeline(self.graphics_pipeline)
            .with_clipboard(ClipboardType::Enable);
        if let Some(app) = &self.remote_app {
            builder = builder
                .with_remote_application_mode(true)
                .with_rail_support_level(RailSupportLevel::SUPPORTED)
                .with_alternate_shell(app.clone());
            #[cfg(feature = "rail-dvc")]
            {
                builder = builder.with_rail_dvc(true);
            }
        }
        if let Some(work_dir) = &self.work_dir {
            builder = builder.with_work_dir(work_dir.clone());
        }
        if let Some(mode) = &self.kerberos {
            let cfg = match mode {
                KerberosMode::IAKerb => KerberosConfig::new_with_iakerb(self.host.clone()),
                KerberosMode::KdcUrl(url) => {
                    KerberosConfig::new_with_kdc_url(Some(url.clone()), self.host.clone())
                        .map_err(|e| Error::InvalidArgument(format!("rdp kerberos kdc-url: {e}")))?
                }
            };
            builder = builder.with_kerberos_config(cfg);
        }
        #[cfg(feature = "rdpdr")]
        if self.rdpdr || self.drives.is_some() || self.ports {
            builder = builder.with_rdpdr(true).with_ports(self.ports);
            if let Some(drives) = &self.drives {
                builder = builder.with_drive_redirection(parse_drive_redirection(drives)?);
            }
        }
        if let Some(domain) = &self.domain {
            builder = builder.with_domain(domain.clone());
        }
        if let Some(layout) = self.keyboard_layout {
            builder = builder.with_keyboard_layout(layout);
        }
        if self.strict_tls {
            builder =
                builder.with_certificate_validation(ironrdp_tls::CertificateValidation::Strict);
        }
        if let Some((width, height)) = self.desktop {
            builder = builder
                .with_desktop_width(width)
                .with_desktop_height(height);
        }
        builder
            .build()
            .map_err(|e| Error::InvalidArgument(format!("rdp configuration: {e}")))
    }

    fn sender(&self) -> Result<RdpInputSender> {
        lock(&self.shared.input, "input queue")?
            .clone()
            .ok_or_else(|| Error::NotConnected("disconnected".into()))
    }

    /// Asks the session loop to exit; it ends on its own once the server acks.
    fn stop_driver(&self) {
        if let Ok(mut input) = self.shared.input.lock()
            && let Some(input) = input.take()
        {
            input.request_close();
        }
        self.driver.lock().ok().and_then(|mut driver| driver.take());
    }

    fn pointer(&self, pressed: &Pressed, flags: PointerFlags, units: i16) -> FastPathInputEvent {
        FastPathInputEvent::MouseEvent(MousePdu {
            x_position: pressed.x,
            y_position: pressed.y,
            flags,
            number_of_wheel_rotation_units: units,
        })
    }

    fn wheel(
        &self,
        pressed: &Pressed,
        horizontal: bool,
        positive: bool,
        notches: u32,
        out: &mut Vec<FastPathInputEvent>,
    ) {
        let axis = if horizontal {
            PointerFlags::HORIZONTAL_WHEEL
        } else {
            PointerFlags::VERTICAL_WHEEL
        };
        // Positive vertical units scroll up (away from the user); positive horizontal units scroll right.
        let units = if horizontal == positive {
            WHEEL_UNITS
        } else {
            -WHEEL_UNITS
        };
        for _ in 0..notches.min(u32::try_from(MAX_WHEEL_NOTCHES).unwrap_or(1)) {
            out.push(self.pointer(pressed, PointerFlags::DOWN | axis, units));
        }
    }

    fn encode_input(&self, events: &[InputEvent]) -> Result<Vec<FastPathInputEvent>> {
        if !matches!(self.shared.state(), RdpState::Connected) {
            return Err(Error::NotConnected(self.shared.state().label().to_string()));
        }
        let mut out = Vec::with_capacity(events.len() * 2);
        let (fb_w, fb_h) = {
            let fb = lock(&self.shared.fb, "framebuffer")?;
            (fb.width, fb.height)
        };
        let mut pressed = lock(&self.pressed, "pressed-key")?;
        for event in events {
            match *event {
                InputEvent::Move { x, y } => {
                    (pressed.x, pressed.y) = Point { x, y }.clamp_to(fb_w, fb_h);
                    out.push(self.pointer(&pressed, PointerFlags::MOVE, 0));
                }
                InputEvent::Button { button, state } => match button {
                    PointerButton::WheelUp => self.wheel(
                        &pressed,
                        false,
                        true,
                        u32::from(state == ButtonState::Down),
                        &mut out,
                    ),
                    PointerButton::WheelDown => self.wheel(
                        &pressed,
                        false,
                        false,
                        u32::from(state == ButtonState::Down),
                        &mut out,
                    ),
                    PointerButton::WheelLeft => self.wheel(
                        &pressed,
                        true,
                        false,
                        u32::from(state == ButtonState::Down),
                        &mut out,
                    ),
                    PointerButton::WheelRight => self.wheel(
                        &pressed,
                        true,
                        true,
                        u32::from(state == ButtonState::Down),
                        &mut out,
                    ),
                    PointerButton::Back | PointerButton::Forward => {
                        return Err(Error::Unsupported(
                            "rdp",
                            "back and forward mouse buttons".into(),
                        ));
                    }
                    PointerButton::Left | PointerButton::Middle | PointerButton::Right => {
                        let flag = match button {
                            PointerButton::Left => PointerFlags::LEFT_BUTTON,
                            PointerButton::Middle => PointerFlags::MIDDLE_BUTTON_OR_WHEEL,
                            PointerButton::Right => PointerFlags::RIGHT_BUTTON,
                            PointerButton::WheelUp
                            | PointerButton::WheelDown
                            | PointerButton::WheelLeft
                            | PointerButton::WheelRight
                            | PointerButton::Back
                            | PointerButton::Forward => {
                                unreachable!("handled above")
                            }
                        };
                        if state == ButtonState::Down {
                            pressed.buttons |= button_bit(button);
                            out.push(self.pointer(&pressed, PointerFlags::DOWN | flag, 0));
                        } else {
                            pressed.buttons &= !button_bit(button);
                            out.push(self.pointer(&pressed, flag, 0));
                        }
                    }
                },
                InputEvent::Wheel {
                    horizontal,
                    vertical,
                } => {
                    let vertical = vertical.clamp(-MAX_WHEEL_NOTCHES, MAX_WHEEL_NOTCHES);
                    let horizontal = horizontal.clamp(-MAX_WHEEL_NOTCHES, MAX_WHEEL_NOTCHES);
                    if vertical != 0 {
                        self.wheel(
                            &pressed,
                            false,
                            vertical < 0,
                            vertical.unsigned_abs(),
                            &mut out,
                        );
                    }
                    if horizontal != 0 {
                        self.wheel(
                            &pressed,
                            true,
                            horizontal > 0,
                            horizontal.unsigned_abs(),
                            &mut out,
                        );
                    }
                }
                InputEvent::Key { key, state } => match state {
                    ButtonState::Down => {
                        if let Some((press, _)) = keys::sequence(key) {
                            out.extend(press);
                            pressed.kinds.insert(key, Plan::Sequence);
                            continue;
                        }
                        let Some((plan, synthetic)) =
                            keys::plan(key, pressed.shift_held(), pressed.shortcut_held())
                        else {
                            continue;
                        };
                        if synthetic {
                            out.push(keys::event(SHIFT, true));
                            pressed.scans.insert(SHIFT);
                            pressed.synthetic_shift = Some(key);
                        }
                        match &plan {
                            Plan::Scans(scans) => {
                                for scan in scans {
                                    out.push(keys::event(*scan, true));
                                    pressed.scans.insert(*scan);
                                }
                            }
                            Plan::Unicode(unit) => {
                                out.push(FastPathInputEvent::UnicodeKeyboardEvent(
                                    KeyboardFlags::empty(),
                                    *unit,
                                ));
                                pressed.unicode.insert(*unit);
                            }
                            Plan::Sequence => {}
                        }
                        pressed.kinds.insert(key, plan);
                    }
                    ButtonState::Up => {
                        let synthetic = pressed
                            .synthetic_shift
                            .take_if(|owner| *owner == key)
                            .is_some();
                        match pressed.kinds.remove(&key) {
                            Some(Plan::Scans(scans)) => {
                                for scan in scans.iter().rev() {
                                    out.push(keys::event(*scan, false));
                                    pressed.scans.remove(scan);
                                }
                            }
                            Some(Plan::Unicode(unit)) => {
                                out.push(FastPathInputEvent::UnicodeKeyboardEvent(
                                    KeyboardFlags::RELEASE,
                                    unit,
                                ));
                                pressed.unicode.remove(&unit);
                            }
                            Some(Plan::Sequence) => {
                                if let Some((_, release)) = keys::sequence(key) {
                                    out.extend(release);
                                }
                            }
                            None => {}
                        }
                        if synthetic {
                            out.push(keys::event(SHIFT, false));
                            pressed.scans.remove(&SHIFT);
                        }
                    }
                },
            }
        }
        Ok(out)
    }

    /// Key-up and button-up events for everything this backend pressed.
    fn release_events(&self) -> Vec<FastPathInputEvent> {
        let Ok(mut pressed) = self.pressed.lock() else {
            return Vec::new();
        };
        let mut out: Vec<FastPathInputEvent> = pressed
            .scans
            .drain()
            .map(|scan| keys::event(scan, false))
            .collect();
        out.extend(
            pressed
                .unicode
                .drain()
                .map(|unit| FastPathInputEvent::UnicodeKeyboardEvent(KeyboardFlags::RELEASE, unit)),
        );
        pressed.kinds.clear();
        pressed.synthetic_shift = None;
        if pressed.buttons != 0 {
            pressed.buttons = 0;
            out.push(self.pointer(&pressed, PointerFlags::empty(), 0));
        }
        out
    }

    async fn send(&self, events: Vec<FastPathInputEvent>) -> Result<()> {
        self.shared.input_sent.store(true, Ordering::SeqCst);
        // One fast-path PDU carries at most 255 events.
        for chunk in events.chunks(64) {
            let mut batch: SmallVec<[FastPathInputEvent; 2]> = SmallVec::new();
            batch.extend_from_slice(chunk);
            self.sender()?
                .try_send(RdpInputEvent::FastPath(batch))
                .map_err(|_| Error::NotConnected("RDP session is shutting down".into()))?;
        }
        Ok(())
    }
}

/// Parses a keyboard layout id given as decimal (`1033`) or hex (`0x0409`).
fn parse_layout(value: &str) -> Result<u32> {
    let value = value.trim();
    let parsed = match value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        Some(hex) => u32::from_str_radix(hex, 16),
        None => value.parse::<u32>(),
    };
    parsed.map_err(|_| {
        Error::InvalidArgument(format!(
            "rdp option layout must be a decimal or 0x-prefixed number, got {value:?}"
        ))
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum KerberosMode {
    /// Use IAKerb extension to proxy KDC communication over the RDP connection.
    IAKerb,
    /// Use an explicit HTTPS KDC proxy URL.
    KdcUrl(String),
}

fn parse_kerberos(kerberos: Option<&str>, kdc_url: Option<&str>) -> Result<Option<KerberosMode>> {
    if let Some(url) = kdc_url.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(Some(KerberosMode::KdcUrl(url.to_string())));
    }
    let Some(value) = kerberos.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    match value.to_ascii_lowercase().as_str() {
        "off" | "false" | "0" | "none" => Ok(None),
        "iakerb" | "auto" | "true" | "1" | "on" => Ok(Some(KerberosMode::IAKerb)),
        _ if value.starts_with("https://") || value.starts_with("http://") => {
            Ok(Some(KerberosMode::KdcUrl(value.to_string())))
        }
        other => Err(Error::InvalidArgument(format!(
            "unknown rdp kerberos option {other:?} (iakerb, auto, off, or https:// KDC proxy URL)"
        ))),
    }
}

fn parse_bool_option(value: Option<&str>, name: &str) -> Result<bool> {
    match value.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        None | Some("") | Some("false") | Some("off") | Some("0") | Some("no") => Ok(false),
        Some("true") | Some("on") | Some("1") | Some("yes") => Ok(true),
        Some(other) => Err(Error::InvalidArgument(format!(
            "unknown rdp {name} option {other:?} (true or false)"
        ))),
    }
}

#[cfg(feature = "rdpdr")]
fn parse_drive_redirection(
    value: &str,
) -> Result<ironrdp::pdu::rdp::client_info::DriveRedirection> {
    use ironrdp::pdu::rdp::client_info::DriveRedirection;
    match value.trim().to_ascii_lowercase().as_str() {
        "all" | "*" => Ok(DriveRedirection::all()),
        "none" | "off" => Ok(DriveRedirection::empty()),
        "dynamic" => Ok(DriveRedirection::dynamic()),
        other => {
            let mut drives = DriveRedirection::empty();
            for part in other.split(',') {
                let letter = part.trim().trim_end_matches(':');
                let mut chars = letter.chars();
                match (chars.next(), chars.next()) {
                    (Some(c), None) if c.is_ascii_alphabetic() => {
                        let idx = (c.to_ascii_uppercase() as u8) - b'A';
                        drives.set_drive(idx, true);
                    }
                    _ => {
                        return Err(Error::InvalidArgument(format!(
                            "invalid rdp drives entry {part:?} (expected all, none, dynamic, or comma-separated drive letters)"
                        )));
                    }
                }
            }
            Ok(drives)
        }
    }
}

fn button_bit(button: PointerButton) -> u8 {
    match button {
        PointerButton::Left => 1,
        PointerButton::Middle => 2,
        PointerButton::Right => 4,
        PointerButton::Back | PointerButton::Forward => 8,
        PointerButton::WheelUp
        | PointerButton::WheelDown
        | PointerButton::WheelLeft
        | PointerButton::WheelRight => 0,
    }
}

impl RdpState {
    fn label(&self) -> &'static str {
        match self {
            RdpState::Connecting => "connecting",
            RdpState::Connected => "connected",
            RdpState::Reconnecting => "reconnecting",
            RdpState::Ended(_) => "ended",
        }
    }
}

/// A server that accepts the connection and then drops it within seconds, before
/// any input, has almost always refused the logon: some servers (xrdp) close the
/// session instead of sending a logon error.
fn with_logon_verdict(shared: &Shared, error: Error) -> Error {
    let seconds_since_logon = lock(&shared.connected_at, "connected-at")
        .ok()
        .and_then(|at| at.map(|at| at.elapsed()));
    let drop = matches!(seconds_since_logon, Some(elapsed) if elapsed < LOGON_DROP_WINDOW);
    if drop && error.is_disconnect() && !shared.input_sent.load(Ordering::SeqCst) {
        let detail = lock(&shared.logon_error, "logon error")
            .ok()
            .and_then(|info| info.clone());
        let seconds = seconds_since_logon.map_or(0, |elapsed| elapsed.as_secs());
        let reason = match detail {
            Some(detail) => {
                format!("the server ended the session {seconds}s after logon: {detail}")
            }
            None => format!(
                "the server ended the session {seconds}s after logon without any input; the credentials were probably refused"
            ),
        };
        return Error::AuthFailed(reason);
    }
    error
}

/// Connection failures that are about credentials rather than the network.
///
/// The decision is structural: IronRDP reports authentication problems as
/// `ConnectorErrorKind::Credssp` with an SSPI error type or an NT status, never
/// as text.
fn classify(error: &ConnectorError) -> Error {
    let detail = format!("{error:?}");
    if is_credential_failure(error) {
        Error::AuthFailed(detail)
    } else {
        Error::ConnectionClosed(format!("RDP connection failed: {detail}"))
    }
}

fn is_credential_failure(error: &ConnectorError) -> bool {
    match error.kind() {
        ConnectorErrorKind::AccessDenied => true,
        ConnectorErrorKind::Credssp(sspi::Error {
            error_type,
            nstatus,
            ..
        }) => {
            use sspi::ErrorKind;
            matches!(
                *error_type,
                ErrorKind::LogonDenied
                    | ErrorKind::UnknownCredentials
                    | ErrorKind::NoCredentials
                    | ErrorKind::IncompleteCredentials
                    | ErrorKind::WrongPrincipalName
            ) || nstatus.is_some_and(is_logon_status)
        }
        _ => false,
    }
}

/// NT statuses a server returns when the account or password is not accepted.
fn is_logon_status(status: sspi::credssp::NStatusCode) -> bool {
    use sspi::credssp::NStatusCode;
    matches!(
        status,
        NStatusCode::NO_SUCH_USER
            | NStatusCode::WRONG_PASSWORD
            | NStatusCode::PASSWORD_RESTRICTION
            | NStatusCode::PASSWORD_EXPIRED
            | NStatusCode::PASSWORD_MUST_CHANGE
            | NStatusCode::LOGON_FAILURE
            | NStatusCode::ACCOUNT_RESTRICTION
            | NStatusCode::INVALID_LOGON_HOURS
            | NStatusCode::ACCOUNT_DISABLED
            | NStatusCode::ACCOUNT_LOCKED_OUT
            | NStatusCode::LOGON_NOT_GRANTED
            | NStatusCode::LOGON_TYPE_NOT_GRANTED
    )
}

/// Runs one connection: forwards clipboard traffic and consumes output events
/// until the session ends.
async fn drive(
    config: ironrdp::client::config::Config,
    shared: Arc<Shared>,
    proxy: Arc<ClipboardProxy>,
    clipboard_out: mpsc::UnboundedReceiver<ClipboardMessage>,
    pending: PendingPaste,
    desktop: Option<(u16, u16)>,
) {
    let (out_tx, mut out_rx) = output_channel::output_channel(64);
    let (event_tx, event_rx) = mpsc::unbounded_channel::<ClipEvent>();
    let factory = HeadlessCliprdrFactory::new(proxy.clone(), event_tx, pending);
    let client = RdpClient::new(config, out_tx)
        .with_desktop_updates()
        .with_cliprdr_backend_factory(Box::new(factory));
    let input = client.input_sender();
    if let Ok(mut slot) = shared.input.lock() {
        *slot = Some(input.clone());
    }
    // The session loop is single-threaded by design (`RdpClient::run` is not
    // `Send`), so it gets its own thread and runtime.
    let spawned = std::thread::Builder::new()
        .name("arc-rdp-session".into())
        .spawn(move || {
            let session = async move { client.run().await };
            match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime.block_on(session),
                Err(error) => tracing::error!(%error, "cannot start the RDP session runtime"),
            }
        });
    if let Err(error) = spawned {
        shared.end(Error::Backend(format!(
            "cannot start the RDP session thread: {error}"
        )));
        return;
    }
    let mut clipboard_out = Some(clipboard_out);
    let mut clip_events = Some(event_rx);
    let outcome: Result<()> = async {
        loop {
            tokio::select! {
                message = async { match clipboard_out.as_mut() { Some(rx) => rx.recv().await, None => std::future::pending().await } } => {
                    match message {
                        Some(message) => {
                            if input.send_clipboard(message).is_err() {
                                break;
                            }
                        }
                        None => clipboard_out = None,
                    }
                }
                event = async { match clip_events.as_mut() { Some(rx) => rx.recv().await, None => std::future::pending().await } } => {
                    match event {
                        Some(ClipEvent::RemoteText(text)) => { let _ = shared.clipboard.send_replace(Some(Arc::new(text))); }
                        None => clip_events = None,
                    }
                }
                event = out_rx.recv() => {
                    match event {
                        Some(event) => handle_event(&shared, &input, event, desktop).await?,
                        None => break,
                    }
                }
            }
        }
        Ok(())
    }
    .await;
    let error = outcome
        .err()
        .unwrap_or_else(|| Error::ConnectionClosed("RDP session ended".into()));
    shared.end(with_logon_verdict(&shared, error));
}

async fn handle_event(
    shared: &Shared,
    input: &RdpInputSender,
    event: RdpOutputEvent,
    desktop: Option<(u16, u16)>,
) -> Result<()> {
    match event {
        RdpOutputEvent::Connected => {
            *lock(&shared.connected_at, "connected-at")? = Some(Instant::now());
            let _ = shared.state.send_replace(RdpState::Connected);
            if let Some((width, height)) = desktop {
                let _ = input.try_send(RdpInputEvent::Resize {
                    width,
                    height,
                    scale_factor: 100,
                    physical_size: None,
                });
            }
        }
        RdpOutputEvent::Image {
            buffer,
            width,
            height,
        } => {
            shared.apply(
                0,
                0,
                (width.get(), height.get()),
                (width.get(), height.get()),
                &buffer,
            )?;
        }
        RdpOutputEvent::DesktopUpdate(update) => {
            let region = update.region();
            let (rw, rh) = (
                region.right - region.left + 1,
                region.bottom - region.top + 1,
            );
            shared.apply(
                region.left,
                region.top,
                (update.width().get(), update.height().get()),
                (rw, rh),
                update.buffer(),
            )?;
        }
        RdpOutputEvent::AutoReconnecting { response, .. } => {
            let _ = shared.state.send_replace(RdpState::Reconnecting);
            let _ = response.send(AutoReconnectDecision::Continue);
        }
        RdpOutputEvent::AutoReconnected => {
            *lock(&shared.connected_at, "connected-at")? = Some(Instant::now());
            let _ = shared.state.send_replace(RdpState::Connected);
        }
        RdpOutputEvent::ConnectionFailure(error) => return Err(classify(&error)),
        RdpOutputEvent::LogonError(info) => {
            *lock(&shared.logon_error, "logon error")? = Some(format!("{info:?}"));
            // With TLS security (no CredSSP) the server checks the password at
            // logon and reports a refusal here. Nobody is at the screen to retry.
            let refused = match info.error_type {
                LogonErrorNotificationType::AccessDenied => true,
                LogonErrorNotificationType::NtStatus(status) => {
                    is_logon_status(sspi::credssp::NStatusCode(status))
                }
                _ => false,
            };
            if refused {
                return Err(Error::AuthFailed(format!(
                    "the server refused the logon: {:?}",
                    info.error_data
                )));
            }
            tracing::warn!(?info, "RDP server reported a logon error");
        }
        RdpOutputEvent::Terminated(result) => {
            return Err(match result {
                Ok(reason) => Error::ConnectionClosed(format!("RDP session ended: {reason:?}")),
                Err(error) => Error::ConnectionClosed(format!("RDP session error: {error}")),
            });
        }
        _ => {}
    }
    Ok(())
}

#[async_trait]
impl SessionBackend for RdpBackend {
    fn protocol(&self) -> Protocol {
        Protocol::Rdp
    }

    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities {
            clipboard: true,
            resize: true,
            ..BackendCapabilities::default()
        }
    }

    fn describe(&self) -> String {
        lock(&self.shared.description, "description")
            .map(|d| d.clone())
            .unwrap_or_default()
    }

    async fn connect(&self) -> Result<()> {
        self.stop_driver();
        let config = self.build_config()?;
        {
            let mut fb = lock(&self.shared.fb, "framebuffer")?;
            *fb = Framebuffer::new();
            let _ = self.shared.generation.send_replace(0);
        }
        let _ = self.shared.state.send_replace(RdpState::Connecting);
        let domain = self
            .domain
            .as_deref()
            .map(|d| format!("@{d}"))
            .unwrap_or_default();
        *lock(&self.shared.description, "description")? = format!(
            "rdp://{}:{} as {}{}",
            self.host, self.port, self.username, domain
        );

        let (clipboard_tx, clipboard_rx) = mpsc::unbounded_channel::<ClipboardMessage>();
        let task = tokio::spawn(drive(
            config,
            self.shared.clone(),
            ClipboardProxy::new(clipboard_tx),
            clipboard_rx,
            self.pending_paste.clone(),
            self.desktop,
        ));
        *lock(&self.driver, "driver task")? = Some(task);

        let deadline = tokio::time::Instant::now() + FIRST_FRAME_TIMEOUT;
        loop {
            match self.shared.state() {
                RdpState::Ended(error) => return Err(error),
                RdpState::Connected if self.shared.frame().is_some() => return Ok(()),
                _ => {}
            }
            if tokio::time::Instant::now() >= deadline {
                self.stop_driver();
                let error = Error::Timeout("first frame from the RDP server".into());
                self.shared.end(error.clone());
                return Err(error);
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    async fn wait_until_closed(&self) {
        let mut state = self.shared.state.subscribe();
        loop {
            if matches!(*state.borrow_and_update(), RdpState::Ended(_)) {
                return;
            }
            if state.changed().await.is_err() {
                return;
            }
        }
    }

    fn last_error(&self) -> Option<Error> {
        match self.shared.state() {
            RdpState::Ended(error) => Some(error),
            _ => None,
        }
    }

    fn frame(&self) -> Option<Frame> {
        self.shared.frame()
    }

    async fn frame_after(&self, after: u64, timeout: Duration) -> Result<Option<Frame>> {
        let mut generation = self.shared.generation.subscribe();
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if *generation.borrow_and_update() > after {
                return Ok(self.frame());
            }
            if matches!(self.shared.state(), RdpState::Ended(_)) {
                return Ok(None);
            }
            let budget = deadline.saturating_duration_since(tokio::time::Instant::now());
            if budget.is_zero() {
                return Ok(None);
            }
            let _ = tokio::time::timeout(budget, generation.changed()).await;
        }
    }

    /// RDP pushes every change, so the newest frame is already current.
    async fn refresh(&self, _: Duration) -> Result<Frame> {
        if !matches!(self.shared.state(), RdpState::Connected) {
            return Err(Error::NotConnected(self.shared.state().label().to_string()));
        }
        self.shared
            .frame()
            .ok_or_else(|| Error::NotConnected("no frame yet".into()))
    }

    async fn displays(&self) -> Result<Vec<DisplayInfo>> {
        let fb = lock(&self.shared.fb, "framebuffer")?;
        Ok(vec![DisplayInfo {
            x: 0,
            y: 0,
            id: 0,
            width: fb.width,
            height: fb.height,
            name: "0".into(),
            primary: true,
        }])
    }

    async fn input(&self, events: &[InputEvent]) -> Result<()> {
        let encoded = self.encode_input(events)?;
        self.send(encoded).await
    }

    async fn clipboard(&self, op: ClipboardOp) -> Result<Option<String>> {
        match op {
            ClipboardOp::Get => Ok(self.shared.clipboard.borrow().as_deref().cloned()),
            ClipboardOp::Set { text } => {
                *lock(&self.pending_paste, "pending paste")? = Some(text.clone());
                let formats = vec![ClipboardFormat::new(ClipboardFormatId::CF_UNICODETEXT)];
                self.sender()?
                    .send_clipboard(ClipboardMessage::SendInitiateCopy(formats))
                    .map_err(|_| Error::NotConnected("RDP session is shutting down".into()))?;
                let _ = self.shared.clipboard.send_replace(Some(Arc::new(text)));
                Ok(None)
            }
        }
    }

    async fn disconnect(&self) {
        let releases = self.release_events();
        if !releases.is_empty() {
            let _ = self.send(releases).await;
        }
        self.stop_driver();
        self.shared
            .end(Error::ConnectionClosed("session closed".into()));
    }
}

/// Creates RDP backends.
pub struct RdpFactory;

#[async_trait]
impl BackendFactory for RdpFactory {
    fn protocol(&self) -> Protocol {
        Protocol::Rdp
    }

    async fn create(&self, endpoint: &Endpoint) -> Result<Arc<dyn SessionBackend>> {
        Ok(Arc::new(RdpBackend::new(endpoint)?))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn credssp(error: sspi::Error) -> ConnectorError {
        ConnectorError::new("test", ConnectorErrorKind::Credssp(error))
    }

    #[test]
    fn logon_failures_are_classified_from_the_error_structure() {
        let denied = credssp(sspi::Error::new(
            sspi::ErrorKind::LogonDenied,
            "logon denied",
        ));
        assert!(matches!(classify(&denied), Error::AuthFailed(_)));
        let wrong = credssp(sspi::Error::new_with_nstatus(
            sspi::ErrorKind::UnknownCredentials,
            "server refused",
            sspi::credssp::NStatusCode::LOGON_FAILURE,
        ));
        assert!(matches!(classify(&wrong), Error::AuthFailed(_)));
        assert!(is_logon_status(sspi::credssp::NStatusCode::WRONG_PASSWORD));
        assert!(is_logon_status(
            sspi::credssp::NStatusCode::ACCOUNT_LOCKED_OUT
        ));
        assert!(!is_logon_status(sspi::credssp::NStatusCode::IO_TIMEOUT));
        let access = ConnectorError::new("test", ConnectorErrorKind::AccessDenied);
        assert!(matches!(classify(&access), Error::AuthFailed(_)));
    }

    #[test]
    fn network_and_negotiation_failures_are_not_authentication_failures() {
        // A TLS or crypto problem inside CredSSP says nothing about the password.
        let cert = credssp(sspi::Error::new(
            sspi::ErrorKind::UntrustedRoot,
            "untrusted root",
        ));
        assert!(matches!(classify(&cert), Error::ConnectionClosed(_)));
        let generic = ConnectorError::new("test", ConnectorErrorKind::General);
        assert!(matches!(classify(&generic), Error::ConnectionClosed(_)));
    }

    #[test]
    fn layout_option_accepts_decimal_and_hex() {
        assert_eq!(parse_layout("1033").unwrap(), 1033);
        assert_eq!(parse_layout("0x0407").unwrap(), 0x0407);
        assert_eq!(parse_layout(" 0X40C ").unwrap(), 0x40c);
        assert!(parse_layout("de").is_err());
        assert!(parse_layout("").is_err());
    }

    #[test]
    fn graphics_option_selects_pipeline_or_bitmaps() {
        let pipeline = |value: Option<&str>| {
            let mut endpoint = Endpoint::new(Protocol::Rdp, "host");
            endpoint.username = Some("user".into());
            endpoint.password = Some(SecretString::new("secret"));
            if let Some(value) = value {
                endpoint.options.insert("graphics".into(), value.into());
            }
            RdpBackend::new(&endpoint).map(|backend| backend.graphics_pipeline)
        };
        assert!(pipeline(None).unwrap());
        assert!(!pipeline(Some("bitmap")).unwrap());
        assert!(pipeline(Some("avc")).is_err());
    }

    #[test]
    fn h264_remote_app_kerberos_and_rdpdr_options_build_cleanly() {
        let mut endpoint = Endpoint::new(Protocol::Rdp, "win.example");
        endpoint.username = Some("user".into());
        endpoint.password = Some(SecretString::new("secret"));
        endpoint.options.insert("h264".into(), "auto".into());
        endpoint
            .options
            .insert("remote-app".into(), "||notepad".into());
        endpoint
            .options
            .insert("work-dir".into(), "C:\\Temp".into());
        endpoint.options.insert("kerberos".into(), "iakerb".into());
        let backend = RdpBackend::new(&endpoint).unwrap();
        assert!(backend.h264);
        assert_eq!(backend.remote_app.as_deref(), Some("||notepad"));
        assert_eq!(backend.work_dir.as_deref(), Some("C:\\Temp"));
        assert!(matches!(backend.kerberos, Some(KerberosMode::IAKerb)));
        assert!(backend.build_config().is_ok());

        endpoint
            .options
            .insert("kerberos".into(), "https://kdc.example/KdcProxy".into());
        let backend = RdpBackend::new(&endpoint).unwrap();
        assert!(backend.build_config().is_ok());

        endpoint.options.insert("rdpdr".into(), "true".into());
        #[cfg(not(feature = "rdpdr"))]
        assert!(RdpBackend::new(&endpoint).is_err());
    }
}
