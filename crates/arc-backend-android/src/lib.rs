//! Android devices over ADB: frames from `adb exec-out screencap -p` and input
//! through `adb shell input ...`.
//!
//! The endpoint host is the ADB serial (`emulator-5554` or a USB serial). When
//! `port` is set it names a network ADB device (`host:port`), and `connect`
//! runs `adb connect` before checking `get-state`. `options.binary` (or
//! `ARC_ADB`) overrides the `adb` binary.

use std::io;
use std::path::PathBuf;
use std::process::Output;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arc_core::backend::{
    BackendCapabilities, BackendFactory, ClipboardOp, DisplayInfo, Endpoint, SessionBackend,
};
use arc_core::input::{ButtonState, InputEvent, Key, PointerButton};
use arc_core::{Error, Frame, Protocol, Result};
use async_trait::async_trait;
use tokio::process::Command;
use tokio::sync::watch;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const CAPTURE_TIMEOUT: Duration = Duration::from_secs(15);
const INPUT_TIMEOUT: Duration = Duration::from_secs(10);
const POLL_INTERVAL: Duration = Duration::from_millis(200);

/// Registers the `android` protocol.
pub struct AndroidFactory;

#[async_trait]
impl BackendFactory for AndroidFactory {
    fn protocol(&self) -> Protocol {
        Protocol::Android
    }

    async fn create(&self, endpoint: &Endpoint) -> Result<Arc<dyn SessionBackend>> {
        endpoint.validate()?;
        let host = endpoint.host.trim();
        if host.starts_with('-') {
            return Err(Error::InvalidArgument(format!(
                "ADB serial must not start with `-`: {host:?}"
            )));
        }
        let serial = match endpoint.port {
            Some(port) => format!("{host}:{port}"),
            None => host.to_owned(),
        };
        let binary = endpoint
            .option("binary")
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("ARC_ADB")
                    .filter(|value| !value.is_empty())
                    .map(PathBuf::from)
            })
            .unwrap_or_else(|| PathBuf::from("adb"));
        Ok(Arc::new(AdbBackend::new(
            binary,
            serial,
            endpoint.port.is_some(),
        )))
    }
}

#[derive(Debug, Default)]
struct PointerState {
    x: i32,
    y: i32,
    left_start: Option<(i32, i32)>,
    drag_end: (i32, i32),
    right_start: Option<(i32, i32)>,
}

impl PointerState {
    fn point(&self) -> (i32, i32) {
        (self.x.max(0), self.y.max(0))
    }
}

struct AdbBackend {
    adb: PathBuf,
    serial: String,
    connect_serial: bool,
    frame: Mutex<Option<Frame>>,
    closed: watch::Sender<bool>,
    pointer: Mutex<PointerState>,
}

impl AdbBackend {
    pub(crate) fn new(adb: PathBuf, serial: String, connect_serial: bool) -> Self {
        let (closed, _) = watch::channel(true);
        Self {
            adb,
            serial,
            connect_serial,
            frame: Mutex::new(None),
            closed,
            pointer: Mutex::new(PointerState::default()),
        }
    }

    async fn run_raw(&self, args: &[&str], timeout: Duration) -> Result<Output> {
        let mut command = Command::new(&self.adb);
        command.stdin(std::process::Stdio::null()).args(args);
        self.output(command, timeout, args.first().copied().unwrap_or("adb"))
            .await
    }

    async fn run(&self, args: &[&str], timeout: Duration) -> Result<Output> {
        let mut command = Command::new(&self.adb);
        command
            .stdin(std::process::Stdio::null())
            .args(["-s", self.serial.as_str()])
            .args(args);
        self.output(command, timeout, args.first().copied().unwrap_or("adb"))
            .await
    }

    async fn output(&self, mut command: Command, timeout: Duration, what: &str) -> Result<Output> {
        let output = tokio::time::timeout(timeout, command.output())
            .await
            .map_err(|_| Error::Timeout(format!("adb {what}")))?;
        match output {
            Ok(output) => Ok(output),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Err(Error::Unsupported(
                "android",
                format!("adb binary not found: {}", self.adb.display()),
            )),
            Err(error) => Err(Error::from_io(error)),
        }
    }

    async fn connect_device(&self) -> Result<()> {
        if self.connect_serial {
            let output = self
                .run_raw(&["connect", self.serial.as_str()], CONNECT_TIMEOUT)
                .await?;
            let text = format!(
                "{} {}",
                String::from_utf8_lossy(&output.stdout).trim(),
                String::from_utf8_lossy(&output.stderr).trim()
            );
            let lowered = text.to_ascii_lowercase();
            if !output.status.success()
                || lowered.contains("failed")
                || lowered.contains("unable")
                || lowered.contains("cannot")
            {
                return Err(Error::AuthFailed(format!(
                    "adb connect {}: {}",
                    self.serial,
                    text.trim()
                )));
            }
        }
        let output = self.run(&["get-state"], CONNECT_TIMEOUT).await?;
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        if output.status.success() && stdout == "device" {
            Ok(())
        } else {
            let reason = if stdout.is_empty() { stderr } else { stdout };
            Err(Error::AuthFailed(format!(
                "adb device {} is not ready: {reason}",
                self.serial
            )))
        }
    }

    async fn shell(&self, command: &str) -> Result<()> {
        let output = self.run(&["shell", command], INPUT_TIMEOUT).await?;
        if output.status.success() {
            Ok(())
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let detail = stderr
                .lines()
                .map(str::trim)
                .find(|line| !line.is_empty())
                .unwrap_or("");
            Err(Error::Backend(if detail.is_empty() {
                format!("adb shell {command} failed with {}", output.status)
            } else {
                format!("adb shell {command}: {detail}")
            }))
        }
    }

    async fn capture(&self, timeout: Duration) -> Result<Frame> {
        let timeout = timeout.max(Duration::from_secs(1)).min(CAPTURE_TIMEOUT);
        let output = self.run(&["exec-out", "screencap", "-p"], timeout).await?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let detail = stderr
                .lines()
                .map(str::trim)
                .find(|line| !line.is_empty())
                .unwrap_or("screencap failed");
            return Err(Error::Backend(format!("adb screencap: {detail}")));
        }
        let decoded = image::load_from_memory(&output.stdout)
            .map_err(|error| Error::Backend(format!("decode adb screencap: {error}")))?
            .to_rgba8();
        let (width, height) = decoded.dimensions();
        let pixels: Arc<[u8]> = Arc::from(decoded.into_raw());
        let mut frame = self
            .frame
            .lock()
            .map_err(|_| Error::Backend("adb frame lock poisoned".into()))?;
        if let Some(previous) = frame.as_ref() {
            if previous.pixels.as_ref() == pixels.as_ref() {
                return Ok(previous.clone());
            }
            let next = Frame::new(width, height, previous.generation.saturating_add(1), pixels)?;
            *frame = Some(next.clone());
            return Ok(next);
        }
        let next = Frame::new(width, height, 1, pixels)?;
        *frame = Some(next.clone());
        Ok(next)
    }
    fn plan_input(&self, events: &[InputEvent]) -> Result<Vec<String>> {
        let mut commands = Vec::new();
        let mut text = String::new();
        let mut pointer = self
            .pointer
            .lock()
            .map_err(|_| Error::Backend("adb pointer lock poisoned".into()))?;
        for event in events {
            match event {
                InputEvent::Move { x, y } => {
                    pointer.x = *x;
                    pointer.y = *y;
                    if pointer.left_start.is_some() {
                        pointer.drag_end = pointer.point();
                    }
                }
                InputEvent::Button { button, state } => {
                    let point = pointer.point();
                    match (button, state) {
                        (
                            PointerButton::WheelUp
                            | PointerButton::WheelDown
                            | PointerButton::WheelLeft
                            | PointerButton::WheelRight
                            | PointerButton::Back
                            | PointerButton::Forward,
                            _,
                        ) => {}
                        (PointerButton::Left, ButtonState::Down) => {
                            pointer.left_start = Some(point);
                            pointer.drag_end = point;
                        }
                        (PointerButton::Left, ButtonState::Up) => {
                            if let Some(start) = pointer.left_start.take() {
                                flush_text(&mut text, &mut commands);
                                let end = pointer.drag_end;
                                let distance = (end.0 - start.0).abs() + (end.1 - start.1).abs();
                                if distance >= 8 {
                                    commands.push(format!(
                                        "input swipe {} {} {} {} 300",
                                        start.0, start.1, end.0, end.1
                                    ));
                                } else {
                                    commands.push(format!("input tap {} {}", start.0, start.1));
                                }
                            }
                        }
                        (PointerButton::Right, ButtonState::Down) => {
                            pointer.right_start = Some(point);
                        }
                        (PointerButton::Right, ButtonState::Up) => {
                            if let Some(start) = pointer.right_start.take() {
                                flush_text(&mut text, &mut commands);
                                commands.push(format!(
                                    "input swipe {} {} {} {} 600",
                                    start.0, start.1, start.0, start.1
                                ));
                            }
                        }
                        (PointerButton::Middle, ButtonState::Down) => {
                            pointer.left_start = Some(point);
                            pointer.drag_end = point;
                        }
                        (PointerButton::Middle, ButtonState::Up) => {
                            if let Some(start) = pointer.left_start.take() {
                                flush_text(&mut text, &mut commands);
                                let end = pointer.drag_end;
                                if end == start {
                                    commands.push(format!("input tap {} {}", start.0, start.1));
                                } else {
                                    commands.push(format!(
                                        "input swipe {} {} {} {} 300",
                                        start.0, start.1, end.0, end.1
                                    ));
                                }
                            }
                        }
                    }
                }
                InputEvent::Wheel { .. } => {}
                InputEvent::Key { key, state } => {
                    if matches!(state, ButtonState::Up) {
                        continue;
                    }
                    match key {
                        Key::Char('\n') | Key::Char('\r') => {
                            flush_text(&mut text, &mut commands);
                            commands.push("input keyevent KEYCODE_ENTER".into());
                        }
                        Key::Char('\t') => {
                            flush_text(&mut text, &mut commands);
                            commands.push("input keyevent KEYCODE_TAB".into());
                        }
                        Key::Char(c) => text.push(*c),
                        other => {
                            flush_text(&mut text, &mut commands);
                            let code = android_keycode(*other).ok_or_else(|| {
                                Error::Unsupported(
                                    "android",
                                    format!("key {other} is not mapped to an Android keycode"),
                                )
                            })?;
                            commands.push(format!("input keyevent {code}"));
                        }
                    }
                }
            }
        }
        flush_text(&mut text, &mut commands);
        drop(pointer);
        Ok(commands)
    }
}

#[async_trait]
impl SessionBackend for AdbBackend {
    fn protocol(&self) -> Protocol {
        Protocol::Android
    }

    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities::default()
    }

    fn describe(&self) -> String {
        format!("adb {}", self.serial)
    }

    async fn connect(&self) -> Result<()> {
        self.connect_device().await?;
        let _ = self.closed.send_replace(false);
        Ok(())
    }

    async fn wait_until_closed(&self) {
        let mut closed = self.closed.subscribe();
        loop {
            if *closed.borrow_and_update() {
                return;
            }
            if closed.changed().await.is_err() {
                return;
            }
        }
    }

    fn last_error(&self) -> Option<Error> {
        None
    }

    fn frame(&self) -> Option<Frame> {
        self.frame.lock().ok().and_then(|frame| frame.clone())
    }

    async fn frame_after(&self, after: u64, timeout: Duration) -> Result<Option<Frame>> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if let Some(frame) = self.frame().filter(|frame| frame.generation > after) {
                return Ok(Some(frame));
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Ok(None);
            }
            self.capture(remaining).await?;
            if let Some(frame) = self.frame().filter(|frame| frame.generation > after) {
                return Ok(Some(frame));
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Ok(None);
            }
            tokio::time::sleep(remaining.min(POLL_INTERVAL)).await;
        }
    }

    async fn refresh(&self, timeout: Duration) -> Result<Frame> {
        self.capture(timeout).await
    }

    async fn displays(&self) -> Result<Vec<DisplayInfo>> {
        let frame = match self.frame() {
            Some(frame) => frame,
            None => self.capture(Duration::from_secs(5)).await?,
        };
        Ok(vec![DisplayInfo {
            id: 0,
            x: 0,
            y: 0,
            width: frame.width,
            height: frame.height,
            name: "android".into(),
            primary: true,
        }])
    }

    async fn input(&self, events: &[InputEvent]) -> Result<()> {
        let commands = self.plan_input(events)?;
        for command in commands {
            self.shell(&command).await?;
        }
        Ok(())
    }

    async fn clipboard(&self, _: ClipboardOp) -> Result<Option<String>> {
        Err(Error::Unsupported(
            "android",
            "clipboard is not supported over ADB".into(),
        ))
    }

    async fn disconnect(&self) {
        let _ = self.closed.send_replace(true);
    }
}

fn flush_text(text: &mut String, commands: &mut Vec<String>) {
    if text.is_empty() {
        return;
    }
    let encoded = text.replace(' ', "%s");
    commands.push(format!("input text {}", shell_quote(&encoded)));
    text.clear();
}

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn android_keycode(key: Key) -> Option<&'static str> {
    Some(match key {
        Key::Enter => "KEYCODE_ENTER",
        Key::Tab => "KEYCODE_TAB",
        Key::Space => "KEYCODE_SPACE",
        Key::Backspace => "KEYCODE_DEL",
        Key::Delete => "KEYCODE_FORWARD_DEL",
        Key::Insert => "KEYCODE_INSERT",
        Key::Escape => "KEYCODE_ESCAPE",
        Key::Home => "KEYCODE_HOME",
        Key::End => "KEYCODE_MOVE_END",
        Key::PageUp => "KEYCODE_PAGE_UP",
        Key::PageDown => "KEYCODE_PAGE_DOWN",
        Key::ArrowLeft => "KEYCODE_DPAD_LEFT",
        Key::ArrowRight => "KEYCODE_DPAD_RIGHT",
        Key::ArrowUp => "KEYCODE_DPAD_UP",
        Key::ArrowDown => "KEYCODE_DPAD_DOWN",
        Key::F1 => "KEYCODE_F1",
        Key::F2 => "KEYCODE_F2",
        Key::F3 => "KEYCODE_F3",
        Key::F4 => "KEYCODE_F4",
        Key::F5 => "KEYCODE_F5",
        Key::F6 => "KEYCODE_F6",
        Key::F7 => "KEYCODE_F7",
        Key::F8 => "KEYCODE_F8",
        Key::F9 => "KEYCODE_F9",
        Key::F10 => "KEYCODE_F10",
        Key::F11 => "KEYCODE_F11",
        Key::F12 => "KEYCODE_F12",
        Key::ShiftLeft => "KEYCODE_SHIFT_LEFT",
        Key::ShiftRight => "KEYCODE_SHIFT_RIGHT",
        Key::ControlLeft => "KEYCODE_CTRL_LEFT",
        Key::ControlRight => "KEYCODE_CTRL_RIGHT",
        Key::AltLeft => "KEYCODE_ALT_LEFT",
        Key::AltRight => "KEYCODE_ALT_RIGHT",
        Key::MetaLeft => "KEYCODE_META_LEFT",
        Key::MetaRight => "KEYCODE_META_RIGHT",
        Key::CapsLock => "KEYCODE_CAPS_LOCK",
        Key::NumLock => "KEYCODE_NUM_LOCK",
        Key::ScrollLock => "KEYCODE_SCROLL_LOCK",
        Key::PrintScreen => "KEYCODE_SYSRQ",
        Key::Pause => "KEYCODE_BREAK",
        Key::ContextMenu => "KEYCODE_MENU",
        Key::Char(_) => return None,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::err_expect)]
mod tests {
    use std::path::Path;
    use std::time::Duration;

    use super::*;

    #[cfg(unix)]
    fn fake_bin(dir: &Path, name: &str, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;

        let path = dir.join(name);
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
    async fn android_backend_captures_frames_and_sends_input() {
        let dir = tempfile::tempdir().unwrap();
        let png_path = dir.path().join("screen.png");
        let log = dir.path().join("adb.log");
        let frame = Frame::new(3, 2, 0, Arc::from(vec![10u8; 3 * 2 * 4])).unwrap();
        std::fs::write(&png_path, arc_core::image::encode_png(&frame).unwrap()).unwrap();
        let adb = fake_bin(
            dir.path(),
            "adb",
            &format!(
                r#"printf '%s\n' "$*" >> '{}'
case "$*" in
  *get-state*) echo device ;;
  *screencap*) cat '{}' ;;
  *shell*) exit 0 ;;
esac
exit 0"#,
                log.display(),
                png_path.display()
            ),
        );
        let backend = AdbBackend::new(adb, "emulator-5554".into(), false);
        backend.connect().await.unwrap();
        let shot = backend.refresh(Duration::from_secs(5)).await.unwrap();
        assert_eq!((shot.width, shot.height), (3, 2));
        assert_eq!(shot.generation, 1);
        // The same screenshot keeps the generation.
        let again = backend.refresh(Duration::from_secs(5)).await.unwrap();
        assert_eq!(again.generation, 1);

        backend
            .input(&[
                InputEvent::Move { x: 10, y: 20 },
                InputEvent::Button {
                    button: PointerButton::Left,
                    state: ButtonState::Down,
                },
                InputEvent::Button {
                    button: PointerButton::Left,
                    state: ButtonState::Up,
                },
                InputEvent::Key {
                    key: Key::Char('a'),
                    state: ButtonState::Down,
                },
                InputEvent::Key {
                    key: Key::Char('a'),
                    state: ButtonState::Up,
                },
                InputEvent::Key {
                    key: Key::Char('b'),
                    state: ButtonState::Down,
                },
                InputEvent::Key {
                    key: Key::Char('b'),
                    state: ButtonState::Up,
                },
                InputEvent::Key {
                    key: Key::Char('\n'),
                    state: ButtonState::Down,
                },
                InputEvent::Key {
                    key: Key::Char('\n'),
                    state: ButtonState::Up,
                },
                InputEvent::Move { x: 30, y: 40 },
                InputEvent::Button {
                    button: PointerButton::Left,
                    state: ButtonState::Down,
                },
                InputEvent::Move { x: 130, y: 240 },
                InputEvent::Button {
                    button: PointerButton::Left,
                    state: ButtonState::Up,
                },
                InputEvent::Key {
                    key: Key::Enter,
                    state: ButtonState::Down,
                },
                InputEvent::Key {
                    key: Key::Enter,
                    state: ButtonState::Up,
                },
            ])
            .await
            .unwrap();
        let log = std::fs::read_to_string(&log).unwrap();
        assert!(log.contains("shell input tap 10 20"), "{log}");
        assert!(log.contains("shell input text 'ab'"), "{log}");
        assert!(log.contains("shell input keyevent KEYCODE_ENTER"), "{log}");
        assert!(log.contains("shell input swipe 30 40 130 240 300"), "{log}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn android_backend_reads_the_device_state() {
        let dir = tempfile::tempdir().unwrap();
        let adb = fake_bin(
            dir.path(),
            "adb",
            r#"case "$*" in
  *connect*) echo "connected to 10.0.0.5:5555" ;;
  *get-state*) echo offline ;;
esac"#,
        );
        let backend = AdbBackend::new(adb.clone(), "10.0.0.5:5555".into(), true);
        let err = backend.connect().await.unwrap_err();
        assert!(matches!(err, Error::AuthFailed(_)), "{err}");
        assert!(err.to_string().contains("offline"), "{err}");

        let adb = fake_bin(dir.path(), "adb-wrong-state", r#"echo unauthorized"#);
        let backend = AdbBackend::new(adb, "serial".into(), false);
        let err = backend.connect().await.unwrap_err();
        assert!(matches!(err, Error::AuthFailed(_)), "{err}");
    }
}
