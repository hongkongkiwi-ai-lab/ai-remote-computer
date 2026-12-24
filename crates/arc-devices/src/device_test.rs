//! Testing a saved device: the `arc probe` report, then one screenshot.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::mpsc::Sender;
use std::time::Duration;

use arc_core::{Capture, Endpoint, Protocol, ScreenshotOptions, SessionManager};
use arc_store::Device;

use crate::probe;

/// The test of a device, as the UI sees it while it runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TestEvent {
    /// The device moved on to `text`, for example "probing host:5900".
    Step {
        device: String,
        text: String,
    },
    Finished(TestReport),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestReport {
    pub device: String,
    pub probe: Probe,
    pub screenshot: Result<Screenshot, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Probe {
    /// The lines `arc probe` prints.
    Report(Vec<String>),
    /// No probe reaches this display: RustDesk, or a display behind an SSH tunnel.
    NotApplicable,
    /// The probe failed; the screenshot was not attempted.
    Failed(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Screenshot {
    pub path: PathBuf,
    pub width: u32,
    pub height: u32,
    /// Size of the remote display the image was taken from.
    pub display: (u32, u32),
}

impl TestReport {
    /// The status line for the finished test.
    pub fn summary(&self) -> String {
        match (&self.probe, &self.screenshot) {
            (Probe::Failed(error), _) => {
                format!("{}: {error}; no screenshot taken", self.device)
            }
            (_, Ok(shot)) => format!(
                "{}: screenshot {} ({}x{})",
                self.device,
                short_path(&shot.path),
                shot.width,
                shot.height
            ),
            (_, Err(error)) => format!("{}: screenshot failed: {error}", self.device),
        }
    }
}

/// The screenshot path for the status line: relative to `$TMPDIR` when that
/// names its directory, because the temp directory alone is often too long for
/// one line.
fn short_path(path: &Path) -> String {
    let base = std::env::var_os("TMPDIR")
        .is_some()
        .then(std::env::temp_dir);
    short_path_of(path, base.as_deref())
}

fn short_path_of(path: &Path, base: Option<&Path>) -> String {
    base.and_then(|base| path.strip_prefix(base).ok())
        .map_or_else(
            || path.display().to_string(),
            |rest| format!("$TMPDIR/{}", rest.display()),
        )
}

/// Tests `device`, reporting its progress on `events` until nobody reads it.
pub async fn run(device: Device, events: Sender<TestEvent>) {
    let name = device.name.clone();
    let endpoint = &device.endpoint;
    // `arc probe` talks to the display address itself. That is not where the
    // display is reached behind an SSH tunnel or the RustDesk sidecar.
    let probed = matches!(
        endpoint.protocol,
        Protocol::Vnc | Protocol::Ard | Protocol::Rdp
    ) && endpoint.option("ssh").is_none();
    let probe = if !probed {
        Probe::NotApplicable
    } else {
        if !step(&events, &name, format!("probing {}", endpoint.address())) {
            return;
        }
        match probe::probe(
            &endpoint.host,
            endpoint.effective_port().unwrap_or(5900),
            endpoint.protocol,
        )
        .await
        {
            Ok(lines) => Probe::Report(lines),
            Err(error) => {
                send(
                    &events,
                    TestEvent::Finished(TestReport {
                        device: name,
                        probe: Probe::Failed(error),
                        screenshot: Err("not attempted after the probe failed".into()),
                    }),
                );
                return;
            }
        }
    };
    if !step(&events, &name, "taking a screenshot") {
        return;
    }
    let screenshot = screenshot(endpoint, &name).await;
    send(
        &events,
        TestEvent::Finished(TestReport {
            device: name,
            probe,
            screenshot,
        }),
    );
}

/// `false` once the UI is gone and nobody reads the events.
fn step(events: &Sender<TestEvent>, device: &str, text: impl Into<String>) -> bool {
    events
        .send(TestEvent::Step {
            device: device.to_string(),
            text: text.into(),
        })
        .is_ok()
}

fn send(events: &Sender<TestEvent>, event: TestEvent) {
    // A closed UI is the only way this fails, and then nobody is waiting for the result.
    let _ = events.send(event);
}

/// One screenshot of the display, with the pacing of `arc screenshot`.
async fn screenshot(endpoint: &Endpoint, device: &str) -> Result<Screenshot, String> {
    // One session, no reconnects.
    let sessions = SessionManager::new(arc_cli::commands::backends()).with_limits(
        1,
        arc_core::session::DEFAULT_CONNECT_TIMEOUT,
        0,
    );
    let session = sessions
        .connect(endpoint.clone())
        .await
        .map_err(|error| error.to_string())?;
    // Give the desktop a moment to finish drawing (logon screens, session start).
    let _ = session.wait_for_change(Duration::from_secs(2), None).await;
    session
        .settle(Duration::from_millis(400), Duration::from_secs(3))
        .await;
    let capture = session.screenshot(&ScreenshotOptions::default()).await;
    session.close().await;
    let image = match capture {
        Ok(Capture::Image(image)) => image,
        Ok(Capture::Unchanged { .. }) => return Err("the display did not change".into()),
        Err(error) => return Err(error.to_string()),
    };
    save(device, &image)
}

/// Writes the PNG under a private name in the session temp directory.
fn save(device: &str, image: &arc_core::CapturedImage) -> Result<Screenshot, String> {
    let (mut file, path) = tempfile::Builder::new()
        .prefix(&format!("arc-{device}-"))
        .suffix(".png")
        .tempfile()
        .map_err(|error| {
            format!(
                "cannot create the screenshot in {}: {error}",
                std::env::temp_dir().display()
            )
        })?
        .keep()
        .map_err(|error| format!("cannot keep the screenshot: {}", error.error))?;
    file.write_all(&image.data)
        .map_err(|error| format!("cannot write {}: {error}", path.display()))?;
    Ok(Screenshot {
        path,
        width: image.width,
        height: image.height,
        display: (image.frame.width, image.frame.height),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn a_path_under_the_temp_directory_is_written_against_tmpdir() {
        let base = Path::new("/var/folders/xx/T");
        assert_eq!(
            short_path_of(Path::new("/var/folders/xx/T/arc-nas-1.png"), Some(base)),
            "$TMPDIR/arc-nas-1.png"
        );
        assert_eq!(
            short_path_of(Path::new("/var/folders/xx/other/arc-nas-1.png"), Some(base)),
            "/var/folders/xx/other/arc-nas-1.png"
        );
        assert_eq!(
            short_path_of(Path::new("/tmp/arc-nas-1.png"), None),
            "/tmp/arc-nas-1.png"
        );
    }

    #[test]
    fn the_status_line_names_the_screenshot_or_the_failure() {
        let path = PathBuf::from("/tmp/arc-nas-abc.png");
        let shot = Screenshot {
            path: path.clone(),
            width: 1280,
            height: 800,
            display: (2560, 1600),
        };
        let with = |probe, screenshot| TestReport {
            device: "nas".into(),
            probe,
            screenshot,
        };
        assert_eq!(
            with(Probe::NotApplicable, Ok(shot)).summary(),
            format!("nas: screenshot {} (1280x800)", path.display())
        );
        assert_eq!(
            with(Probe::NotApplicable, Err("refused".into())).summary(),
            "nas: screenshot failed: refused"
        );
        assert_eq!(
            with(
                Probe::Failed("no route".into()),
                Err("not attempted".into())
            )
            .summary(),
            "nas: no route; no screenshot taken"
        );
    }
}
