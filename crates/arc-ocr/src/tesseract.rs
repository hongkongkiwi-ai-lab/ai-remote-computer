//! `tesseract` CLI wrapper.

use std::{
    io::{self, Cursor, Read, Write},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use arc_core::{Error, Result, coords::Rect, frame::buffer_len};
use image::{ExtendedColorType, ImageEncoder, codecs::png::PngEncoder};

use crate::{OcrEngine, TextBox};

/// How long one recognition may run before the process is killed.
const TIMEOUT: Duration = Duration::from_secs(20);
const POLL: Duration = Duration::from_millis(25);
/// Characters of stderr kept in an error message.
const STDERR_TAIL: usize = 300;

/// Recognises text with the `tesseract` CLI. [`OcrEngine::recognize`] blocks,
/// so run it on a blocking thread.
#[derive(Debug, Clone)]
pub struct Tesseract {
    binary: PathBuf,
    timeout: Duration,
}

impl Tesseract {
    pub fn from_path(binary: impl Into<PathBuf>) -> Self {
        Self {
            binary: binary.into(),
            timeout: TIMEOUT,
        }
    }

    /// A `Tesseract` engine when the binary is on PATH, else None.
    pub fn detect() -> Option<Self> {
        let name = if cfg!(windows) {
            "tesseract.exe"
        } else {
            "tesseract"
        };
        let path = std::env::var_os("PATH")?;
        std::env::split_paths(&path)
            .map(|dir| dir.join(name))
            .find(|candidate| is_executable(candidate))
            .map(Self::from_path)
    }

    fn run(&self, png: Vec<u8>, languages: &str) -> Result<String> {
        let mut child = Command::new(&self.binary)
            .args(["stdin", "stdout", "-l", languages, "--psm", "11", "tsv"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(Error::from_io)?;
        let pipes = (child.stdin.take(), child.stdout.take(), child.stderr.take());
        let (mut stdin, mut stdout, mut stderr) = match pipes {
            (Some(stdin), Some(stdout), Some(stderr)) => (stdin, stdout, stderr),
            _ => {
                abort(&mut child);
                return Err(Error::Backend("tesseract pipes unavailable".into()));
            }
        };
        // Helper threads: a pipe that fills up in either direction would else
        // deadlock. Dropping `stdin` at the end of its thread closes it.
        let writer = thread::spawn(move || stdin.write_all(&png));
        let out = thread::spawn(move || read_all(&mut stdout));
        let err = thread::spawn(move || read_all(&mut stderr));

        let deadline = Instant::now() + self.timeout;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if Instant::now() < deadline => thread::sleep(POLL),
                Ok(None) => {
                    abort(&mut child);
                    return Err(Error::Timeout("tesseract to finish".into()));
                }
                Err(e) => {
                    abort(&mut child);
                    return Err(Error::from_io(e));
                }
            }
        };
        // Not joined: tesseract may exit before reading all of stdin, and the
        // exit status already says whether that mattered.
        drop(writer);
        let read = |reader: thread::JoinHandle<io::Result<Vec<u8>>>| {
            reader
                .join()
                .map_err(|_| Error::Backend("tesseract output reader panicked".into()))
                .and_then(|bytes| bytes.map_err(Error::from_io))
        };
        if !status.success() {
            let stderr = read(err)?;
            let stderr = String::from_utf8_lossy(&stderr);
            let detail = tail(&stderr, STDERR_TAIL).trim();
            return Err(Error::Backend(format!(
                "tesseract failed ({status}): {detail}"
            )));
        }
        let stdout = read(out)?;
        Ok(String::from_utf8_lossy(&stdout).into_owned())
    }
}

impl OcrEngine for Tesseract {
    fn name(&self) -> &'static str {
        "tesseract"
    }

    fn recognize(
        &self,
        width: u32,
        height: u32,
        rgba: &[u8],
        languages: &str,
    ) -> Result<Vec<TextBox>> {
        if width == 0 || height == 0 {
            return Err(Error::InvalidArgument(format!(
                "{width}x{height} image is empty"
            )));
        }
        let expected = buffer_len(width, height)?;
        if rgba.len() != expected {
            return Err(Error::InvalidArgument(format!(
                "RGBA buffer is {} bytes, expected {expected} for a {width}x{height} image",
                rgba.len()
            )));
        }
        check_languages(languages)?;
        let png = encode_png(width, height, rgba)?;
        let tsv = self.run(png, languages)?;
        Ok(parse_tsv(&tsv))
    }
}

/// Kills a child that is no longer wanted and reaps it.
fn abort(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn read_all(reader: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader.read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn encode_png(width: u32, height: u32, rgba: &[u8]) -> Result<Vec<u8>> {
    let mut png = Vec::new();
    PngEncoder::new(&mut Cursor::new(&mut png))
        .write_image(rgba, width, height, ExtendedColorType::Rgba8)
        .map_err(|e| Error::Backend(format!("PNG encode failed: {e}")))?;
    Ok(png)
}

fn check_languages(languages: &str) -> Result<()> {
    let valid = !languages.is_empty()
        && languages.split('+').all(|lang| {
            !lang.is_empty() && lang.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        });
    if !valid {
        return Err(Error::InvalidArgument(format!(
            "languages must look like \"eng\" or \"eng+deu\", got {languages:?}"
        )));
    }
    Ok(())
}

/// Reads tesseract's TSV output into word boxes in reading order: words of one
/// line (`block_num`, `par_num`, `line_num`) stay together, in `word_num` order.
/// Rows that are not confident words are skipped.
fn parse_tsv(tsv: &str) -> Vec<TextBox> {
    let mut rows = Vec::new();
    for line in tsv.lines().skip(1) {
        let columns: Vec<&str> = line.split('\t').collect();
        if columns.first() != Some(&"5") {
            continue;
        }
        if let Some(row) = word(&columns) {
            rows.push(row);
        }
    }
    rows.sort_by_key(|(key, _)| *key);
    rows.into_iter().map(|(_, b)| b).collect()
}

/// The `(block_num, par_num, line_num, word_num)` key and box of one level-5
/// row, or None for an empty or malformed row.
fn word(columns: &[&str]) -> Option<([u32; 4], TextBox)> {
    let uint = |i: usize| columns.get(i)?.trim().parse::<u32>().ok();
    let confidence = columns
        .get(10)?
        .trim()
        .parse::<f32>()
        .ok()
        .filter(|c| *c >= 0.0)?;
    let text = columns.get(11)?.trim();
    let rect = Rect {
        x: uint(6)?,
        y: uint(7)?,
        width: uint(8)?,
        height: uint(9)?,
    };
    if text.is_empty() || rect.width == 0 || rect.height == 0 {
        return None;
    }
    Some((
        [uint(2)?, uint(3)?, uint(4)?, uint(5)?],
        TextBox {
            text: text.to_owned(),
            confidence: (confidence / 100.0).clamp(0.0, 1.0),
            rect,
        },
    ))
}

/// Last `max` characters of `text`.
fn tail(text: &str, max: usize) -> &str {
    let start = text
        .char_indices()
        .rev()
        .nth(max.saturating_sub(1))
        .map_or(0, |(i, _)| i);
    &text[start..]
}

fn is_executable(path: &Path) -> bool {
    let Ok(metadata) = std::fs::metadata(path) else {
        return false;
    };
    if !metadata.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::err_expect)]
mod tests {
    use std::time::Instant;

    use super::*;
    use crate::find;

    const HEADER: &str = "level\tpage_num\tblock_num\tpar_num\tline_num\tword_num\tleft\ttop\twidth\theight\tconf\ttext\n";

    fn rect(x: u32, y: u32, width: u32, height: u32) -> Rect {
        Rect {
            x,
            y,
            width,
            height,
        }
    }

    fn tsv(rows: &[&str]) -> String {
        format!("{HEADER}{}", rows.join("\n"))
    }

    #[test]
    fn tsv_keeps_confident_words_in_reading_order() {
        let tsv = tsv(&[
            "1\t1\t0\t0\t0\t0\t0\t0\t0\t0\t-1\t",
            "5\t1\t1\t1\t2\t1\t10\t30\t40\t12\t96\tWorld",
            "5\t1\t1\t1\t1\t1\t0\t0\t30\t12\t-1\tDropped",
            "5\t1\t1\t1\t1\t2\t36\t0\t44\t12\t87.5\tHello",
            "5\t1\t1\t1\t1\t1\t0\t0\t30\t12\t100\tSay",
            "5\t1\t1\t1\t1\t3\t100\t0\t0\t12\t50\tZeroWidth",
            "5\t1\t1\t1\t1\t3\t100\t0\t20\t12\t50\tLast",
            "5\t1\t1\t1\t1\t3\tbogus\t0\t20\t12\t50\tOdd",
            "garbage",
            "",
        ]);
        let boxes = parse_tsv(&tsv);
        let got: Vec<(&str, f32, Rect)> = boxes
            .iter()
            .map(|b| (b.text.as_str(), b.confidence, b.rect))
            .collect();
        assert_eq!(
            got,
            [
                ("Say", 1.0, rect(0, 0, 30, 12)),
                ("Hello", 0.875, rect(36, 0, 44, 12)),
                ("Last", 0.5, rect(100, 0, 20, 12)),
                ("World", 0.96, rect(10, 30, 40, 12)),
            ]
        );
        assert!(parse_tsv(HEADER).is_empty());
        assert!(parse_tsv("").is_empty());
    }

    #[test]
    fn bad_input_is_rejected_before_tesseract_runs() {
        let engine = Tesseract::from_path("/nonexistent/tesseract");
        let err = engine.recognize(2, 2, &[0; 8], "eng").unwrap_err();
        assert!(matches!(err, Error::InvalidArgument(_)), "{err:?}");
        let err = engine.recognize(0, 4, &[], "eng").unwrap_err();
        assert!(matches!(err, Error::InvalidArgument(_)), "{err:?}");
        let err = engine.recognize(1, 1, &[0; 4], "eng osd").unwrap_err();
        assert!(matches!(err, Error::InvalidArgument(_)), "{err:?}");
    }

    #[test]
    fn a_missing_binary_is_an_io_error() {
        let engine = Tesseract::from_path("/nonexistent/dir/tesseract-arc-ocr-test");
        let err = engine.recognize(1, 1, &[0, 0, 0, 255], "eng").unwrap_err();
        match err {
            Error::Io(e) => assert_eq!(e.kind(), std::io::ErrorKind::NotFound),
            other => panic!("expected Error::Io, got {other:?}"),
        }
    }

    #[test]
    #[cfg(unix)]
    fn a_hung_binary_is_killed_after_the_timeout() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("arc-ocr-{}", std::process::id()));
        let script = dir.join("slow.sh");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&script, "#!/bin/sh\nexec sleep 60\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let engine = Tesseract {
            binary: script,
            timeout: Duration::from_millis(300),
        };

        let started = Instant::now();
        let err = engine.recognize(1, 1, &[0, 0, 0, 255], "eng").unwrap_err();
        std::fs::remove_dir_all(&dir).unwrap();

        assert!(matches!(err, Error::Timeout(_)), "{err:?}");
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[test]
    #[ignore = "needs tesseract"]
    fn recognizes_rendered_words() {
        let Some((font_path, font)) = load_font() else {
            return;
        };
        println!("font {font_path}");
        const WORDS: [(&str, i32, i32); 8] = [
            ("File", 40, 40),
            ("Edit", 260, 40),
            ("View", 480, 40),
            ("Help", 700, 40),
            ("Cancel", 40, 130),
            ("Settings", 260, 130),
            ("Delete", 480, 130),
            ("Connect", 700, 130),
        ];
        let mut image = image::RgbaImage::from_pixel(900, 200, image::Rgba([255; 4]));
        let scale = ab_glyph::PxScale { x: 32.0, y: 32.0 };
        for (word, x, y) in WORDS {
            imageproc::drawing::draw_text_mut(
                &mut image,
                image::Rgba([0, 0, 0, 255]),
                x,
                y,
                scale,
                &font,
                word,
            );
        }
        let engine = Tesseract::detect().expect("tesseract on PATH");
        let boxes = engine
            .recognize(image.width(), image.height(), image.as_raw(), "eng")
            .expect("tesseract runs");
        for (word, ..) in WORDS {
            let hits = find(&boxes, word, true);
            assert_eq!(hits.len(), 1, "{word}: {boxes:?}");
            println!("{word}: confidence {:.2}", hits[0].confidence);
        }
    }

    #[test]
    #[ignore = "needs tesseract"]
    fn an_unknown_language_is_a_backend_error() {
        let engine = Tesseract::detect().expect("tesseract on PATH");
        let err = engine.recognize(1, 1, &[0, 0, 0, 255], "zzz").unwrap_err();
        match err {
            Error::Backend(msg) => assert!(msg.contains("zzz"), "{msg}"),
            other => panic!("expected Error::Backend, got {other:?}"),
        }
    }

    fn load_font() -> Option<(&'static str, ab_glyph::FontArc)> {
        const FONTS: [&str; 4] = [
            "/System/Library/Fonts/Supplemental/Arial.ttf",
            "/System/Library/Fonts/Helvetica.ttc",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
            "/Library/Fonts/Arial Unicode.ttf",
        ];
        FONTS.iter().find_map(|path| {
            let data = std::fs::read(path).ok()?;
            let font = ab_glyph::FontVec::try_from_vec_and_index(data, 0).ok()?;
            Some((*path, ab_glyph::FontArc::new(font)))
        })
    }
}
