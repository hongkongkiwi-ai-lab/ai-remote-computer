//! Helpers shared by the fuzz targets.
#![forbid(unsafe_code)]

use std::future::Future;
use std::sync::{Mutex, OnceLock};

use arc_backend_vnc::client::{Framebuffer, Shared};
use arc_backend_vnc::rfb::PixelFormat;
use tokio::runtime::{Builder, Runtime};
use tokio::sync::{Mutex as AsyncMutex, watch};

/// One current-thread runtime for the whole process. The parsers are polled
/// inline, so a panic inside them unwinds through `fuzz_target!` and is
/// reported instead of being swallowed by a spawned task.
static RUNTIME: OnceLock<Runtime> = OnceLock::new();

pub fn block_on<F: Future>(future: F) -> F::Output {
    RUNTIME
        .get_or_init(|| {
            Builder::new_current_thread()
                .build()
                .unwrap_or_else(|error| panic!("cannot start the tokio runtime: {error}"))
        })
        .block_on(future)
}

/// Server pixel formats that together reach every branch of
/// `PixelFormat::to_rgba` and of the `CPIXEL` size rule. The first input byte
/// picks one.
pub const FORMATS: [PixelFormat; 9] = [
    // The format the client asks for: 32 bpp, BGRX in the low 24 bits.
    PixelFormat {
        bits_per_pixel: 32,
        depth: 24,
        big_endian: false,
        true_colour: true,
        red_max: 255,
        green_max: 255,
        blue_max: 255,
        red_shift: 0,
        green_shift: 8,
        blue_shift: 16,
    },
    // RGBX: byte-aligned shifts, so a CPIXEL is three bytes.
    PixelFormat {
        bits_per_pixel: 32,
        depth: 24,
        big_endian: false,
        true_colour: true,
        red_max: 255,
        green_max: 255,
        blue_max: 255,
        red_shift: 16,
        green_shift: 8,
        blue_shift: 0,
    },
    // Same, big endian.
    PixelFormat {
        bits_per_pixel: 32,
        depth: 24,
        big_endian: true,
        true_colour: true,
        red_max: 255,
        green_max: 255,
        blue_max: 255,
        red_shift: 0,
        green_shift: 8,
        blue_shift: 16,
    },
    // Depth 30: maxima above 255 make a CPIXEL four bytes.
    PixelFormat {
        bits_per_pixel: 32,
        depth: 30,
        big_endian: false,
        true_colour: true,
        red_max: 1023,
        green_max: 1023,
        blue_max: 1023,
        red_shift: 0,
        green_shift: 10,
        blue_shift: 20,
    },
    // Shifts that are not byte-aligned: a CPIXEL is four bytes.
    PixelFormat {
        bits_per_pixel: 32,
        depth: 24,
        big_endian: false,
        true_colour: true,
        red_max: 255,
        green_max: 255,
        blue_max: 255,
        red_shift: 3,
        green_shift: 11,
        blue_shift: 19,
    },
    // RGB565, little endian.
    PixelFormat {
        bits_per_pixel: 16,
        depth: 16,
        big_endian: false,
        true_colour: true,
        red_max: 31,
        green_max: 63,
        blue_max: 31,
        red_shift: 11,
        green_shift: 5,
        blue_shift: 0,
    },
    // RGB565, big endian.
    PixelFormat {
        bits_per_pixel: 16,
        depth: 16,
        big_endian: true,
        true_colour: true,
        red_max: 31,
        green_max: 63,
        blue_max: 31,
        red_shift: 11,
        green_shift: 5,
        blue_shift: 0,
    },
    // RGB332.
    PixelFormat {
        bits_per_pixel: 8,
        depth: 8,
        big_endian: false,
        true_colour: true,
        red_max: 7,
        green_max: 7,
        blue_max: 3,
        red_shift: 5,
        green_shift: 2,
        blue_shift: 0,
    },
    // A colour-map format: no colour fields at all.
    PixelFormat {
        bits_per_pixel: 8,
        depth: 8,
        big_endian: false,
        true_colour: false,
        red_max: 0,
        green_max: 0,
        blue_max: 0,
        red_shift: 0,
        green_shift: 0,
        blue_shift: 0,
    },
];

/// Splits `[format, width, height, payload...]`. Both dimensions are
/// 1..=80, which is past the 64-pixel ZRLE tile and the 16-pixel Hextile tile,
/// so tiles other than the first are decoded too.
pub fn geometry(data: &[u8]) -> Option<(PixelFormat, usize, usize, &[u8])> {
    let (head, payload) = data.split_first_chunk::<3>()?;
    let format = FORMATS[usize::from(head[0]) % FORMATS.len()];
    Some((
        format,
        usize::from(head[1] % 80) + 1,
        usize::from(head[2] % 80) + 1,
        payload,
    ))
}

/// Splits `[framebuffer width, framebuffer height, payload...]`; the
/// dimensions are 1..=80 for the same reason as in [`geometry`].
pub fn framebuffer(data: &[u8]) -> Option<(u32, u32, &[u8])> {
    let (head, payload) = data.split_first_chunk::<2>()?;
    Some((
        u32::from(head[0] % 80) + 1,
        u32::from(head[1] % 80) + 1,
        payload,
    ))
}

static SHARED: OnceLock<Option<Shared>> = OnceLock::new();

/// A disconnected VNC session: nothing is written back, so an update ends
/// with `NotConnected` once all of its rectangles were decoded.
pub fn vnc_session() -> Option<&'static Shared> {
    SHARED
        .get_or_init(|| {
            Some(Shared {
                fb: Mutex::new(Framebuffer::new(1, 1).ok()?),
                generation: watch::channel(0).0,
                updates: watch::channel(0).0,
                clipboard: watch::channel(None).0,
                cursor: Mutex::new(None),
                closed: watch::channel(None).0,
                clipboard_caps: Mutex::new(Default::default()),
                writer: AsyncMutex::new(None),
            })
        })
        .as_ref()
}

/// Gives the session a fresh framebuffer of the given size.
pub fn reset_framebuffer(shared: &Shared, width: u32, height: u32) -> Option<()> {
    let fresh = Framebuffer::new(width, height).ok()?;
    *shared.fb.lock().ok()? = fresh;
    Some(())
}
