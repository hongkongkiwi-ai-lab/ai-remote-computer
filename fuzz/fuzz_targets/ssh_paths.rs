#![no_main]

use std::sync::OnceLock;

use arc_fuzz::block_on;
use arc_ssh::{SshSession, SshTarget, shell_quote};
use libfuzzer_sys::fuzz_target;
use tempfile::TempDir;

static FILES_DIR: OnceLock<Option<TempDir>> = OnceLock::new();

// `[length of local_name][local_name][remote_path]`.
//
// `upload` validates the remote path and resolves the local name under the
// transfer directory before it looks at the file, and that directory is kept
// empty, so every call returns there: no `scp` is ever started.
fuzz_target!(|data: &[u8]| {
    let Some(files_dir) = FILES_DIR.get_or_init(|| tempfile::tempdir().ok()) else {
        return;
    };
    let Some((&len, rest)) = data.split_first() else {
        return;
    };
    let Some((local_name, remote_path)) = rest.split_at_checked(usize::from(len)) else {
        return;
    };
    let (Ok(local_name), Ok(remote_path)) = (
        std::str::from_utf8(local_name),
        std::str::from_utf8(remote_path),
    ) else {
        return;
    };
    let session = SshSession::new(SshTarget::new("fuzz-host"), files_dir.path());
    let _ = block_on(session.upload(local_name, remote_path));
    let _ = shell_quote(remote_path);
});
