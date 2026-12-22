//! Headless CLIPRDR backend: exchanges plain text with the remote clipboard and
//! never touches the local system clipboard.

use std::sync::{Arc, Mutex};

use ironrdp::cliprdr::backend::{
    ClipboardMessage, ClipboardMessageProxy, CliprdrBackend, CliprdrBackendFactory,
};
use ironrdp::cliprdr::pdu::{
    ClipboardFormat, ClipboardFormatId, ClipboardGeneralCapabilityFlags, FormatDataRequest,
    FormatDataResponse, OwnedFormatDataResponse,
};
use tokio::sync::mpsc;

/// Clipboard events flowing from the RDP session to the backend owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ClipEvent {
    /// The remote clipboard now holds this text.
    RemoteText(String),
}

/// Hands clipboard messages produced by the backend to the session's input queue.
#[derive(Debug)]
pub(crate) struct ClipboardProxy {
    out: mpsc::UnboundedSender<ClipboardMessage>,
}

impl ClipboardProxy {
    pub(crate) fn new(out: mpsc::UnboundedSender<ClipboardMessage>) -> Arc<Self> {
        Arc::new(Self { out })
    }
}

impl ClipboardMessageProxy for ClipboardProxy {
    fn send_clipboard_message(&self, message: ClipboardMessage) {
        let _ = self.out.send(message);
    }
}

/// Text we announced to the remote side, served when the remote pastes.
pub(crate) type PendingPaste = Arc<Mutex<Option<String>>>;

/// Builds one backend per connection attempt, as CLIPRDR is re-initialised on reconnect.
#[derive(Debug)]
pub(crate) struct HeadlessCliprdrFactory {
    proxy: Arc<ClipboardProxy>,
    events: mpsc::UnboundedSender<ClipEvent>,
    pending: PendingPaste,
}

impl HeadlessCliprdrFactory {
    pub(crate) fn new(
        proxy: Arc<ClipboardProxy>,
        events: mpsc::UnboundedSender<ClipEvent>,
        pending: PendingPaste,
    ) -> Self {
        Self {
            proxy,
            events,
            pending,
        }
    }
}

impl CliprdrBackendFactory for HeadlessCliprdrFactory {
    fn build_cliprdr_backend(&self) -> Box<dyn CliprdrBackend> {
        Box::new(HeadlessCliprdr {
            proxy: self.proxy.clone(),
            events: self.events.clone(),
            pending: self.pending.clone(),
        })
    }
}

#[derive(Debug)]
struct HeadlessCliprdr {
    proxy: Arc<ClipboardProxy>,
    events: mpsc::UnboundedSender<ClipEvent>,
    pending: PendingPaste,
}

impl ironrdp::core::AsAny for HeadlessCliprdr {
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn std::any::Any {
        self
    }
}

impl CliprdrBackend for HeadlessCliprdr {
    fn temporary_directory(&self) -> &str {
        ""
    }

    fn client_capabilities(&self) -> ClipboardGeneralCapabilityFlags {
        ClipboardGeneralCapabilityFlags::USE_LONG_FORMAT_NAMES
    }

    fn on_ready(&mut self) {}

    fn on_request_format_list(&mut self) {
        // Nothing local changed; the remote only needs our formats after a copy.
    }

    fn on_process_negotiated_capabilities(
        &mut self,
        capabilities: ClipboardGeneralCapabilityFlags,
    ) {
        let _ = capabilities;
    }

    fn on_file_contents_request(&mut self, request: ironrdp::cliprdr::pdu::FileContentsRequest) {
        let _ = request;
    }

    fn on_file_contents_response(
        &mut self,
        response: ironrdp::cliprdr::pdu::FileContentsResponse<'_>,
    ) {
        let _ = response;
    }

    fn on_lock(&mut self, data_id: ironrdp::cliprdr::pdu::LockDataId) {
        let _ = data_id;
    }

    fn on_unlock(&mut self, data_id: ironrdp::cliprdr::pdu::LockDataId) {
        let _ = data_id;
    }

    /// The remote clipboard changed: ask for its text.
    fn on_remote_copy(&mut self, formats: &[ClipboardFormat]) {
        if formats
            .iter()
            .any(|format| format.id == ClipboardFormatId::CF_UNICODETEXT)
        {
            self.proxy
                .send_clipboard_message(ClipboardMessage::SendInitiatePaste(
                    ClipboardFormatId::CF_UNICODETEXT,
                ));
        }
    }

    /// The remote pastes: serve the text we announced.
    fn on_format_data_request(&mut self, request: FormatDataRequest) {
        if request.format == ClipboardFormatId::CF_UNICODETEXT {
            let text = self
                .pending
                .lock()
                .ok()
                .and_then(|guard| guard.clone())
                .unwrap_or_default();
            self.proxy
                .send_clipboard_message(ClipboardMessage::SendFormatData(
                    OwnedFormatDataResponse::new_data(to_utf16le(&text)),
                ));
        }
    }

    fn on_format_data_response(&mut self, response: FormatDataResponse<'_>) {
        if response.is_error() {
            return;
        }
        if let Some(text) = from_utf16le(response.data()) {
            let _ = self.events.send(ClipEvent::RemoteText(text));
        }
    }
}

/// UTF-16LE with a terminating NUL, as CF_UNICODETEXT requires.
pub(crate) fn to_utf16le(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect()
}

fn from_utf16le(bytes: &[u8]) -> Option<String> {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .take_while(|unit| *unit != 0)
        .collect();
    String::from_utf16(&units).ok()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn utf16_round_trip_stops_at_the_terminator() {
        assert_eq!(to_utf16le("日本"), vec![0xe5, 0x65, 0x2c, 0x67, 0, 0]);
        assert_eq!(from_utf16le(&to_utf16le("café")), Some("café".into()));
        assert_eq!(from_utf16le(&[0x41, 0, 0, 0, 0xd8]), Some("A".into()));
        assert_eq!(
            from_utf16le(&[0x00, 0xd8]),
            None,
            "lone surrogates are rejected"
        );
        assert_eq!(from_utf16le(&[0x41]), Some(String::new()));
    }
}
