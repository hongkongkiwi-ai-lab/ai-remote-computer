//! Drawing: the device list, the form, the popups, the status and footer lines.

use arc_store::Device;
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style, Stylize};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{
    Block, Clear, HighlightSpacing, Padding, Paragraph, Row, Table, TableState, Wrap,
};

use crate::app::{App, Mode, StatusKind};
use crate::device_test::{Probe, TestReport};
use crate::form::{Field, Form, Text as InputText, window};

const HEADERS: [&str; 6] = ["NAME", "PROTOCOL", "HOST:PORT", "USER", "PASSWORD", "TAGS"];
const LABEL_WIDTH: u16 = 11;
const SPINNER: [&str; 4] = ["|", "/", "-", "\\"];

const HELP: &[&str] = &[
    "↑ ↓ or k j      previous or next device",
    "Home, End       first or last device",
    "Enter           details of the selected device and its last test",
    "a               add a device",
    "e               edit the selected device",
    "t               test it: the arc probe report, then one screenshot",
    "d, Delete       remove it (y confirms)",
    "/               filter as you type · Esc clears · Enter keeps",
    "r               reload the devices from disk",
    "?, q            this help · quit (also Ctrl+C)",
    "In the form",
    "Tab, Shift+Tab  next or previous field (also ↑ ↓)",
    "Left, Right     move inside a field · Home and End jump",
    "Space, letter   change the protocol",
    "Enter           save · in Options: a new line",
    "Ctrl+S          save · Esc cancels (twice after typing)",
    "Backspace       in an empty Password field: remove or keep the saved password",
];

pub fn draw(app: &App, frame: &mut Frame) {
    let [title, body, status, footer] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(1),
        Constraint::Length(1),
        Constraint::Length(1),
    ])
    .areas(frame.area());
    draw_title(app, frame, title);
    match app.mode() {
        Mode::Form(form) => draw_form(frame, body, form),
        Mode::Help => {
            draw_list(app, frame, body);
            draw_help(frame, body);
        }
        Mode::Details => {
            draw_list(app, frame, body);
            draw_details(app, frame, body);
        }
        _ => draw_list(app, frame, body),
    }
    draw_status(app, frame, status);
    draw_footer(app, frame, footer);
}

/// How the status and title bars look.
fn bar(kind: StatusKind) -> Style {
    match kind {
        StatusKind::Info => Style::new().bg(Color::Blue).fg(Color::White),
        StatusKind::Success => Style::new().bg(Color::Green).fg(Color::Black),
        StatusKind::Error | StatusKind::Confirm => Style::new().bg(Color::Red).fg(Color::White),
        StatusKind::Busy => Style::new().bg(Color::Yellow).fg(Color::Black),
    }
}

fn draw_title(app: &App, frame: &mut Frame, area: Rect) {
    let shown = app.visible().len();
    let total = app.devices().len();
    let left = if app.filter().is_empty() {
        format!(
            " arc-devices: {total} {}",
            if total == 1 { "device" } else { "devices" }
        )
    } else {
        format!(
            " arc-devices: {shown} of {total} devices match \"{}\"",
            app.filter()
        )
    };
    // The store path gives way first when the line is short: its end names it.
    let room = usize::from(area.width).saturating_sub(Span::raw(&left).width() + 2);
    let right = format!(
        "{} ",
        tail(&app.path().display().to_string(), room.saturating_sub(1))
    );
    let gap = usize::from(area.width)
        .saturating_sub(Span::raw(&left).width() + Span::raw(&right).width());
    let line = Line::from(vec![
        Span::styled(left, Style::new().bold()),
        Span::raw(" ".repeat(gap.max(1))),
        Span::raw(right),
    ]);
    frame.render_widget(Paragraph::new(line).style(bar(StatusKind::Info)), area);
}

/// The end of `text` that fits in `width` columns, starting with an ellipsis
/// when something was cut off.
fn tail(text: &str, width: usize) -> String {
    if width == 0 {
        return String::new();
    }
    if Span::raw(text).width() <= width {
        return text.to_string();
    }
    let mut kept = String::new();
    let mut used = 1;
    for c in text.chars().rev() {
        used += Span::raw(c.to_string()).width();
        if used > width {
            break;
        }
        kept.insert(0, c);
    }
    format!("…{kept}")
}

fn draw_list(app: &App, frame: &mut Frame, area: Rect) {
    if area.is_empty() {
        return;
    }
    let devices = app.devices();
    let rows = app.visible();
    let message = if devices.is_empty() {
        Some("No devices saved yet. Press a to add one.".to_string())
    } else if rows.is_empty() {
        Some(format!(
            "No device matches \"{}\". Esc clears the filter.",
            app.filter()
        ))
    } else {
        None
    };
    if let Some(message) = message {
        frame.render_widget(
            Paragraph::new(message)
                .centered()
                .wrap(Wrap { trim: false }),
            area,
        );
        return;
    }
    let rows = rows.iter().map(|&index| {
        let device = &devices[index];
        Row::new([
            device.name.clone(),
            device.protocol.to_string(),
            address(device),
            device.username.clone().unwrap_or_default(),
            if device.has_password { "set" } else { "none" }.to_string(),
            device.tags.join(", "),
        ])
    });
    let table = Table::new(
        rows,
        [
            Constraint::Min(10),
            Constraint::Length(8),
            Constraint::Min(18),
            Constraint::Length(10),
            Constraint::Length(8),
            Constraint::Min(8),
        ],
    )
    .header(Row::new(HEADERS).style(Style::new().bold()))
    .column_spacing(1)
    .highlight_symbol("> ")
    .highlight_spacing(HighlightSpacing::Always)
    .row_highlight_style(Style::new().reversed());
    frame.render_stateful_widget(
        table,
        area,
        &mut TableState::default().with_selected(app.cursor()),
    );
}

fn address(device: &arc_store::DeviceSummary) -> String {
    match device.port {
        Some(port) => format!("{}:{port}", device.host),
        None => device.host.clone(),
    }
}

fn draw_form(frame: &mut Frame, area: Rect, form: &Form) {
    let editing = form.original.is_some();
    let block =
        Block::bordered().title(format!(" {} device ", if editing { "Edit" } else { "Add" }));
    frame.render_widget(&block, area);
    let [
        name,
        protocol,
        host,
        port,
        username,
        password,
        tags,
        notes,
        _gap,
        options,
    ] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Min(1),
    ])
    .areas(block.inner(area));
    let on = |field| form.field() == field;
    // The name of a saved device is shown but never focused.
    draw_field(
        frame,
        name,
        Field::Name,
        &form.name.value,
        form.name.cursor,
        "",
        on(Field::Name) && !editing,
    );
    draw_choice(
        frame,
        protocol,
        "Protocol",
        &format!("{}  {}", form.protocol(), form.protocol().describe()),
        on(Field::Protocol),
    );
    draw_field(
        frame,
        host,
        Field::Host,
        &form.host.value,
        form.host.cursor,
        "host name or IP (RustDesk: the remote ID)",
        on(Field::Host),
    );
    draw_field(
        frame,
        port,
        Field::Port,
        &form.port.value,
        form.port.cursor,
        &format!(
            "default {}",
            form.protocol()
                .default_port()
                .map_or("none".to_string(), |port| port.to_string())
        ),
        on(Field::Port),
    );
    draw_field(
        frame,
        username,
        Field::Username,
        &form.username.value,
        form.username.cursor,
        "required for rdp",
        on(Field::Username),
    );
    draw_field(
        frame,
        password,
        Field::Password,
        &form.password.masked(),
        form.password.masked().len(),
        form.password.placeholder(),
        on(Field::Password),
    );
    draw_field(
        frame,
        tags,
        Field::Tags,
        &form.tags.value,
        form.tags.cursor,
        "comma separated",
        on(Field::Tags),
    );
    draw_field(
        frame,
        notes,
        Field::Notes,
        &form.notes.value,
        form.notes.cursor,
        "",
        on(Field::Notes),
    );
    draw_options(frame, options, &form.options, on(Field::Options));
}

/// One row of the form: the label, then the text or its placeholder, with the
/// cursor and an underline when the field has the focus.
#[allow(clippy::too_many_arguments)]
fn draw_field(
    frame: &mut Frame,
    area: Rect,
    field: Field,
    text: &str,
    cursor: usize,
    placeholder: &str,
    focus: bool,
) {
    if area.height == 0 {
        return;
    }
    let [label, input] =
        Layout::horizontal([Constraint::Length(LABEL_WIDTH), Constraint::Min(1)]).areas(area);
    let label_style = if focus {
        Style::new().bold()
    } else {
        Style::new().dark_gray()
    };
    frame.render_widget(
        Paragraph::new(Span::styled(format!(" {}", field.label()), label_style)),
        label,
    );
    if input.width == 0 {
        return;
    }
    let width = usize::from(input.width);
    let (start, column) = window(text, cursor, width);
    let shown = if text.is_empty() {
        placeholder
    } else {
        &text[start..]
    };
    let mut style = if text.is_empty() {
        Style::new().dark_gray()
    } else {
        Style::new()
    };
    if focus {
        style = style.add_modifier(Modifier::UNDERLINED);
    }
    let mut spans = vec![Span::styled(shown, style)];
    if focus {
        let pad = width.saturating_sub(Span::raw(shown).width());
        spans.push(Span::styled(" ".repeat(pad), style));
        let x = (input.x + u16::try_from(column).unwrap_or(u16::MAX))
            .min(input.right().saturating_sub(1));
        frame.set_cursor_position((x, input.y));
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), input);
}

/// A field that is picked from a list, not typed into.
fn draw_choice(frame: &mut Frame, area: Rect, label: &str, value: &str, focus: bool) {
    if area.height == 0 {
        return;
    }
    let [label_area, input] =
        Layout::horizontal([Constraint::Length(LABEL_WIDTH), Constraint::Min(1)]).areas(area);
    let label_style = if focus {
        Style::new().bold()
    } else {
        Style::new().dark_gray()
    };
    frame.render_widget(
        Paragraph::new(Span::styled(format!(" {label}"), label_style)),
        label_area,
    );
    let value_style = if focus {
        Style::new().reversed().bold()
    } else {
        Style::new()
    };
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(format!(" {value} "), value_style),
            Span::styled("  Space, ← → or a letter changes", Style::new().dark_gray()),
        ])),
        input,
    );
}

fn draw_options(frame: &mut Frame, area: Rect, text: &InputText, focus: bool) {
    let block = Block::bordered().title(" Options: one KEY=VALUE per line; Enter adds a line ");
    frame.render_widget(&block, area);
    let inner = block.inner(area);
    if inner.height == 0 {
        return;
    }
    let cursor_line = text.value[..text.cursor].matches('\n').count();
    let first = cursor_line.saturating_sub(usize::from(inner.height) - 1);
    let cursor_offset = text.cursor - text.value[..text.cursor].rfind('\n').map_or(0, |i| i + 1);
    let width = usize::from(inner.width);
    let style = Style::new().add_modifier(Modifier::UNDERLINED);
    for (index, line) in text.value.split('\n').enumerate().skip(first) {
        if index - first >= usize::from(inner.height) {
            break;
        }
        let row = Rect::new(
            inner.x,
            inner.y + u16::try_from(index - first).unwrap_or(0),
            inner.width,
            1,
        );
        let here = index == cursor_line;
        let (start, column) = window(line, if here { cursor_offset } else { line.len() }, width);
        let shown = &line[start..];
        let mut spans = vec![Span::raw(shown)];
        if here && focus {
            spans.push(Span::styled(
                " ".repeat(width.saturating_sub(Span::raw(shown).width())),
                style,
            ));
            let x = (inner.x + u16::try_from(column).unwrap_or(u16::MAX))
                .min(inner.right().saturating_sub(1));
            frame.set_cursor_position((x, row.y));
        }
        frame.render_widget(Paragraph::new(Line::from(spans)), row);
    }
}

/// A box in the middle of `area` that covers what is under it.
fn popup(frame: &mut Frame, area: Rect, title: &str, width: u16, height: u16) -> Rect {
    let area = area.centered(
        Constraint::Length(width.min(area.width.saturating_sub(2))),
        Constraint::Length(height.min(area.height)),
    );
    frame.render_widget(Clear, area);
    let block = Block::bordered()
        .title(format!(" {title} "))
        .padding(Padding::new(1, 1, 0, 0));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    inner
}

fn draw_help(frame: &mut Frame, area: Rect) {
    let Some(longest) = HELP.iter().map(|line| Span::raw(*line).width()).max() else {
        return;
    };
    let width = u16::try_from(longest + 4).unwrap_or(u16::MAX);
    let height = u16::try_from(HELP.len()).unwrap_or(u16::MAX) + 2;
    let inner = popup(frame, area, "Keys", width, height);
    frame.render_widget(Paragraph::new(HELP.join("\n")), inner);
}

fn labeled(label: &str, value: impl Into<String>) -> Line<'static> {
    Line::from(vec![
        Span::styled(format!("{label:<9}"), Style::new().dark_gray()),
        Span::raw(value.into()),
    ])
}

fn draw_details(app: &App, frame: &mut Frame, area: Rect) {
    let name = app.selected().map(|device| device.name.as_str());
    let mut lines = Vec::new();
    if let Some(device) = name.and_then(|name| app.device(name)) {
        lines.extend(device_lines(device));
    }
    match name.and_then(|name| app.report_of(name)) {
        Some(report) => lines.extend(report_lines(report)),
        None if !lines.is_empty() => lines.push(labeled("test", "not tested yet (t)")),
        None => {}
    }
    let title = name.unwrap_or("Device");
    // Two more rows than there are lines: a long path wraps in a narrow terminal.
    let height = u16::try_from(lines.len()).unwrap_or(u16::MAX) + 4;
    let inner = popup(frame, area, title, area.width, height);
    frame.render_widget(
        Paragraph::new(Text::from(lines)).wrap(Wrap { trim: false }),
        inner,
    );
}

fn device_lines(device: &Device) -> Vec<Line<'static>> {
    let endpoint = &device.endpoint;
    let mut lines = vec![
        labeled(
            "protocol",
            format!("{} · {}", endpoint.protocol, endpoint.protocol.describe()),
        ),
        labeled("address", endpoint.address()),
        labeled(
            "user",
            endpoint.username.clone().unwrap_or_else(|| "none".into()),
        ),
        labeled(
            "password",
            if endpoint.password.as_ref().is_some_and(|p| !p.is_empty()) {
                "set (never shown)"
            } else {
                "none"
            },
        ),
        labeled(
            "tags",
            if device.tags.is_empty() {
                "none".to_string()
            } else {
                device.tags.join(", ")
            },
        ),
    ];
    if let Some(notes) = &device.notes {
        lines.push(labeled("notes", notes.clone()));
    }
    if endpoint.options.is_empty() {
        lines.push(labeled("options", "none"));
    } else {
        for (index, (key, value)) in endpoint.options.iter().enumerate() {
            lines.push(labeled(
                if index == 0 { "options" } else { "" },
                format!("{key}={value}"),
            ));
        }
    }
    lines
}

fn report_lines(report: &TestReport) -> Vec<Line<'static>> {
    let probe_lines = |probe: &Probe| match probe {
        Probe::Report(lines) => lines
            .iter()
            .map(|line| Line::from(format!("         {line}")))
            .collect::<Vec<_>>(),
        Probe::NotApplicable => vec![Line::from(
            "         no probe: the display runs through an SSH tunnel or the RustDesk sidecar",
        )],
        Probe::Failed(_) => Vec::new(),
    };
    let mut lines = vec![Line::from("")];
    match (&report.probe, &report.screenshot) {
        (Probe::Failed(error), _) => {
            lines.push(labeled("test", format!("probe failed: {error}")));
            lines.push(labeled("", "no screenshot was taken"));
        }
        (probe, Ok(shot)) => {
            lines.push(labeled(
                "test",
                format!("screenshot {}", shot.path.display()),
            ));
            lines.push(labeled(
                "",
                format!(
                    "{}x{} from a {}x{} display",
                    shot.width, shot.height, shot.display.0, shot.display.1
                ),
            ));
            lines.extend(probe_lines(probe));
        }
        (probe, Err(error)) => {
            lines.push(labeled("test", format!("screenshot failed: {error}")));
            lines.extend(probe_lines(probe));
        }
    }
    lines
}

fn draw_status(app: &App, frame: &mut Frame, area: Rect) {
    let (kind, text) = match (app.mode(), app.testing()) {
        (Mode::Filter, _) => (StatusKind::Info, format!("/{}", app.filter())),
        (Mode::ConfirmRemove(name), _) => (
            StatusKind::Confirm,
            format!("Remove device \"{name}\"? (y/n)"),
        ),
        (_, Some(testing)) => (
            StatusKind::Busy,
            format!(
                "testing {}: {} {} ({}s)",
                testing.device,
                if testing.step.is_empty() {
                    "starting"
                } else {
                    &testing.step
                },
                SPINNER[app.frames() % SPINNER.len()],
                testing.since.elapsed().as_secs()
            ),
        ),
        _ => (app.status().kind, app.status().text.clone()),
    };
    frame.render_widget(Paragraph::new(format!(" {text}")).style(bar(kind)), area);
    if let Mode::Filter = app.mode() {
        let x = area.x + 1 + Span::raw(app.filter()).width() as u16;
        frame.set_cursor_position((x.min(area.right().saturating_sub(1)), area.y));
    }
}

fn draw_footer(app: &App, frame: &mut Frame, area: Rect) {
    let keys = match app.mode() {
        Mode::List => " Enter details  a add  e edit  t test  d remove  / filter  ? help  q quit",
        Mode::Filter => " type to filter · ↑↓ move · Enter keeps the filter · Esc clears it",
        Mode::Form(_) => " Tab/↑↓ field · Space protocol · Enter or Ctrl+S save · Esc cancel",
        Mode::ConfirmRemove(_) => " y removes the device · any other key keeps it",
        Mode::Help | Mode::Details => " any key closes",
    };
    frame.render_widget(Paragraph::new(keys).dark_gray(), area);
}
