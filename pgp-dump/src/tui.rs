//! Browses a dump in the terminal.

use std::{io, ops::Range};

use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use pgp_dump::{Entry, Kind, Node, Outline, Value};
use ratatui::{
    Frame,
    layout::{Constraint, Layout, Rect},
    style::{Color, Style, Stylize},
    text::{Line, Span},
    widgets::{Block, BorderType, Clear, Paragraph},
};

const FOOTER: &str = " ? help  x show or hide bytes  q quit ";

const HELP: [(&str, &str); 12] = [
    ("↑ ↓ or k j", "Move"),
    ("PgUp PgDn", "Move by a page"),
    ("Home End or g G", "Go to the start or the end"),
    ("n p", "Go to the next or previous packet"),
    ("→ or l", "Expand"),
    ("← or h", "Collapse, or go to the parent"),
    ("Enter or Space", "Expand or collapse"),
    ("e c", "Expand or collapse everything"),
    ("x", "Show or hide the bytes"),
    ("m", "Show or hide the parts of MPIs"),
    ("?", "Show or hide this help"),
    ("q or Esc", "Quit"),
];

/// The width of a pane with sixteen bytes per line.
const WIDE_PANE: u16 = 2 + 10 + 16 * 4;

pub fn run(roots: &[Node], shows_bytes: bool, shows_mpis: bool) -> io::Result<()> {
    let mut app = App::new(roots);
    app.shows_bytes = shows_bytes;
    if shows_mpis {
        app.toggle_mpis();
    }
    ratatui::run(|terminal| {
        loop {
            terminal.draw(|frame| app.draw(frame))?;
            if let Event::Key(key) = event::read()?
                && key.kind == KeyEventKind::Press
                && app.handle_key(key).is_break()
            {
                return Ok(());
            }
        }
    })
}

struct App<'a> {
    outline: Outline<'a>,
    /// Whether each entry of the outline is expanded.
    expanded: Vec<bool>,
    /// The entries that are not inside a collapsed one.
    visible: Vec<usize>,
    /// The position of the selected entry in `visible`.
    selected: usize,
    /// The position in `visible` of the first line on screen.
    scroll: usize,
    page: usize,
    shows_bytes: bool,
    shows_mpis: bool,
    shows_help: bool,
}

type Flow = std::ops::ControlFlow<()>;

impl<'a> App<'a> {
    fn new(roots: &'a [Node]) -> Self {
        let outline = Outline::new(roots);
        let expanded = outline.entries.iter().map(Outline::is_expanded_at_first);
        let mut app = Self {
            expanded: expanded.collect(),
            outline,
            visible: Vec::new(),
            selected: 0,
            scroll: 0,
            page: 1,
            shows_bytes: false,
            shows_mpis: false,
            shows_help: false,
        };
        app.update_visible();
        app
    }

    fn handle_key(&mut self, key: KeyEvent) -> Flow {
        if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
            return Flow::Break(());
        }
        if self.shows_help {
            self.shows_help = false;
            return Flow::Continue(());
        }
        let last = self.visible.len().saturating_sub(1);
        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => return Flow::Break(()),
            KeyCode::Char('?') => self.shows_help = true,
            KeyCode::Char('x') => self.shows_bytes = !self.shows_bytes,
            KeyCode::Char('m') => self.toggle_mpis(),
            KeyCode::Up | KeyCode::Char('k') => self.selected = self.selected.saturating_sub(1),
            KeyCode::Down | KeyCode::Char('j') => self.selected = last.min(self.selected + 1),
            KeyCode::PageUp => self.selected = self.selected.saturating_sub(self.page),
            KeyCode::PageDown => self.selected = last.min(self.selected + self.page),
            KeyCode::Home | KeyCode::Char('g') => self.selected = 0,
            KeyCode::End | KeyCode::Char('G') => self.selected = last,
            KeyCode::Right | KeyCode::Char('l') => self.expand_or_collapse(true),
            KeyCode::Left | KeyCode::Char('h') => self.collapse_or_leave(),
            KeyCode::Enter | KeyCode::Char(' ') => {
                let is_expanded = self.expanded.get(self.selected_index());
                self.expand_or_collapse(!is_expanded.copied().unwrap_or_default());
            }
            KeyCode::Char('n') => {
                let next =
                    (self.selected + 1..self.visible.len()).find(|line| self.is_packet(*line));
                self.selected = next.unwrap_or(self.selected);
            }
            KeyCode::Char('p') => {
                let previous = (0..self.selected).rfind(|line| self.is_packet(*line));
                self.selected = previous.unwrap_or(self.selected);
            }
            KeyCode::Char('e') => {
                self.expanded.fill(true);
                self.expand_or_collapse_mpis();
                self.show(self.selected_index());
            }
            KeyCode::Char('c') => {
                let entries = self.outline.entries.iter();
                self.expanded = entries.map(Outline::is_expanded_at_first).collect();
                self.expand_or_collapse_mpis();
                self.show(self.selected_index());
            }
            _ => {}
        }
        Flow::Continue(())
    }

    /// Shows or hides the parts of all MPIs, and expands the packets around them to show them.
    fn toggle_mpis(&mut self) {
        let selected = self.selected_index();
        self.shows_mpis = !self.shows_mpis;
        self.expand_or_collapse_mpis();
        if self.shows_mpis {
            let has_mpis = |entry: &Entry<'_>| entry.node.children.iter().any(is_mpi);
            let entries = self.outline.entries.iter().enumerate();
            let around = entries.filter(|(_, entry)| has_mpis(entry));
            for (index, _) in around {
                for index in self.outline.ancestors(index).chain([index]) {
                    if let Some(expanded) = self.expanded.get_mut(index) {
                        *expanded = true;
                    }
                }
            }
        }
        self.show(selected);
    }

    fn expand_or_collapse_mpis(&mut self) {
        for (entry, expanded) in self.outline.entries.iter().zip(&mut self.expanded) {
            if is_mpi(entry.node) {
                *expanded = self.shows_mpis;
            }
        }
    }

    fn is_packet(&self, line: usize) -> bool {
        let entry = self.visible.get(line);
        let entry = entry.and_then(|index| self.outline.entries.get(*index));
        entry.is_some_and(|entry| entry.node.kind == Kind::Packet)
    }

    fn selected_index(&self) -> usize {
        self.visible.get(self.selected).copied().unwrap_or_default()
    }

    fn expand_or_collapse(&mut self, is_expanded: bool) {
        let index = self.selected_index();
        if let Some(expanded) = self.expanded.get_mut(index) {
            *expanded = is_expanded;
        }
        self.show(index);
    }

    fn collapse_or_leave(&mut self) {
        let index = self.selected_index();
        let has_children = self.outline.entries.get(index);
        let has_children = has_children.is_some_and(|entry| !entry.node.children.is_empty());
        if has_children && self.expanded.get(index) == Some(&true) {
            self.expand_or_collapse(false);
        } else if let Some(parent) = self.outline.ancestors(index).last() {
            self.show(parent);
        }
    }

    /// Selects an entry, or the closest ancestor that is visible.
    fn show(&mut self, index: usize) {
        self.update_visible();
        let after = self.visible.partition_point(|visible| *visible <= index);
        self.selected = after.saturating_sub(1);
    }

    fn update_visible(&mut self) {
        self.visible.clear();
        let mut index = 0;
        while let Some(entry) = self.outline.entries.get(index) {
            self.visible.push(index);
            let is_expanded = self.expanded.get(index) == Some(&true);
            index = if is_expanded { index + 1 } else { entry.end };
        }
    }

    fn draw(&mut self, frame: &mut Frame<'_>) {
        let rows = Layout::vertical([Constraint::Min(3), Constraint::Length(1)]);
        let [main, footer] = rows.areas(frame.area());
        if self.shows_bytes {
            let details_width = (main.width / 2).max(WIDE_PANE.min(main.width * 3 / 5));
            let columns = [Constraint::Min(0), Constraint::Length(details_width)];
            let [tree, details] = Layout::horizontal(columns).areas(main);
            self.draw_tree(frame, tree);
            let (value, height) = self.value_pane(details);
            let rows = Layout::vertical([Constraint::Length(height), Constraint::Min(3)]);
            let [value_area, bytes] = rows.areas(details);
            frame.render_widget(value, value_area);
            self.draw_bytes(frame, bytes);
        } else {
            let (value, height) = self.value_pane(main);
            let rows = Layout::vertical([Constraint::Min(3), Constraint::Length(height)]);
            let [tree, value_area] = rows.areas(main);
            self.draw_tree(frame, tree);
            frame.render_widget(value, value_area);
        }
        frame.render_widget(Line::from(FOOTER).dim(), footer);
        if self.shows_help {
            draw_help(frame);
        }
    }

    fn draw_tree(&mut self, frame: &mut Frame<'_>, area: Rect) {
        let height = usize::from(area.height.saturating_sub(2));
        let width = usize::from(area.width.saturating_sub(2));
        self.page = height.max(1);
        let lowest = (self.selected + 1).saturating_sub(self.page);
        self.scroll = self.scroll.clamp(lowest, self.selected);

        let on_screen = self.visible.iter().enumerate();
        let on_screen = on_screen.skip(self.scroll).take(height);
        let lines = on_screen.filter_map(|(line, index)| {
            let entry = self.outline.entries.get(*index)?;
            let is_expanded = self.expanded.get(*index) == Some(&true);
            let text = self.tree_line(entry, is_expanded, width);
            let is_selected = line == self.selected;
            Some(if is_selected { text.reversed() } else { text })
        });
        let lines = lines.collect::<Vec<_>>();
        frame.render_widget(Paragraph::new(lines).block(pane("Packets")), area);
    }

    fn tree_line(&self, entry: &Entry<'_>, is_expanded: bool, width: usize) -> Line<'static> {
        let marker = match (entry.node.children.is_empty(), is_expanded) {
            (true, _) => "  ",
            (false, true) => "▾ ",
            (false, false) => "▸ ",
        };
        let start = "  ".repeat(entry.depth) + marker;
        let used = start.chars().count() + entry.node.label.len() + 2;
        let value = self.outline.value(entry, width.saturating_sub(used).max(8));
        let mut line = Line::from(vec![
            Span::from(start).dim(),
            Span::styled(entry.node.label, label_style(entry.node.kind)),
            "  ".into(),
            Span::styled(value, value_style(entry.node)),
        ]);
        let gap = width.saturating_sub(line.width());
        line.push_span(" ".repeat(gap));
        line
    }

    /// Returns a pane with the value of the selected entry, and the height that fits it.
    fn value_pane(&self, area: Rect) -> (Paragraph<'static>, u16) {
        let Some(entry) = self.outline.entries.get(self.selected_index()) else {
            return (Paragraph::default(), 0);
        };
        let width = usize::from(area.width.saturating_sub(2)).max(1);
        let mut text = match &entry.node.value {
            Value::Hex(range) if self.shows_bytes => format!("{} bytes", range.len()),
            Value::Mpi { bits, .. } if self.shows_bytes => format!("{bits} bits"),
            _ => self
                .outline
                .value(entry, usize::from(area.height) * width / 3),
        };
        if !entry.node.aside.is_empty() {
            text = format!("{text}\n{}", entry.node.aside);
        }
        let lines = text.trim().lines().flat_map(|line| {
            let characters = line.chars().collect::<Vec<_>>();
            let pieces = characters
                .chunks(width)
                .map(|piece| piece.iter().collect::<String>());
            pieces.map(Line::from).collect::<Vec<_>>()
        });
        let lines = lines.collect::<Vec<_>>();
        let height = lines.len().max(1) as u16 + 2;
        let value = Paragraph::new(lines).block(pane(entry.node.label));
        (value, height)
    }

    fn draw_bytes(&self, frame: &mut Frame<'_>, area: Rect) {
        let Some(entry) = self.outline.entries.get(self.selected_index()) else {
            return;
        };
        let buffer = self.outline.buffers.get(entry.buffer).copied();
        let title = match (entry.span.is_empty(), entry.span.len()) {
            (true, _) => "Bytes".into(),
            (false, 1) => format!("Byte {}", entry.span.start),
            (false, _) => format!("Bytes {} to {}", entry.span.start, entry.span.end - 1),
        };
        let width = usize::from(area.width.saturating_sub(2)).max(1);
        let height = usize::from(area.height.saturating_sub(2));
        let lines = hex_lines(buffer.unwrap_or_default(), &entry.span, width, height);
        frame.render_widget(Paragraph::new(lines).block(pane(&title)), area);
    }
}

fn is_mpi(node: &Node) -> bool {
    matches!(node.value, Value::Mpi { .. })
}

fn draw_help(frame: &mut Frame<'_>) {
    let lines = HELP.map(|(keys, effect)| {
        Line::from(vec![
            format!(" {keys:17}").bold(),
            format!("{effect} ").into(),
        ])
    });
    let width = lines.iter().map(Line::width).max().unwrap_or_default() as u16 + 2;
    let height = lines.len() as u16 + 2;
    let area = frame.area();
    let area = area.centered(Constraint::Length(width), Constraint::Length(height));
    frame.render_widget(Clear, area);
    frame.render_widget(Paragraph::new(lines.to_vec()).block(pane("Help")), area);
}

/// Lays out the bytes around a span, and highlights it.
fn hex_lines(bytes: &[u8], span: &Range<usize>, width: usize, height: usize) -> Vec<Line<'static>> {
    // An offset, then three columns for the digits of a byte and one for its character.
    let per_line = if width >= 10 + 16 * 4 { 16 } else { 8 };
    let line_count = bytes.len().div_ceil(per_line);
    let above = height / 4;
    let first = (span.start / per_line).saturating_sub(above);
    let first = first.min(line_count.saturating_sub(height));

    let is_everything = span.len() == bytes.len();
    let is_marked = |index: usize| span.contains(&index) && !is_everything;

    let chunks = bytes.chunks(per_line).enumerate().skip(first).take(height);
    let lines = chunks.map(|(line, chunk)| {
        let start = line * per_line;
        let style = |index: usize| {
            if is_marked(start + index) {
                Style::new().fg(Color::Black).bg(Color::Yellow)
            } else {
                Style::new()
            }
        };
        let mut spans = vec![Span::from(format!("{start:08x}  ")).dim()];
        for (index, byte) in chunk.iter().enumerate() {
            spans.push(Span::styled(format!("{byte:02x}"), style(index)));
            // The gap belongs to the highlight if the bytes on both sides do.
            let gap = if index + 1 < chunk.len() {
                style(index + 1)
            } else {
                Style::new()
            };
            let is_inside = is_marked(start + index);
            spans.push(Span::styled(
                " ",
                if is_inside { gap } else { Style::new() },
            ));
        }
        spans.push(" ".repeat((per_line - chunk.len()) * 3).into());
        for (index, byte) in chunk.iter().enumerate() {
            let is_printable = byte.is_ascii_graphic() || *byte == b' ';
            let character = if is_printable {
                char::from(*byte)
            } else {
                '·'
            };
            spans.push(Span::styled(character.to_string(), style(index)));
        }
        Line::from(spans)
    });
    lines.collect()
}

fn pane(title: &str) -> Block<'static> {
    Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::new().dim())
        .title(format!(" {title} "))
}

fn label_style(kind: Kind) -> Style {
    match kind {
        Kind::Block => Style::new().bold(),
        Kind::Packet => Style::new().cyan().bold(),
        Kind::Field | Kind::MpiPart => Style::new(),
        Kind::Derived => Style::new().italic(),
        Kind::Warning => Style::new().red().bold(),
    }
}

fn value_style(node: &Node) -> Style {
    match (node.kind, &node.value) {
        (Kind::Warning, _) => Style::new().red(),
        (_, Value::Quote(_) | Value::OwnedQuote(_)) => Style::new().green(),
        (Kind::Packet, _) => Style::new(),
        _ => Style::new().dim(),
    }
}

#[cfg(test)]
mod tests {
    use pgp_dump::{Secrets, split_blocks};
    use ratatui::{Terminal, backend::TestBackend};

    use super::*;

    const KEY: &[u8] = include_bytes!("../tests/fixtures/v6-secret-key.asc");

    fn setup_roots() -> Vec<Node> {
        let blocks = split_blocks(KEY).into_iter();
        blocks
            .map(|block| block.into_node(&Secrets::default()))
            .collect()
    }

    fn press(app: &mut App<'_>, keys: &str) {
        for key in keys.chars() {
            let code = match key {
                '<' => KeyCode::Left,
                '>' => KeyCode::Right,
                'v' => KeyCode::Down,
                key => KeyCode::Char(key),
            };
            assert!(app.handle_key(code.into()).is_continue());
        }
    }

    fn selected_label(app: &App<'_>) -> &'static str {
        app.outline.entries[app.selected_index()].node.label
    }

    fn screen(app: &mut App<'_>) -> String {
        let mut terminal = Terminal::new(TestBackend::new(160, 30)).unwrap();
        terminal.draw(|frame| app.draw(frame)).unwrap();
        terminal.backend().to_string()
    }

    #[test]
    fn packets_start_collapsed() {
        let roots = setup_roots();
        let app = App::new(&roots);
        let labels = app
            .visible
            .iter()
            .map(|index| app.outline.entries[*index].node.label);
        assert_eq!(
            labels.collect::<Vec<_>>(),
            [
                "Armor",
                "Secret Key",
                "Signature",
                "Secret Subkey",
                "Signature"
            ]
        );
    }

    #[test]
    fn left_leaves_a_field_and_then_collapses_its_packet() {
        let roots = setup_roots();
        let mut app = App::new(&roots);
        press(&mut app, "v>vv");
        assert_eq!(selected_label(&app), "Created");
        press(&mut app, "<");
        assert_eq!(selected_label(&app), "Secret Key");
        assert_eq!(app.visible.len(), 14);
        press(&mut app, "<");
        assert_eq!(app.visible.len(), 5);
    }

    #[test]
    fn collapsing_everything_keeps_the_packet_selected() {
        let roots = setup_roots();
        let mut app = App::new(&roots);
        press(&mut app, "vv>vvc");
        assert_eq!(selected_label(&app), "Signature");
        assert_eq!(app.selected, 2);
    }

    #[test]
    fn next_packet_skips_fields() {
        let roots = setup_roots();
        let mut app = App::new(&roots);
        press(&mut app, "v>n");
        assert_eq!(selected_label(&app), "Signature");
        press(&mut app, "p");
        assert_eq!(selected_label(&app), "Secret Key");
    }

    #[test]
    fn bytes_of_the_selected_field_are_shown_on_request() {
        let roots = setup_roots();
        let mut app = App::new(&roots);
        press(&mut app, "v>vv");
        assert!(!screen(&mut app).contains("Bytes 3 to 6"));
        press(&mut app, "x");
        let with_bytes = screen(&mut app);
        assert!(
            with_bytes.contains("2022-11-30 16:08:03 UTC"),
            "{with_bytes}"
        );
        assert!(with_bytes.contains("Bytes 3 to 6"), "{with_bytes}");
        press(&mut app, "x");
        assert!(!screen(&mut app).contains("Bytes 3 to 6"));
    }

    #[test]
    fn mpi_parts_are_shown_on_request() {
        let blocks = split_blocks(include_bytes!("../tests/fixtures/v4-public-key.asc"));
        let blocks = blocks.into_iter();
        let roots = blocks.map(|block| block.into_node(&Secrets::default()));
        let roots = roots.collect::<Vec<_>>();
        let mut app = App::new(&roots);
        press(&mut app, "e");
        assert!(!screen(&mut app).contains("native (0x40)"));
        press(&mut app, "cm");
        assert!(screen(&mut app).contains("native (0x40)"));
        press(&mut app, "m");
        assert!(!screen(&mut app).contains("native (0x40)"));
    }

    #[test]
    fn value_that_does_not_fit_the_tree_is_shown_in_full() {
        let roots = setup_roots();
        let mut app = App::new(&roots);
        let entries = app.outline.entries.iter();
        let signature = entries
            .filter(|entry| entry.node.label == "Ed25519 signature")
            .map(|entry| app.outline.value(entry, usize::MAX));
        let signature = signature.collect::<Vec<_>>().remove(0);
        press(&mut app, "e");
        while selected_label(&app) != "Ed25519 signature" {
            press(&mut app, "v");
        }
        let mut terminal = Terminal::new(TestBackend::new(80, 30)).unwrap();
        terminal.draw(|frame| app.draw(frame)).unwrap();
        let shown = terminal.backend().to_string();
        let digits = shown.replace(|c: char| !c.is_ascii_hexdigit(), "");
        assert!(digits.contains(&signature), "{shown}");
    }

    #[test]
    fn help_closes_with_any_key_and_changes_nothing_else() {
        let roots = setup_roots();
        let mut app = App::new(&roots);
        press(&mut app, "v?");
        let with_help = screen(&mut app);
        for (keys, effect) in HELP {
            assert!(with_help.contains(keys), "{keys}");
            assert!(with_help.contains(effect), "{effect}");
        }
        press(&mut app, "q");
        assert!(!screen(&mut app).contains("Show or hide this help"));
        assert_eq!(selected_label(&app), "Secret Key");
    }
}
