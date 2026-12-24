//! Prints a dump as text.

use std::io::{self, Write};

use anstyle::{AnsiColor, Style};

use crate::{
    armor::Block,
    decrypt::Secrets,
    names,
    node::{Kind, Node, Value},
};

const BYTES_PER_LINE: usize = 8;

/// The width of the column with the bytes: an offset, the digits, and the gaps after both.
const GUTTER_WIDTH: usize = 8 + 2 + BYTES_PER_LINE * 3 + 1;

/// How many lines of bytes to show for a node, unless everything is asked for.
const MAX_GUTTER_LINES: usize = 4;

/// Fits a fingerprint with a version in front.
const MIN_VALUE_WIDTH: usize = 45;

pub struct TextOptions<'a> {
    /// Show the bytes of every node next to it.
    pub hex: bool,
    /// Show long values and all of their bytes, and values that repeat what the line above says.
    pub full: bool,
    /// Show the parts of multiprecision integers (MPIs), and all of their digits.
    pub mpis: bool,
    /// Show where packets start.
    pub offsets: bool,
    pub color: bool,
    pub width: usize,
    pub secrets: &'a Secrets,
}

/// Prints a block one packet at a time.
pub fn write_block(
    out: impl Write,
    block: &Block<'_>,
    options: &TextOptions<'_>,
) -> io::Result<()> {
    let mut printer = Printer { out, options };
    if block.armor.is_some() {
        let mut heading = block.heading();
        heading.children = block.notes.clone();
        printer.print(&heading, &[], &Guides::default(), 0)?;
        writeln!(printer.out)?;
    }
    for (index, packet) in block.packets(options.secrets).enumerate() {
        if index > 0 {
            writeln!(printer.out)?;
        }
        printer.print(&packet, &block.bytes, &Guides::default(), 0)?;
    }
    Ok(())
}

/// The lines that connect a node to its parent, for its first line and for all others.
#[derive(Default)]
struct Guides {
    first: String,
    others: String,
}

struct Printer<'a, W> {
    out: W,
    options: &'a TextOptions<'a>,
}

impl<W: Write> Printer<'_, W> {
    fn print(
        &mut self,
        node: &Node,
        buffer: &[u8],
        guides: &Guides,
        label_width: usize,
    ) -> io::Result<()> {
        let mut gutter = self.gutter(node, buffer).into_iter();
        let label_width = label_width.max(node.label.len());
        let value_start = guides.first.chars().count() + label_width + 2;
        let lines = self.value_lines(node, buffer, value_start);

        let label = self.paint(label_style(node.kind), node.label);
        let label_gap = " ".repeat(label_width - node.label.len());
        let guide = self.paint(dim_style(), &guides.first);
        let first = lines.first().map(String::as_str).unwrap_or_default();
        self.print_line(
            gutter.next(),
            &format!("{guide}{label}{label_gap}  {first}"),
        )?;

        let shows_all = self.options.hex || self.options.full;
        let children = node.children.iter();
        let children = children.filter(|child| match child.kind {
            Kind::MpiPart => self.options.mpis,
            _ => shows_all || !child.is_repeated,
        });
        let children = children.collect::<Vec<_>>();
        let below = if children.is_empty() { "" } else { "│" };
        let guide = format!("{}{below}", guides.others);
        let guide = guide.trim_end();
        let gap = " ".repeat(value_start.saturating_sub(guide.chars().count()));
        let guide = self.paint(dim_style(), guide);
        for line in lines.iter().skip(1) {
            self.print_line(gutter.next(), &format!("{guide}{gap}{line}"))?;
        }
        for bytes in gutter {
            self.print_line(Some(bytes), &guide)?;
        }

        let buffer = node.buffer.as_deref().unwrap_or(buffer);
        let is_aligned = |child: &Node| child.kind != Kind::Packet;
        let labels = children.iter().filter(|child| is_aligned(child));
        let child_label_width = labels.map(|child| child.label.len()).max().unwrap_or(0);
        for (index, child) in children.iter().enumerate() {
            let is_last = index + 1 == children.len();
            let (first, others) = if is_last {
                ("└─ ", "   ")
            } else {
                ("├─ ", "│  ")
            };
            let child_guides = Guides {
                first: format!("{}{first}", guides.others),
                others: format!("{}{others}", guides.others),
            };
            let width = if is_aligned(child) {
                child_label_width
            } else {
                0
            };
            self.print(child, buffer, &child_guides, width)?;
        }
        Ok(())
    }

    /// Returns the value and the aside, split into lines that fit the width.
    fn value_lines(&self, node: &Node, buffer: &[u8], value_start: usize) -> Vec<String> {
        let gutter_width = if self.options.hex { GUTTER_WIDTH } else { 0 };
        let width = self
            .options
            .width
            .saturating_sub(gutter_width + value_start);
        let width = width.max(MIN_VALUE_WIDTH);
        let limit = if self.is_shown_in_full(node) {
            usize::MAX
        } else {
            width
        };
        let value = match &node.value {
            Value::Hex(range) if self.options.hex && !node.span.is_empty() => {
                names::count(range.len(), "byte")
            }
            Value::Mpi { bits, .. } if self.options.hex || self.options.mpis => {
                names::count((*bits).into(), "bit")
            }
            value => value.render(buffer, limit),
        };
        let style = value_style(node);
        let mut lines = wrap(&value, width);
        let last_len = lines.last().map_or(0, |line| line.chars().count());
        lines = lines.iter().map(|line| self.paint(style, line)).collect();
        let aside = match node.aside.split_once(", ") {
            Some((_offset, rest)) if node.kind == Kind::Packet && !self.options.offsets => rest,
            _ => &node.aside,
        };
        if !aside.is_empty() {
            let len = aside.len();
            let aside = self.paint(dim_style(), aside);
            match lines.last_mut() {
                Some(line) if last_len + 2 + len <= width => {
                    *line = format!("{line}  {aside}");
                }
                _ => lines.push(aside),
            }
        }
        lines
    }

    fn is_shown_in_full(&self, node: &Node) -> bool {
        self.options.full || node.kind == Kind::MpiPart
    }

    /// Returns the lines with the bytes that belong to a node and to none of its children.
    fn gutter(&self, node: &Node, buffer: &[u8]) -> Vec<String> {
        if !self.options.hex {
            return Vec::new();
        }
        let span = match node.value {
            Value::Mpi { .. } if !self.options.mpis => node.span.clone(),
            _ => node.own_span(),
        };
        let bytes = buffer.get(span.clone()).unwrap_or_default();
        let line_count = bytes.len().div_ceil(BYTES_PER_LINE);
        let shown = if self.is_shown_in_full(node) || line_count <= MAX_GUTTER_LINES {
            line_count
        } else {
            MAX_GUTTER_LINES - 1
        };
        let chunks = bytes.chunks(BYTES_PER_LINE).take(shown);
        let mut lines = chunks
            .enumerate()
            .map(|(index, chunk)| {
                let offset = format!("{:08x}", span.start + index * BYTES_PER_LINE);
                let digits = chunk.iter().map(|byte| format!("{byte:02x} "));
                let digits = digits.collect::<String>();
                let width = BYTES_PER_LINE * 3 + 1;
                format!("{}  {digits:width$}", self.paint(dim_style(), &offset))
            })
            .collect::<Vec<_>>();
        if shown < line_count {
            let text = format!("… {} more bytes", bytes.len() - shown * BYTES_PER_LINE);
            let gap = " ".repeat(GUTTER_WIDTH - 10 - text.chars().count());
            lines.push(format!(
                "{}{}{gap}",
                " ".repeat(10),
                self.paint(dim_style(), &text)
            ));
        }
        lines
    }

    fn print_line(&mut self, gutter: Option<String>, text: &str) -> io::Result<()> {
        let width = if self.options.hex { GUTTER_WIDTH } else { 0 };
        let gutter = gutter.unwrap_or_else(|| " ".repeat(width));
        writeln!(self.out, "{}", format!("{gutter}{text}").trim_end())
    }

    fn paint(&self, style: Style, text: &str) -> String {
        if self.options.color && !text.is_empty() {
            format!("{style}{text}{style:#}")
        } else {
            text.into()
        }
    }
}

fn dim_style() -> Style {
    Style::new().dimmed()
}

fn color(color: AnsiColor) -> Style {
    Style::new().fg_color(Some(color.into()))
}

fn label_style(kind: Kind) -> Style {
    match kind {
        Kind::Block => Style::new().bold(),
        Kind::Packet => color(AnsiColor::Cyan).bold(),
        Kind::Field | Kind::MpiPart => Style::new(),
        Kind::Derived => Style::new().italic(),
        Kind::Warning => color(AnsiColor::Red).bold(),
    }
}

fn value_style(node: &Node) -> Style {
    match (node.kind, &node.value) {
        (Kind::Warning, _) => color(AnsiColor::Red),
        (_, Value::Quote(_) | Value::OwnedQuote(_)) => color(AnsiColor::Green),
        _ => Style::new(),
    }
}

/// Splits text into lines of at most `width` characters, at a space if there is one.
fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut rest = text;
    while let Some((end, _)) = rest.char_indices().nth(width) {
        let (line, _) = rest.split_at(end);
        let end = line.rfind(' ').map_or(end, |space| space + 1);
        let (line, next) = rest.split_at(end);
        lines.push(line.trim_end().into());
        rest = next;
    }
    lines.push(rest.into());
    lines
}
