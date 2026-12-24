//! The tree a dump is made of.

use std::{borrow::Cow, ops::Range};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// An armored block, or a whole binary input.
    Block,
    Packet,
    Field,
    /// A part of a multiprecision integer (MPI).
    MpiPart,
    /// Information that is computed, and covers no bytes.
    Derived,
    Warning,
}

/// The value of a node. Ranges index into the same buffer as the span of the node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Empty,
    Text(Cow<'static, str>),
    /// Bytes to show as text.
    Quote(Range<usize>),
    /// Bytes to show as text that are in no buffer.
    OwnedQuote(Vec<u8>),
    /// Bytes to show as hexadecimal digits.
    Hex(Range<usize>),
    /// The digits of a multiprecision integer.
    Mpi {
        bits: u16,
        digits: Range<usize>,
    },
}

impl Value {
    /// Renders the value on a single line of roughly `limit` characters.
    pub fn render(&self, buffer: &[u8], limit: usize) -> String {
        match self {
            Self::Empty => String::new(),
            Self::Text(text) => text.to_string(),
            Self::Quote(range) => {
                let bytes = buffer.get(range.clone()).unwrap_or_default();
                quote(bytes, limit)
            }
            Self::OwnedQuote(bytes) => quote(bytes, limit),
            Self::Hex(range) => {
                let bytes = buffer.get(range.clone()).unwrap_or_default();
                elide_hex(bytes, limit)
            }
            Self::Mpi { bits, digits } => {
                let bits = format!("{bits} bits");
                let bytes = buffer.get(digits.clone()).unwrap_or_default();
                let digits = elide_hex(bytes, limit.saturating_sub(bits.len() + 2));
                format!("{bits}  {digits}")
            }
        }
    }
}

/// A packet, or a part of one.
#[derive(Debug, Clone)]
pub struct Node {
    pub kind: Kind,
    pub label: &'static str,
    pub value: Value,
    /// Secondary information, such as how a packet is framed.
    pub aside: Cow<'static, str>,
    /// The bytes this node covers, in the buffer of the closest ancestor that has one.
    pub span: Range<usize>,
    /// Bytes that are not part of the input as such, for example decompressed data.
    pub buffer: Option<Vec<u8>>,
    pub children: Vec<Node>,
    /// Whether the value of the parent already says what this node does.
    pub is_repeated: bool,
}

impl Node {
    pub(crate) fn new(kind: Kind, label: &'static str, value: Value, span: Range<usize>) -> Self {
        Self {
            kind,
            label,
            value,
            aside: "".into(),
            span,
            buffer: None,
            children: Vec::new(),
            is_repeated: false,
        }
    }

    pub(crate) fn new_derived(label: &'static str, text: impl Into<Cow<'static, str>>) -> Self {
        Self::new(Kind::Derived, label, Value::Text(text.into()), 0..0)
    }

    pub(crate) fn new_warning(label: &'static str, text: impl Into<Cow<'static, str>>) -> Self {
        Self::new(Kind::Warning, label, Value::Text(text.into()), 0..0)
    }

    /// Returns the part of the span that no child covers, which is always its start.
    pub fn own_span(&self) -> Range<usize> {
        let first_child = self.children.iter().find(|child| !child.span.is_empty());
        let end = match first_child {
            Some(child) if self.buffer.is_none() => child.span.start,
            _ => self.span.end,
        };
        self.span.start..end
    }
}

fn quote(bytes: &[u8], limit: usize) -> String {
    format!("\"{}\"", escape(bytes, limit.saturating_sub(3)))
}

fn elide_hex(bytes: &[u8], limit: usize) -> String {
    if bytes.len() * 2 <= limit {
        return hex::encode(bytes);
    }
    let len = format!("… {} bytes", bytes.len());
    let shown = (limit.saturating_sub(len.len()) / 2).max(4);
    let digits = hex::encode(bytes.get(..shown).unwrap_or(bytes));
    format!("{digits}{len}")
}

/// Returns whether data looks like text, going by how it starts.
pub(crate) fn is_text(data: &[u8]) -> bool {
    let start = data.get(..512).unwrap_or(data);
    let text = match std::str::from_utf8(start) {
        Ok(text) => text,
        // The last character may be cut off.
        Err(err) if err.error_len().is_none() => {
            let valid = start.get(..err.valid_up_to()).unwrap_or_default();
            std::str::from_utf8(valid).unwrap_or_default()
        }
        Err(_) => return false,
    };
    !text.is_empty() && !text.contains(|c: char| c.is_control() && !c.is_whitespace())
}

/// Makes bytes safe to print, whatever they contain.
pub(crate) fn escape(bytes: &[u8], limit: usize) -> String {
    let mut out = String::new();
    let mut len = 0;
    for chunk in bytes.utf8_chunks() {
        let valid = chunk.valid().chars().map(escape_char);
        let invalid = chunk.invalid().iter().map(|byte| format!("\\x{byte:02x}"));
        for piece in valid.chain(invalid) {
            len += piece.chars().count();
            if len > limit {
                out.push('…');
                return out;
            }
            out.push_str(&piece);
        }
    }
    out
}

fn escape_char(c: char) -> String {
    match c {
        '\n' => "\\n".into(),
        '\r' => "\\r".into(),
        '\t' => "\\t".into(),
        '\\' => "\\\\".into(),
        c if is_deceptive(c) => c.escape_unicode().to_string(),
        c => c.into(),
    }
}

/// Returns whether a character can control the terminal, or disguise what a user ID says.
pub(crate) fn is_deceptive(c: char) -> bool {
    let is_invisible = matches!(
        c,
        '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{feff}'
    );
    is_invisible || c.is_control()
}
