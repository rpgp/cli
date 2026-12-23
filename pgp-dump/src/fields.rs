//! Reads the fields of a packet, and records a node for each.

use std::{borrow::Cow, ops::Range};

use derive_more::{Display, Error};

use crate::{
    names,
    node::{Kind, Node, Value},
};

/// A field that extends past the end of the data it is in.
#[derive(Debug, Display, Error)]
#[display("{field} needs {needed} bytes, but {available} are left")]
pub struct MissingBytes {
    field: &'static str,
    needed: usize,
    available: usize,
}

pub type Result<T = ()> = std::result::Result<T, MissingBytes>;

/// A subpacket of a signature or a user attribute.
pub struct Subpacket {
    pub type_byte: u8,
    pub span: Range<usize>,
    pub body: Range<usize>,
}

impl Subpacket {
    /// Returns how many bytes the length takes, if fewer are enough.
    pub fn long_length_size(&self) -> Option<usize> {
        let size = self.body.start - self.span.start - 1;
        let needed = match self.body.len() + 1 {
            ..192 => 1,
            192..8384 => 2,
            _ => 5,
        };
        (size > needed).then_some(size)
    }
}

/// A cursor over a range of a buffer.
///
/// A failed read consumes nothing, so the bytes in question end up in the
/// trailing "Unparsed" node.
pub struct Fields<'a> {
    pub buffer: &'a [u8],
    rest: Range<usize>,
    /// Describes all fields together.
    value: Value,
    pub nodes: Vec<Node>,
}

impl<'a> Fields<'a> {
    /// Runs `parse` over a range, and returns a summary and nodes that cover all of it.
    pub fn parse(
        buffer: &'a [u8],
        range: Range<usize>,
        parse: impl FnOnce(&mut Self) -> Result,
    ) -> (Value, Vec<Node>) {
        let mut fields = Self {
            buffer,
            rest: range,
            value: Value::Empty,
            nodes: Vec::new(),
        };
        if let Err(err) = parse(&mut fields) {
            fields.push_warning("Truncated", err.to_string());
        }
        if !fields.rest.is_empty() {
            let rest = fields.rest.clone();
            fields.push("Unparsed", Value::Hex(rest.clone()), rest);
        }
        (fields.value, fields.nodes)
    }

    /// Adds to the summary.
    pub fn summarize(&mut self, text: impl Into<Cow<'static, str>>) {
        match &mut self.value {
            Value::Text(summary) => *summary = format!("{summary}, {}", text.into()).into(),
            value => *value = Value::Text(text.into()),
        }
    }

    /// Adds what the last field says to the summary.
    pub fn summarize_last(&mut self, text: impl Into<Cow<'static, str>>) {
        self.mark_repetition();
        self.summarize(text);
    }

    /// Marks the last field as a repetition of the summary.
    pub fn mark_repetition(&mut self) {
        if let Some(node) = self.nodes.last_mut() {
            node.is_repeated = true;
        }
    }

    /// Reads everything that is left as text, and makes it the summary.
    pub fn summarize_rest(&mut self) {
        self.value = Value::Quote(self.rest.clone());
        self.rest.start = self.rest.end;
    }

    pub fn remaining_len(&self) -> usize {
        self.rest.len()
    }

    /// Returns the unread bytes.
    pub fn peek(&self) -> &'a [u8] {
        self.buffer.get(self.rest.clone()).unwrap_or_default()
    }

    /// Returns everything between `start` and the cursor.
    pub fn since(&self, start: usize) -> &'a [u8] {
        self.buffer.get(start..self.rest.start).unwrap_or_default()
    }

    pub fn position(&self) -> usize {
        self.rest.start
    }

    pub fn push(&mut self, label: &'static str, value: Value, span: Range<usize>) {
        self.nodes.push(Node::new(Kind::Field, label, value, span));
    }

    pub fn push_derived(&mut self, label: &'static str, text: impl Into<Cow<'static, str>>) {
        self.nodes.push(Node::new_derived(label, text));
    }

    pub fn push_warning(&mut self, label: &'static str, text: impl Into<Cow<'static, str>>) {
        self.nodes.push(Node::new_warning(label, text));
    }

    /// Reads `len` bytes without recording a node for them.
    pub fn take(&mut self, field: &'static str, len: usize) -> Result<(Range<usize>, &'a [u8])> {
        let Some(bytes) = self.peek().get(..len) else {
            return Err(MissingBytes {
                field,
                needed: len,
                available: self.remaining_len(),
            });
        };
        let start = self.rest.start;
        self.rest.start += len;
        Ok((start..start + len, bytes))
    }

    /// Reads a big-endian number of `len` bytes, and describes it with `show`.
    pub fn number<T: Into<Cow<'static, str>>>(
        &mut self,
        label: &'static str,
        len: usize,
        show: impl FnOnce(u32) -> T,
    ) -> Result<u32> {
        let (span, bytes) = self.take(label, len)?;
        let number = be_number(bytes);
        self.push(label, Value::Text(show(number).into()), span);
        Ok(number)
    }

    /// Reads a single byte, and describes it with `show`.
    pub fn byte<T: Into<Cow<'static, str>>>(
        &mut self,
        label: &'static str,
        show: impl FnOnce(u8) -> T,
    ) -> Result<u8> {
        let (span, bytes) = self.take(label, 1)?;
        let byte = bytes.first().copied().unwrap_or_default();
        self.push(label, Value::Text(show(byte).into()), span);
        Ok(byte)
    }

    /// Reads the version that most packets start with.
    pub fn version(&mut self) -> Result<u8> {
        let version = self.byte("Version", |version| version.to_string())?;
        self.summarize_last(format!("v{version}"));
        Ok(version)
    }

    /// Reads `len` bytes. Nothing is recorded if that is zero.
    pub fn hex(&mut self, label: &'static str, len: usize) -> Result {
        let (span, _) = self.take(label, len)?;
        if len > 0 {
            self.push(label, Value::Hex(span.clone()), span);
        }
        Ok(())
    }

    /// Reads a key ID or a fingerprint, and returns it as text.
    pub fn id(&mut self, label: &'static str, len: usize) -> Result<String> {
        let (span, bytes) = self.take(label, len)?;
        let id = hex::encode_upper(bytes);
        self.push(label, Value::Text(id.clone().into()), span);
        Ok(id)
    }

    /// Reads everything that is left.
    pub fn rest(&mut self, label: &'static str) -> Result {
        self.hex(label, self.remaining_len())
    }

    pub fn mpi(&mut self, label: &'static str) -> Result {
        self.mpi_with(label, number_parts)
    }

    /// Reads an elliptic curve point encoded as an MPI.
    pub fn point(&mut self, label: &'static str) -> Result {
        let is_native = matches!(self.peek(), [_, _, 0x40, _, ..]);
        self.mpi_with(label, point_parts)?;
        if is_native && let Some(node) = self.nodes.last_mut() {
            node.aside = "native, with prefix 40".into();
        }
        Ok(())
    }

    fn mpi_with(
        &mut self,
        label: &'static str,
        split: impl FnOnce(&[u8], Range<usize>) -> Vec<Node>,
    ) -> Result {
        let bits = be_number(self.peek().get(..2).unwrap_or_default()) as u16;
        let len = usize::from(bits.div_ceil(8));
        let (span, bytes) = self.take(label, 2 + len)?;
        let digits = span.start + 2..span.end;
        let value = Value::Mpi {
            bits,
            digits: digits.clone(),
        };
        let mut node = Node::new(Kind::Field, label, value, span.clone());
        let bits = names::count(bits.into(), "bit");
        let text = format!("{bits} in {}", names::count(len, "byte"));
        node.children = vec![text_part("Length", text, span.start..digits.start)];
        if len > 0 {
            let bytes = bytes.get(2..).unwrap_or_default();
            node.children.extend(split(bytes, digits));
        }
        self.nodes.push(node);
        Ok(())
    }

    /// Reads a part that starts with its length, itself `prefix_len` bytes long.
    pub fn section(
        &mut self,
        label: &'static str,
        prefix_len: usize,
        parse: impl FnOnce(&mut Self) -> Result,
    ) -> Result {
        let (body, span) = self.take_with_length(label, prefix_len)?;
        if body.is_empty() {
            self.push(label, Value::Text("none".into()), span);
            return Ok(());
        }
        self.parse_part(label, span, body, parse);
        Ok(())
    }

    /// Records a node for a part that was already read, with the fields in its body.
    pub fn parse_part(
        &mut self,
        label: &'static str,
        span: Range<usize>,
        body: Range<usize>,
        parse: impl FnOnce(&mut Self) -> Result,
    ) {
        let (value, children) = Self::parse(self.buffer, body, parse);
        let mut node = Node::new(Kind::Field, label, value, span);
        node.children = children;
        self.nodes.push(node);
    }

    pub fn subpacket(&mut self) -> Result<Subpacket> {
        let bytes = self.peek();
        let (prefix_len, len) = match bytes {
            [len @ ..=191, ..] => (1, u32::from(*len)),
            [high @ 192..=254, low, ..] => {
                (2, ((u32::from(*high) - 192) << 8) + u32::from(*low) + 192)
            }
            [255, len @ ..] => (5, be_number(len.get(..4).unwrap_or_default())),
            _ => (2, 0),
        };
        // The length includes the type byte, so an empty subpacket is invalid.
        let len = len.max(1) as usize;
        let (span, bytes) = self.take("Subpacket", prefix_len + len)?;
        Ok(Subpacket {
            type_byte: bytes.get(prefix_len).copied().unwrap_or_default(),
            body: span.start + prefix_len + 1..span.end,
            span,
        })
    }

    /// Reads bytes that start with their length, itself a single byte.
    pub fn prefixed_hex(&mut self, label: &'static str) -> Result<&'a [u8]> {
        let (body, span) = self.take_with_length(label, 1)?;
        self.push(label, Value::Hex(body.clone()), span);
        Ok(self.buffer.get(body).unwrap_or_default())
    }

    fn take_with_length(
        &mut self,
        label: &'static str,
        prefix_len: usize,
    ) -> Result<(Range<usize>, Range<usize>)> {
        let len = be_number(self.peek().get(..prefix_len).unwrap_or_default());
        let (span, _) = self.take(label, prefix_len.saturating_add(len as usize))?;
        Ok((span.start + prefix_len..span.end, span))
    }
}

fn text_part(label: &'static str, text: String, span: Range<usize>) -> Node {
    Node::new(Kind::MpiPart, label, Value::Text(text.into()), span)
}

fn hex_part(label: &'static str, span: Range<usize>) -> Node {
    Node::new(Kind::MpiPart, label, Value::Hex(span.clone()), span)
}

fn number_parts(bytes: &[u8], span: Range<usize>) -> Vec<Node> {
    let mut value = hex_part("Value", span);
    if bytes.len() <= 8 {
        let digits = bytes.iter();
        let number = digits.fold(0, |number, byte| number << 8 | u64::from(*byte));
        value.aside = format!("{number} in decimal").into();
    }
    vec![value]
}

fn point_parts(bytes: &[u8], span: Range<usize>) -> Vec<Node> {
    let start = span.start + 1;
    let format = |name: &str| text_part("Format", name.into(), span.start..start);
    match bytes {
        [0x04, coordinates @ ..] if !coordinates.is_empty() && coordinates.len() % 2 == 0 => {
            let middle = start + coordinates.len() / 2;
            vec![
                format("uncompressed (0x04)"),
                hex_part("x", start..middle),
                hex_part("y", middle..span.end),
            ]
        }
        [0x40, _, ..] => vec![format("native (0x40)"), hex_part("Value", start..span.end)],
        _ => number_parts(bytes, span),
    }
}

pub fn be_number(bytes: &[u8]) -> u32 {
    bytes
        .iter()
        .fold(0, |number, byte| number << 8 | u32::from(*byte))
}
