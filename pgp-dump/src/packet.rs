//! Splits a buffer into packets, and dissects each.

mod data;
mod key;
mod session_key;
mod signature;

use std::ops::Range;

use pgp::{
    errors::Error,
    packet::{Packet, PacketHeader},
    types::{PacketHeaderVersion, PacketLength, Tag},
};

use crate::{
    decrypt::{Secrets, SessionKey},
    fields::{Fields, Result},
    names,
    node::{Kind, Node, Value, is_text},
};

/// Packets can contain themselves, so nesting needs a limit.
const MAX_DEPTH: usize = 16;

/// The least data the first chunk of a packet can have.
const MIN_FIRST_CHUNK: u32 = 512;

/// The most data to decompress, over all packets together.
const MAX_DECOMPRESSED: u64 = 256 << 20;

/// Dissects packets one at a time.
pub struct Packets<'a> {
    bytes: &'a [u8],
    position: usize,
    context: Context<'a>,
}

impl<'a> Packets<'a> {
    pub(crate) fn new(bytes: &'a [u8], secrets: &'a Secrets) -> Self {
        let context = Context {
            secrets,
            session_keys: Vec::new(),
            depth: 0,
            decompression_budget: MAX_DECOMPRESSED,
        };
        Self {
            bytes,
            position: 0,
            context,
        }
    }
}

impl Iterator for Packets<'_> {
    type Item = Node;

    fn next(&mut self) -> Option<Node> {
        let node = self.context.dissect_at(self.bytes, self.position)?;
        self.position = node.span.end;
        Some(node)
    }
}

struct Context<'a> {
    secrets: &'a Secrets,
    /// The keys that the password gave for the next encrypted data packet.
    session_keys: Vec<SessionKey>,
    depth: usize,
    decompression_budget: u64,
}

impl Context<'_> {
    /// Dissects the packet at a position, or returns `None` at the end of the buffer.
    fn dissect_at(&mut self, buffer: &[u8], start: usize) -> Option<Node> {
        let rest = buffer.get(start..).filter(|rest| !rest.is_empty())?;
        let frame = match Frame::read(buffer, start) {
            Ok(frame) => frame,
            Err(err) => {
                let span = start..start + rest.len();
                let value = if is_text(rest) {
                    Value::Quote(span.clone())
                } else {
                    Value::Hex(span.clone())
                };
                let mut node = Node::new(Kind::Warning, "Not a packet", value, span);
                node.aside = match rest {
                    [..=0x7f, ..] => "packets start with a byte above 7f".into(),
                    _ => err.to_string().into(),
                };
                return Some(node);
            }
        };
        let (body_buffer, body) = match &frame.chunked {
            Some((bytes, _)) => (bytes.as_slice(), 0..bytes.len()),
            None => (buffer, frame.body.clone()),
        };
        let body_bytes = body_buffer.get(body.clone()).unwrap_or_default();

        let label = names::packet(frame.header.tag().into());
        let (value, children) = Fields::parse(body_buffer, body, |fields| {
            self.fields(frame.header, body_bytes, fields)
        });
        // A quote refers to the buffer with the fields, and the packet is in the one around it.
        let value = match value {
            Value::Quote(_) if frame.chunked.is_some() => {
                Value::Text(value.render(body_buffer, usize::MAX).into())
            }
            value => value,
        };
        let mut node = Node::new(Kind::Packet, label, value, frame.span.clone());
        node.aside = frame.describe().into();
        node.children = children;
        if frame.missing > 0 {
            let text = format!("the packet is {} bytes short", frame.missing);
            node.children.push(Node::new_warning("Truncated", text));
        } else if let PacketLength::Partial(..MIN_FIRST_CHUNK) = frame.header.packet_length() {
            let text = format!("the first chunk is shorter than {MIN_FIRST_CHUNK} bytes");
            node.children
                .push(Node::new_warning("rPGP rejects this", text));
        } else if !matches!(
            frame.header.tag(),
            Tag::UnassignedNonCritical(_) | Tag::Experimental(_)
        ) && let Err(err) = Packet::from_reader(frame.header, body_bytes)
        {
            node.children
                .push(Node::new_warning("rPGP rejects this", rejection(&err)));
        }
        node.buffer = frame.chunked.map(|(bytes, _)| bytes);
        Some(node)
    }

    fn fields(&mut self, header: PacketHeader, body: &[u8], fields: &mut Fields<'_>) -> Result {
        match u8::from(header.tag()) {
            1 => session_key::for_public_key(fields),
            2 => signature::signature(fields),
            3 => {
                session_key::for_password(fields)?;
                self.decrypt_session_key(header, body, fields);
                Ok(())
            }
            4 => signature::one_pass(fields),
            5 | 7 => {
                let password = self.secrets.password.as_deref();
                key::secret(header, body, password, fields)
            }
            6 | 14 => key::public(fields),
            8 => {
                let algorithm = data::compressed_data(fields)?;
                let packets = body.get(1..).unwrap_or_default();
                self.decompress(algorithm, packets, fields);
                Ok(())
            }
            9 | 18 | 20 => {
                data::encrypted_data(header.tag().into(), fields)?;
                self.decrypt(header, body, fields);
                Ok(())
            }
            10 | 13 => {
                fields.summarize_rest();
                Ok(())
            }
            11 => data::literal(fields),
            17 => data::user_attribute(fields),
            19 => fields.rest("Digest"),
            21 => fields.rest("Padding"),
            tag => {
                if tag != Tag::Trust.into() {
                    fields.summarize(format!("type {tag}"));
                }
                fields.rest("Data")
            }
        }
    }

    fn decompress(&mut self, algorithm: u8, compressed: &[u8], fields: &mut Fields<'_>) {
        let (bytes, failure) = data::decompress(algorithm, compressed, self.decompression_budget);
        self.decompression_budget -= bytes.len() as u64;
        if !bytes.is_empty() {
            let node = self.contents("Decompressed", bytes);
            fields.nodes.push(node);
        }
        if let Some(failure) = failure {
            fields.push_warning("Decompression", failure);
        }
    }

    fn decrypt_session_key(&mut self, header: PacketHeader, body: &[u8], fields: &mut Fields<'_>) {
        let Some(password) = &self.secrets.password else {
            return;
        };
        match SessionKey::from_password(header, body, password) {
            Ok(session_key) => self.session_keys.push(session_key),
            Err(err) => push_password_warning(&err, fields),
        }
    }

    fn decrypt(&mut self, header: PacketHeader, body: &[u8], fields: &mut Fields<'_>) {
        let from_password = std::mem::take(&mut self.session_keys);
        let mut failure = None;
        for session_key in self.secrets.session_key.iter().chain(&from_password) {
            match session_key.decrypt(header, body) {
                Ok((bytes, cipher)) => {
                    let mut node = self.contents("Decrypted", bytes);
                    let cipher = names::short(cipher.into(), names::cipher);
                    node.aside = format!("with {cipher}").into();
                    fields.nodes.push(node);
                    return;
                }
                Err(err) => failure = Some(err),
            }
        }
        if let Some(err) = failure {
            fields.push_warning("Decryption", rejection(&err));
        }
    }

    /// Dissects the packets inside another packet.
    fn contents(&mut self, label: &'static str, bytes: Vec<u8>) -> Node {
        let mut node = Node::new_derived(label, names::count(bytes.len(), "byte"));
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            let text = format!("not going deeper than {MAX_DEPTH} levels");
            node.children.push(Node::new_warning("Nesting", text));
            let span = 0..bytes.len();
            let rest = Node::new(Kind::Field, "Unparsed", Value::Hex(span.clone()), span);
            node.children.push(rest);
        } else {
            let mut position = 0;
            while let Some(packet) = self.dissect_at(&bytes, position) {
                position = packet.span.end;
                node.children.push(packet);
            }
        }
        self.depth -= 1;
        node.buffer = Some(bytes);
        node
    }
}

struct Frame {
    header: PacketHeader,
    span: Range<usize>,
    body: Range<usize>,
    /// The body without the lengths between its chunks, and the number of chunks.
    chunked: Option<(Vec<u8>, usize)>,
    /// How many bytes the length promises that are not there.
    missing: usize,
}

impl Frame {
    fn read(buffer: &[u8], start: usize) -> std::io::Result<Self> {
        let mut rest = buffer.get(start..).unwrap_or_default();
        let header = PacketHeader::try_from_reader(&mut rest)?;
        let body_start = buffer.len() - rest.len();

        let mut chunked = None;
        let (end, missing) = match header.packet_length() {
            PacketLength::Fixed(len) => take_chunk(buffer, body_start, len),
            PacketLength::Indeterminate => (buffer.len(), 0),
            PacketLength::Partial(len) => {
                let mut bytes = Vec::new();
                let mut count = 0;
                let mut chunk = (body_start, PacketLength::Partial(len));
                let end = loop {
                    let (chunk_start, chunk_len) = chunk;
                    let len = chunk_len.maybe_len().unwrap_or_default();
                    let (end, missing) = take_chunk(buffer, chunk_start, len);
                    bytes.extend_from_slice(buffer.get(chunk_start..end).unwrap_or_default());
                    count += 1;
                    if missing > 0 || !matches!(chunk_len, PacketLength::Partial(_)) {
                        break (end, missing);
                    }
                    let mut rest = buffer.get(end..).unwrap_or_default();
                    match PacketLength::try_from_reader(&mut rest) {
                        Ok(next) => chunk = (buffer.len() - rest.len(), next),
                        // The length itself is cut off, so at least one byte is missing.
                        Err(_) => break (buffer.len(), 1),
                    }
                };
                chunked = Some((bytes, count));
                end
            }
        };
        Ok(Self {
            header,
            span: start..end,
            body: body_start..end,
            chunked,
            missing,
        })
    }

    fn describe(&self) -> String {
        let header_len = self.body.start - self.span.start;
        let mut text = format!("at {}, ", self.span.start);
        match &self.chunked {
            Some((bytes, chunks)) => {
                let chunks = names::count(*chunks, "chunk");
                text += &format!("{} bytes in {chunks}", bytes.len());
            }
            None => text += &format!("{header_len}+{} bytes", self.body.len()),
        }
        match self.header.packet_length() {
            PacketLength::Fixed(_) => {}
            PacketLength::Partial(len) => text += &format!(", the first of {len}"),
            PacketLength::Indeterminate => text += ", no length",
        }
        if self.header.version() == PacketHeaderVersion::Old {
            text += ", legacy";
        }
        text
    }
}

/// Returns where a chunk ends, and how many of its bytes are missing.
fn take_chunk(buffer: &[u8], start: usize, len: u32) -> (usize, usize) {
    let end = start.saturating_add(len as usize);
    let available_end = end.min(buffer.len());
    (available_end, end - available_end)
}

fn push_password_warning(err: &Error, fields: &mut Fields<'_>) {
    fields.push_warning(
        "Password",
        format!("does not open this: {}", rejection(err)),
    );
}

/// Returns the message of the error that caused all others, on a single line.
fn rejection(err: &Error) -> String {
    let message = match err {
        Error::InvalidPacketContent { source } | Error::InvalidPublicSubkey { source } => {
            return rejection(source);
        }
        Error::IO { source, .. } => source.to_string(),
        err => err.to_string(),
    };
    message.split_whitespace().collect::<Vec<_>>().join(" ")
}
