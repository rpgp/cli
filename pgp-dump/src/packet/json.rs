//! Converts blocks to JSON.

use std::io::{self, Write};

use pgp_json::{Document, Packet, Packets};
use serde_json::{Map, Value};

use super::{Context, Frame, MAX_DEPTH, rejection};
use crate::{
    armor::Block,
    decrypt::{Secrets, secret_key},
    node::is_deceptive,
};

/// Prints a block as JSON, one document after another.
pub fn write_json(
    mut out: impl Write,
    block: &Block<'_>,
    secrets: &Secrets,
    offsets: bool,
) -> io::Result<()> {
    for document in Documents::new(block, secrets, offsets) {
        let json = pgp_json::to_text(&serde_json::to_value(&document)?);
        let mut escaped = String::with_capacity(json.len() + 1);
        for char in json.chars() {
            if is_deceptive(char) && char != '\n' {
                escaped += &format!("\\u{:04x}", u32::from(char));
            } else {
                escaped.push(char);
            }
        }
        writeln!(out, "{escaped}")?;
    }
    Ok(())
}

/// Converts a block to JSON, with a document for every certificate.
struct Documents<'a> {
    bytes: &'a [u8],
    packets: Packets<'a>,
    converter: Converter<'a>,
    armor: Option<Map<String, Value>>,
    /// The first packet of the next document.
    pending: Option<Packet>,
}

impl<'a> Documents<'a> {
    fn new(block: &'a Block<'_>, secrets: &'a Secrets, offsets: bool) -> Self {
        Self {
            bytes: &block.bytes,
            packets: Packets::new(&block.bytes),
            converter: Converter {
                context: Context::new(secrets),
                offsets,
            },
            armor: block.armor_json.clone(),
            pending: None,
        }
    }
}

impl Iterator for Documents<'_> {
    type Item = Document;

    fn next(&mut self) -> Option<Document> {
        let mut packets = Vec::from_iter(self.pending.take());
        while let Some(packet) = self.converter.convert(self.bytes, &mut self.packets) {
            let is_primary_key = matches!(packet.id(), Some(5 | 6));
            if is_primary_key && !packets.is_empty() {
                self.pending = Some(packet);
                break;
            }
            packets.push(packet);
        }
        // The armor belongs to the whole block, and comes with its last document.
        let armor = self.armor.take_if(|_| self.pending.is_none());
        if packets.is_empty() && armor.is_none() {
            return None;
        }
        let mut document = Document::new(packets);
        if let Some(armor) = armor {
            document.others.insert("armor".into(), armor.into());
        }
        Some(document)
    }
}

struct Converter<'a> {
    context: Context<'a>,
    /// Whether to add where packets start.
    offsets: bool,
}

impl Converter<'_> {
    fn convert(&mut self, buffer: &[u8], packets: &mut Packets<'_>) -> Option<Packet> {
        let start = packets.offset();
        let mut packet = packets.next()?;
        if packet.id().is_some()
            && let Ok(frame) = Frame::read(buffer, start)
        {
            self.add_contents(&mut packet, &frame, buffer);
        }
        if self.offsets {
            packet.add_computed("offset", start);
            packet.add_computed("length", packets.offset() - start);
        }
        Some(packet)
    }

    fn add_contents(&mut self, packet: &mut Packet, frame: &Frame, buffer: &[u8]) {
        let (buffer, body) = frame.locate_body(buffer);
        let body = buffer.get(body).unwrap_or_default();
        let header = frame.header;
        match u8::from(header.tag()) {
            3 => {
                if let Err(err) = self.context.decrypt_session_key(header, body) {
                    packet.add_warning(format!("password: {}", rejection(&err)));
                }
            }
            5 | 7 if packet.0.contains_key("encryptedSecretKey") => {
                let password = self.context.secrets.password.as_deref();
                match password.map(|password| secret_key(header, body, password)) {
                    Some(Ok(bytes)) => packet.add_secret_key(&bytes),
                    Some(Err(err)) => packet.add_warning(format!("password: {}", rejection(&err))),
                    None => {}
                }
            }
            8 => {
                if let Some((algorithm, compressed)) = body.split_first() {
                    let (bytes, failure) = self.context.decompress(*algorithm, compressed);
                    self.add_packets(packet, &bytes);
                    if let Some(failure) = failure {
                        packet.add_warning(format!("decompression: {failure}"));
                    }
                }
            }
            9 | 18 | 20 => match self.context.decrypt(header, body) {
                Some(Ok((bytes, _))) => self.add_packets(packet, &bytes),
                Some(Err(err)) => packet.add_warning(format!("decryption: {}", rejection(&err))),
                None => {}
            },
            _ => {}
        }
        if let Some(text) = frame.find_rejection(body) {
            packet.add_warning(format!("rPGP rejects this: {text}"));
        }
    }

    /// Adds the packets inside another packet.
    fn add_packets(&mut self, packet: &mut Packet, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        if self.context.depth == MAX_DEPTH {
            packet.add_warning(format!("not going deeper than {MAX_DEPTH} levels"));
            return;
        }
        self.context.depth += 1;
        let mut packets = Packets::new(bytes);
        let contents = std::iter::from_fn(|| self.convert(bytes, &mut packets));
        let contents = contents.map(|packet| Value::from(packet.0));
        let contents = contents.collect::<Vec<_>>();
        self.context.depth -= 1;
        packet.add_computed("packets", contents);
    }
}
