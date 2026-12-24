//! Splits input into blocks of OpenPGP packets, and removes ASCII armor.

use std::{borrow::Cow, iter::Peekable};

use serde_json::{Map, Value as Json};

use crate::{
    decrypt::Secrets,
    fields::be_number,
    node::{Kind, Node, Value, escape},
    packet::Packets,
};

const BEGIN: &str = "-----BEGIN PGP ";
const END: &str = "-----END PGP ";

/// A sequence of packets, with the armor it was found in.
#[derive(Debug)]
pub struct Block<'a> {
    /// The words after "BEGIN PGP", or `None` for binary data.
    pub armor: Option<String>,
    /// Armor headers, the checksum, and anything wrong with the armor.
    pub notes: Vec<Node>,
    /// The armor in the JSON format.
    pub(crate) armor_json: Option<Map<String, Json>>,
    pub bytes: Cow<'a, [u8]>,
}

/// Splits input into its armored blocks. Input without any is a single binary block.
pub fn split_blocks(input: &[u8]) -> Vec<Block<'_>> {
    let mut blocks = Vec::new();
    if !is_binary(input) {
        let input = input.strip_prefix("\u{feff}".as_bytes()).unwrap_or(input);
        let mut lines = input.split_inclusive(|byte| *byte == b'\n').peekable();
        while let Some(line) = lines.next() {
            if let Some(title) = armor_title(line, BEGIN) {
                blocks.push(Block::dearmor(title, &mut lines));
            }
        }
    }
    if blocks.is_empty() && !input.is_empty() {
        blocks.push(Block {
            armor: None,
            notes: Vec::new(),
            armor_json: None,
            bytes: input.into(),
        });
    }
    blocks
}

// Every packet starts with a byte above 0x7f, but so can text in front of armor.
fn is_binary(input: &[u8]) -> bool {
    input.first().is_some_and(|byte| *byte > 0x7f) && std::str::from_utf8(input).is_err()
}

fn armor_title(line: &[u8], start: &str) -> Option<String> {
    let title = line
        .trim_ascii_end()
        .strip_prefix(start.as_bytes())?
        .strip_suffix(b"-----")?;
    Some(escape(title, usize::MAX))
}

impl<'a> Block<'a> {
    pub fn packets<'b>(&'b self, secrets: &'b Secrets) -> Packets<'b> {
        Packets::new(&self.bytes, secrets)
    }

    /// Dissects the whole block.
    pub fn into_node(self, secrets: &Secrets) -> Node {
        let packets = self.packets(secrets).collect::<Vec<_>>();
        let mut node = self.heading();
        node.children = self.notes;
        node.children.extend(packets);
        node.buffer = Some(self.bytes.into_owned());
        node
    }

    /// Returns a node for the block itself, without its contents.
    pub(crate) fn heading(&self) -> Node {
        let (label, title) = match &self.armor {
            Some(title) => ("Armor", title.clone()),
            None => ("Input", "not armored".into()),
        };
        let mut node = Node::new(Kind::Block, label, Value::Text(title.into()), 0..0);
        node.aside = format!("{} bytes", self.bytes.len()).into();
        node
    }

    fn dearmor(title: String, lines: &mut Peekable<impl Iterator<Item = &'a [u8]>>) -> Self {
        let mut notes = Vec::new();
        let mut json = Map::from_iter([("type".into(), title.clone().into())]);
        let mut headers = Vec::new();
        while let Some(line) = lines.next_if(|line| line.contains(&b':')) {
            let header = line.trim_ascii_end();
            notes.push(Node::new_derived("Header", escape(header, usize::MAX)));
            headers.push(String::from_utf8_lossy(header));
        }
        if !headers.is_empty() {
            json.insert("headers".into(), headers.into());
        }

        let is_cleartext = title == "SIGNED MESSAGE";
        let mut body = Vec::new();
        let mut checksum = None;
        let mut is_terminated = false;
        while let Some(line) = lines.next_if(|line| armor_title(line, BEGIN).is_none()) {
            if armor_title(line, END).is_some() {
                is_terminated = true;
                break;
            }
            match line.trim_ascii().strip_prefix(b"=") {
                Some(digits) if digits.len() == 4 && !is_cleartext => checksum = Some(digits),
                _ => body.extend_from_slice(line),
            }
        }

        if is_cleartext {
            let text = unescape_dashes(&body);
            let (name, value) = pgp_json::text_or_data(&text);
            json.insert(name.into(), value);
            let text = Value::OwnedQuote(text);
            notes.push(Node::new(Kind::Derived, "Text", text, 0..0));
            return Self {
                armor: Some(title),
                notes,
                armor_json: Some(json),
                bytes: Cow::Borrowed(&[]),
            };
        }

        let (bytes, invalid) = decode_base64(&body);
        if let Some(byte) = invalid {
            let byte = escape(&[byte], usize::MAX);
            let text = format!("stopped at '{byte}', which is not a base64 digit");
            notes.push(Node::new_warning("Armor", text));
        }
        if let Some(digits) = checksum {
            let (checksum, _) = decode_base64(digits);
            json.insert("checksum".into(), pgp_json::octets_to_json(&checksum));
            let expected = be_number(&checksum);
            let actual = crc24(&bytes);
            notes.push(if expected == actual {
                Node::new_derived("Checksum", format!("{actual:06x}, correct"))
            } else {
                let text = format!("the armor says {expected:06x}, but the data has {actual:06x}");
                Node::new_warning("Checksum", text)
            });
        }
        if !is_terminated {
            notes.push(Node::new_warning("Armor", "the END line is missing"));
        }
        Self {
            armor: Some(title),
            notes,
            armor_json: Some(json),
            bytes: bytes.into(),
        }
    }
}

/// Returns the signed text, without the empty line before it and the line ending after it.
fn unescape_dashes(body: &[u8]) -> Vec<u8> {
    let mut lines = body.split_inclusive(|byte| *byte == b'\n').peekable();
    lines.next_if(|line| line.trim_ascii().is_empty());
    let lines = lines.map(|line| line.strip_prefix(b"- ").unwrap_or(line));
    let mut text = lines.collect::<Vec<_>>().concat();
    for ending in *b"\n\r" {
        text.pop_if(|byte| *byte == ending);
    }
    text
}

/// Decodes up to the padding, or up to the first byte that is not a digit, and returns that byte.
fn decode_base64(text: &[u8]) -> (Vec<u8>, Option<u8>) {
    let mut decoded = Vec::with_capacity(text.len() / 4 * 3);
    let mut pending = 0u32;
    let mut pending_bits = 0;
    for byte in text {
        let digit = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            byte if byte.is_ascii_whitespace() => continue,
            _ => return (decoded, Some(*byte)),
        };
        pending = pending << 6 | u32::from(digit);
        pending_bits += 6;
        if pending_bits >= 8 {
            pending_bits -= 8;
            decoded.push((pending >> pending_bits) as u8);
        }
    }
    (decoded, None)
}

/// Computes the checksum of RFC 9580, section 6.1.
fn crc24(bytes: &[u8]) -> u32 {
    let crc = bytes.iter().fold(0xb704ce, |crc, byte| {
        (0..8).fold(crc ^ u32::from(*byte) << 16, |crc, _| {
            let shifted = crc << 1;
            if shifted & 0x100_0000 == 0 {
                shifted
            } else {
                shifted ^ 0x186_4cfb
            }
        })
    });
    crc & 0xff_ffff
}
