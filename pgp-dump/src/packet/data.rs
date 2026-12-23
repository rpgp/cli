//! Literal, compressed and encrypted data, and user attributes.

use std::io::Read;

use pgp::{crypto::aead::AeadAlgorithm, packet::Decompressor};

use crate::{
    fields::{Fields, Result},
    names,
    node::{Value, is_text},
};

pub fn literal(fields: &mut Fields<'_>) -> Result {
    let format = fields.byte("Format", |id| names::short(id, names::literal_format))?;
    fields.summarize_last(names::short(format, names::literal_format));
    fields.prefixed_hex("File name")?;
    if let Some(node) = fields.nodes.last_mut()
        && let Value::Hex(name) = node.value.clone()
    {
        node.value = Value::Quote(name);
    }
    fields.number("Date", 4, |date| match date {
        0 => "none".into(),
        date => names::time(date),
    })?;
    let data = fields.peek();
    fields.summarize(names::count(data.len(), "byte"));
    fields.rest("Data")?;
    if is_text(data)
        && let Some(node) = fields.nodes.last_mut()
        && let Value::Hex(data) = node.value.clone()
    {
        node.value = Value::Quote(data);
    }
    Ok(())
}

/// Returns the algorithm.
pub fn compressed_data(fields: &mut Fields<'_>) -> Result<u8> {
    let algorithm = fields.byte("Algorithm", names::with_id(names::compression))?;
    fields.summarize_last(names::short(algorithm, names::compression));
    fields.rest("Compressed")?;
    Ok(algorithm)
}

/// Decompresses at most `limit` bytes, and also returns why there may be more.
pub fn decompress(algorithm: u8, compressed: &[u8], limit: u64) -> (Vec<u8>, Option<String>) {
    let mut bytes = Vec::new();
    let result = Decompressor::from_algorithm(algorithm.into(), compressed)
        .and_then(|decompressor| decompressor.take(limit).read_to_end(&mut bytes));
    let failure = match result {
        Ok(_) if bytes.len() as u64 == limit => {
            Some("stopped, because there is too much data".into())
        }
        Ok(_) => None,
        Err(err) => Some(err.to_string()),
    };
    (bytes, failure)
}

pub fn encrypted_data(tag: u8, fields: &mut Fields<'_>) -> Result {
    if tag != 9 {
        let version = fields.version()?;
        let has_aead = match (tag, version) {
            (18, 1) => false,
            (18, 2) | (20, 1) => true,
            _ => return fields.rest("Unknown version data"),
        };
        if has_aead {
            let cipher = fields.byte("Cipher", names::with_id(names::cipher))?;
            fields.summarize_last(names::short(cipher, names::cipher));
            let aead = fields.byte("AEAD mode", names::with_id(names::aead))?;
            fields.summarize_last(names::short(aead, names::aead));
            fields.byte("Chunk size", |size| match size {
                0..=16 => names::size(64 << size),
                size => format!("invalid ({size})"),
            })?;
            if tag == 18 {
                fields.hex("Salt", 32)?;
            } else {
                let nonce_len = AeadAlgorithm::from(aead).iv_size().unwrap_or_default();
                fields.hex("IV", nonce_len)?;
            }
        }
    }
    fields.summarize(names::count(fields.remaining_len(), "byte"));
    fields.rest("Encrypted")
}

pub fn user_attribute(fields: &mut Fields<'_>) -> Result {
    while fields.remaining_len() > 0 {
        let subpacket = fields.subpacket()?;
        let is_image = subpacket.type_byte == 1;
        let label = if is_image {
            "Image"
        } else {
            "Unknown attribute"
        };
        let len = names::count(subpacket.body.len(), "byte");
        let long_length_size = subpacket.long_length_size();
        fields.summarize(format!("{} of {len}", label.to_lowercase()));
        fields.parse_part(label, subpacket.span, subpacket.body, |fields| {
            if is_image {
                image_header(fields)?;
            }
            fields.rest("Data")
        });
        if let Some(size) = long_length_size
            && let Some(node) = fields.nodes.last_mut()
        {
            node.aside = format!("length in {size} bytes").into();
        }
    }
    Ok(())
}

fn image_header(fields: &mut Fields<'_>) -> Result {
    // Unlike all other numbers in OpenPGP, this length is little-endian.
    let to_len = |number: u32| usize::from((number as u16).swap_bytes());
    let len = fields.number("Header length", 2, |len| names::count(to_len(len), "byte"))?;
    let version = fields.byte("Header version", |version| version.to_string())?;
    let mut rest_len = to_len(len).saturating_sub(3);
    if version == 1 {
        fields.byte("Format", names::with_id(names::image_format))?;
        rest_len = rest_len.saturating_sub(1);
    }
    fields.hex("Reserved", rest_len)
}
