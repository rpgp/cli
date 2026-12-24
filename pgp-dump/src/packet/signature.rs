//! Signatures and their subpackets.

use std::ops::Range;

use super::key;
use crate::{
    fields::{Fields, Result, be_number},
    material, names,
    node::{Value, escape},
};

/// What the subpackets say about who signed, and when.
#[derive(Default)]
struct Origin {
    created: Option<u32>,
    key_id: Option<String>,
}

pub fn signature(fields: &mut Fields<'_>) -> Result {
    let version = fields.version()?;
    let mut origin = Origin::default();
    let algorithm = match version {
        2 | 3 => {
            fields.number("Hashed length", 1, |len| names::count(len as usize, "byte"))?;
            signature_type(fields)?;
            origin.created = Some(fields.number("Created", 4, names::time)?);
            origin.key_id = Some(fields.id("Issuer key ID", 8)?);
            let algorithm =
                fields.byte("Algorithm", names::with_id(names::public_key_algorithm))?;
            fields.byte("Hash", names::with_id(names::hash))?;
            algorithm
        }
        4..=6 => {
            signature_type(fields)?;
            let algorithm =
                fields.byte("Algorithm", names::with_id(names::public_key_algorithm))?;
            fields.byte("Hash", names::with_id(names::hash))?;
            let prefix_len = if version == 6 { 4 } else { 2 };
            fields.section("Hashed subpackets", prefix_len, |fields| {
                subpackets(fields, &mut origin)
            })?;
            // The signature does not cover these, so they only fill in a missing issuer.
            let mut unhashed = Origin::default();
            fields.section("Unhashed subpackets", prefix_len, |fields| {
                subpackets(fields, &mut unhashed)
            })?;
            origin.key_id = origin.key_id.or(unhashed.key_id);
            algorithm
        }
        _ => return fields.rest("Unknown version data"),
    };
    if let Some(key_id) = origin.key_id {
        fields.summarize(format!("by {key_id}"));
    }
    if let Some(created) = origin.created {
        fields.summarize(names::date(created));
    }
    fields.hex("Digest prefix", 2)?;
    if version == 6 {
        fields.prefixed_hex("Salt")?;
    }
    fields.material(material::signature(algorithm), version)
}

pub fn one_pass(fields: &mut Fields<'_>) -> Result {
    let version = fields.version()?;
    if version != 3 && version != 6 {
        return fields.rest("Unknown version data");
    }
    signature_type(fields)?;
    fields.byte("Hash", names::with_id(names::hash))?;
    fields.byte("Algorithm", names::with_id(names::public_key_algorithm))?;
    let key_id = if version == 3 {
        let key_id = fields.id("Issuer key ID", 8)?;
        fields.mark_repetition();
        key_id
    } else {
        fields.prefixed_hex("Salt")?;
        let fingerprint = fields.id("Issuer fingerprint", 32)?;
        key::key_id(version, &fingerprint)
            .unwrap_or_default()
            .into()
    };
    fields.summarize(format!("by {key_id}"));
    fields.byte("Is last", names::yes_or_no)?;
    Ok(())
}

fn signature_type(fields: &mut Fields<'_>) -> Result {
    let id = fields.byte("Type", |id| {
        let name = names::signature_type(id).unwrap_or("unknown");
        format!("{name} (0x{id:02x})")
    })?;
    fields.summarize_last(names::short(id, names::signature_type));
    Ok(())
}

fn subpackets(fields: &mut Fields<'_>, origin: &mut Origin) -> Result {
    while fields.remaining_len() > 0 {
        let subpacket = fields.subpacket()?;
        let is_critical = subpacket.type_byte & 0x80 != 0;
        let id = subpacket.type_byte & 0x7f;
        let label = names::subpacket_label(id).unwrap_or("Unknown subpacket");
        let long_length_size = subpacket.long_length_size();
        let body = subpacket.body;
        let bytes = fields.buffer.get(body.clone()).unwrap_or_default();
        origin.update(id, bytes);

        let mut aside = Vec::new();
        if is_critical {
            aside.push("critical".to_string());
        }
        if let Some(size) = long_length_size {
            aside.push(format!("length in {size} bytes"));
        }
        if matches!(label, "Unknown subpacket" | "Private subpacket") {
            aside.push(format!("type {id}"));
        }
        if id == 32 {
            fields.parse_part(label, subpacket.span, body, signature);
        } else {
            let value = subpacket_value(id, bytes, body.clone()).unwrap_or_else(|| {
                aside.push("malformed".into());
                Value::Hex(body)
            });
            fields.push(label, value, subpacket.span);
        }
        if let Some(node) = fields.nodes.last_mut() {
            node.aside = aside.join(", ").into();
        }
    }
    Ok(())
}

impl Origin {
    fn update(&mut self, id: u8, body: &[u8]) {
        match (id, body) {
            (2, body) if body.len() == 4 => self.created = Some(be_number(body)),
            (16, body) if self.key_id.is_none() => self.key_id = Some(hex::encode_upper(body)),
            (33, [version, fingerprint @ ..]) => {
                let fingerprint = hex::encode_upper(fingerprint);
                self.key_id = key::key_id(*version, &fingerprint).map(Into::into);
            }
            _ => {}
        }
    }
}

/// Describes the body of a subpacket, or returns `None` if it is malformed.
fn subpacket_value(id: u8, body: &[u8], range: Range<usize>) -> Option<Value> {
    let text = match (id, body) {
        (2, body) if body.len() == 4 => names::time(be_number(body)),
        (3 | 9, body) if body.len() == 4 => names::duration(be_number(body)),
        (4 | 7 | 25, [byte]) => names::yes_or_no(*byte).into(),
        (5, [level, amount]) => format!("level {level}, amount {amount}"),
        (6, [_, .., 0]) => return Some(Value::Quote(range.start..range.end - 1)),
        (6 | 24 | 26 | 28, _) => return Some(Value::Quote(range)),
        (11, ids) => names::list(ids, names::cipher),
        (12, [class, algorithm, fingerprint @ ..]) => {
            let algorithm = names::short(*algorithm, names::public_key_algorithm);
            let class = match class {
                0x80 => "".into(),
                0xc0 => ", sensitive".into(),
                class => format!(", unknown class 0x{class:02x}"),
            };
            format!("{} {algorithm}{class}", hex::encode_upper(fingerprint))
        }
        (16, body) if body.len() == 8 => hex::encode_upper(body),
        (20, body) => notation(body)?,
        (21, ids) => names::list(ids, names::hash),
        (22, ids) => names::list(ids, names::compression),
        (23, flags) => names::key_server_preferences(flags),
        (27, flags) => names::key_flags(flags),
        (29, [reason, text @ ..]) => {
            let reason = names::short(*reason, names::revocation_reason);
            format!("{reason} \"{}\"", escape(text, usize::MAX))
        }
        (30, flags) => names::features(flags),
        (31, [algorithm, hash, digest @ ..]) => {
            let algorithm = names::short(*algorithm, names::public_key_algorithm);
            let hash = names::short(*hash, names::hash);
            format!("{} {algorithm} with {hash}", hex::encode(digest))
        }
        (33 | 35, [version, fingerprint @ ..]) => {
            format!("v{version} {}", hex::encode_upper(fingerprint))
        }
        (34, ids) => names::list(ids, names::aead),
        (39, pairs) if pairs.len() % 2 == 0 => {
            let pairs = pairs.chunks(2).map(|pair| match pair {
                [cipher, aead] => names::cipher_with_aead(*cipher, *aead),
                _ => String::new(),
            });
            pairs.collect::<Vec<_>>().join(", ")
        }
        (2..=5 | 7 | 9 | 12 | 16 | 25 | 29 | 31 | 33 | 35 | 39, _) => return None,
        _ => return Some(Value::Hex(range)),
    };
    Some(Value::Text(text.into()))
}

fn notation(body: &[u8]) -> Option<String> {
    let (flags, rest) = body.split_at_checked(4)?;
    let (name_len, rest) = rest.split_at_checked(2)?;
    let (value_len, rest) = rest.split_at_checked(2)?;
    let (name, value) = rest.split_at_checked(be_number(name_len) as usize)?;
    if value.len() != be_number(value_len) as usize {
        return None;
    }
    let is_text = flags.first().is_some_and(|flags| flags & 0x80 != 0);
    let value = if is_text {
        format!("\"{}\"", escape(value, usize::MAX))
    } else {
        hex::encode(value)
    };
    Some(format!("{} = {value}", escape(name, usize::MAX)))
}
