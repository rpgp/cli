//! Keys and subkeys.

use pgp::{
    crypto::{aead::AeadAlgorithm, hash::HashAlgorithm, sym::SymmetricKeyAlgorithm},
    packet::PacketHeader,
};

use super::push_password_warning;
use crate::{
    decrypt::secret_key,
    fields::{Fields, Result},
    material, names,
    node::{Node, Value},
};

struct PublicPart {
    version: u8,
    algorithm: u8,
    fingerprint: Option<String>,
}

pub fn public(fields: &mut Fields<'_>) -> Result {
    let key = public_part(fields, true)?;
    if let Some(fingerprint) = key.fingerprint {
        fields.summarize(fingerprint);
    }
    Ok(())
}

pub fn secret(
    header: PacketHeader,
    body: &[u8],
    password: Option<&str>,
    fields: &mut Fields<'_>,
) -> Result {
    let PublicPart {
        version,
        algorithm,
        fingerprint,
    } = public_part(fields, false)?;
    if fields.remaining_len() > 0 {
        fields.summarize(match fields.peek() {
            [0, ..] => "not encrypted",
            [253..=255, _, 101, ..] => "without secret",
            _ => "encrypted",
        });
    }
    if let Some(fingerprint) = fingerprint {
        fields.summarize(fingerprint);
    }
    let protection = fields.byte("Protection", |usage| match usage {
        0 => "unprotected (0)".into(),
        253 => "AEAD (253)".into(),
        254 => "CFB (254)".into(),
        255 => "MalleableCFB (255)".into(),
        cipher => {
            let cipher = names::with_id(names::cipher)(cipher);
            format!("LegacyCFB with {cipher}")
        }
    })?;
    if protection == 0 {
        fields.mark_repetition();
    }
    if version == 5 || version == 6 && protection != 0 {
        fields.number("Parameters length", 1, |len| {
            names::count(len as usize, "byte")
        })?;
    }

    let mut cipher = protection;
    let mut nonce_len = None;
    let mut s2k = None;
    if protection >= 253 {
        cipher = fields.byte("Cipher", names::with_id(names::cipher))?;
        if protection == 253 {
            let aead = fields.byte("AEAD mode", names::with_id(names::aead))?;
            if version != 5 {
                nonce_len = AeadAlgorithm::from(aead).nonce_size();
            }
        }
        if version == 6 && protection != 255 {
            fields.number("S2K length", 1, |len| names::count(len as usize, "byte"))?;
        }
        s2k = Some(string_to_key(fields)?);
    }
    if s2k == Some(101) {
        return fields.rest("Data");
    }
    if protection != 0 {
        let block_size = SymmetricKeyAlgorithm::from(cipher).block_size();
        fields.hex("IV", nonce_len.unwrap_or(block_size))?;
    }
    if version == 5 {
        fields.number("Secret length", 4, |len| names::count(len as usize, "byte"))?;
    }
    if protection != 0 {
        fields.rest("Encrypted secret key")?;
        match password.map(|password| secret_key(header, body, password)) {
            Some(Ok(bytes)) => fields.nodes.push(decrypted_node(bytes, algorithm, version)),
            Some(Err(err)) => push_password_warning(&err, fields),
            None => {}
        }
        return Ok(());
    }
    fields.material(material::secret_key(algorithm), version)?;
    if version < 6 {
        fields.hex("Checksum", 2)?;
    }
    Ok(())
}

fn decrypted_node(bytes: Vec<u8>, algorithm: u8, version: u8) -> Node {
    let mut node = Node::new_derived("Decrypted", names::count(bytes.len(), "byte"));
    let (_, children) = Fields::parse(&bytes, 0..bytes.len(), |fields| {
        fields.material(material::secret_key(algorithm), version)
    });
    node.children = children;
    node.buffer = Some(bytes);
    node
}

/// Reads the fields that public and secret keys share.
fn public_part(fields: &mut Fields<'_>, is_public: bool) -> Result<PublicPart> {
    let start = fields.position();
    let version = fields.version()?;
    if !(2..=6).contains(&version) {
        fields.rest("Unknown version data")?;
        return Ok(PublicPart {
            version,
            algorithm: 0,
            fingerprint: None,
        });
    }
    fields.number("Created", 4, names::time)?;
    if version <= 3 {
        fields.number("Expires after", 2, |days| match days {
            0 => "never".into(),
            days => names::count(days as usize, "day"),
        })?;
    }
    let algorithm = fields.byte("Algorithm", names::with_id(names::public_key_algorithm))?;
    fields.mark_repetition();
    let mut material_len = None;
    if version >= 5 {
        let len = fields.number("Material length", 4, |len| {
            names::count(len as usize, "byte")
        })?;
        material_len = Some(len as usize);
    }

    let first_part = fields.nodes.len();
    let parts = material::public_key(algorithm);
    match material_len {
        Some(len) if parts.is_none() => {
            fields.hex("Unknown algorithm data", len)?;
        }
        _ => fields.material(parts, version)?,
    }
    let name = names::short(algorithm, names::public_key_algorithm);
    let size = match fields.nodes.get(first_part).map(|node| &node.value) {
        Some(Value::Mpi { bits, .. }) => format!(" {bits}"),
        Some(Value::Text(curve)) => format!(" {curve}"),
        _ => String::new(),
    };
    fields.summarize(name + &size);

    // Without a length, the end of an unknown public key is only known if nothing follows it.
    let has_known_end = is_public || parts.is_some() || material_len.is_some();
    let fingerprint = if has_known_end {
        identify(fields, version, start)
    } else {
        None
    };
    Ok(PublicPart {
        version,
        algorithm,
        fingerprint,
    })
}

/// Derives the fingerprint and key ID from the bytes since `start`.
fn identify(fields: &mut Fields<'_>, version: u8, start: usize) -> Option<String> {
    let body = fields.since(start);
    let len = body.len() as u32;
    let long_len = len.to_be_bytes();
    let short_len = (len as u16).to_be_bytes();
    let (hash, input) = match version {
        2 | 3 => (HashAlgorithm::Md5, mpi_digits(fields)),
        4 => (
            HashAlgorithm::Sha1,
            [&[0x99][..], &short_len, body].concat(),
        ),
        5 => (
            HashAlgorithm::Sha256,
            [&[0x9a][..], &long_len, body].concat(),
        ),
        _ => (
            HashAlgorithm::Sha256,
            [&[0x9b][..], &long_len, body].concat(),
        ),
    };
    let fingerprint = hex::encode_upper(hash.digest(&input).ok()?);
    let key_id = match version {
        2 | 3 => modulus_key_id(fields),
        version => key_id(version, &fingerprint).map(Into::into),
    };
    fields.push_derived("Fingerprint", fingerprint.clone());
    fields.mark_repetition();
    if let Some(key_id) = key_id {
        fields.push_derived("Key ID", key_id);
        fields.mark_repetition();
    }
    Some(fingerprint)
}

/// Returns the part of a fingerprint that is the key ID.
pub fn key_id(version: u8, fingerprint: &str) -> Option<&str> {
    match version {
        4 => fingerprint.get(fingerprint.len().checked_sub(16)?..),
        _ => fingerprint.get(..16),
    }
}

fn mpi_digits(fields: &Fields<'_>) -> Vec<u8> {
    let digits = fields.nodes.iter().filter_map(|node| match &node.value {
        Value::Mpi { digits, .. } => fields.buffer.get(digits.clone()),
        _ => None,
    });
    digits.collect::<Vec<_>>().concat()
}

fn modulus_key_id(fields: &Fields<'_>) -> Option<String> {
    let modulus = fields.nodes.iter().find_map(|node| match &node.value {
        Value::Mpi { digits, .. } => fields.buffer.get(digits.clone()),
        _ => None,
    })?;
    let low = modulus.get(modulus.len().checked_sub(8)?..)?;
    Some(hex::encode_upper(low))
}

/// Reads how a key is derived from a password, and returns the type of the derivation.
pub fn string_to_key(fields: &mut Fields<'_>) -> Result<u8> {
    let id = fields.byte("S2K", names::with_id(names::s2k))?;
    match id {
        0 | 1 | 3 => {
            fields.byte("S2K hash", names::with_id(names::hash))?;
            if id != 0 {
                fields.hex("S2K salt", 8)?;
            }
            if id == 3 {
                fields.byte("S2K hashed bytes", |count| {
                    let bytes = (16 + u32::from(count & 15)) << ((count >> 4) + 6);
                    bytes.to_string()
                })?;
            }
        }
        4 => {
            fields.hex("S2K salt", 16)?;
            fields.byte("S2K passes", |passes| passes.to_string())?;
            fields.byte("S2K parallelism", |lanes| lanes.to_string())?;
            fields.byte("S2K memory", |exponent| format!("2^{exponent} KiB"))?;
        }
        101 => {
            fields.byte("S2K hash", names::with_id(names::hash))?;
            fields.hex("S2K magic", 3)?;
            let mode = fields.byte("S2K mode", |mode| match mode {
                1 => "secret key is missing".into(),
                2 => "secret key is on a card".into(),
                mode => format!("unknown ({mode})"),
            })?;
            if mode == 2 {
                fields.prefixed_hex("Card serial number")?;
            }
        }
        _ => {}
    }
    Ok(id)
}
