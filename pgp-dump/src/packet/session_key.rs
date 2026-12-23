//! Encrypted session keys.

use pgp::crypto::aead::AeadAlgorithm;

use super::key::{key_id, string_to_key};
use crate::{
    fields::{Fields, Result},
    material, names,
};

const AEAD_TAG_LEN: usize = 16;

pub fn for_public_key(fields: &mut Fields<'_>) -> Result {
    let version = fields.version()?;
    match version {
        2 | 3 => {
            let recipient = fields.id("Recipient", 8)?;
            fields.mark_repetition();
            let is_anonymous = recipient.bytes().all(|digit| digit == b'0');
            summarize_recipient(fields, (!is_anonymous).then_some(&recipient));
        }
        6 => {
            let mut recipient = None;
            fields.section("Recipient", 1, |fields| {
                let version = fields.byte("Key version", |version| version.to_string())?;
                let fingerprint = fields.id("Fingerprint", fields.remaining_len())?;
                recipient = key_id(version, &fingerprint).map(String::from);
                Ok(())
            })?;
            summarize_recipient(fields, recipient.as_ref());
        }
        _ => return fields.rest("Unknown version data"),
    }
    let algorithm = fields.byte("Algorithm", names::with_id(names::public_key_algorithm))?;
    fields.summarize_last(names::short(algorithm, names::public_key_algorithm));
    fields.material(material::encrypted_session_key(algorithm), version)
}

fn summarize_recipient(fields: &mut Fields<'_>, key_id: Option<&String>) {
    match key_id {
        Some(key_id) => fields.summarize(format!("for {key_id}")),
        None => fields.summarize("for an anonymous recipient"),
    }
}

pub fn for_password(fields: &mut Fields<'_>) -> Result {
    let version = fields.version()?;
    if version == 6 {
        fields.number("Parameters length", 1, |len| {
            names::count(len as usize, "byte")
        })?;
    }
    match version {
        4 => {
            let cipher = fields.byte("Cipher", names::with_id(names::cipher))?;
            fields.summarize_last(names::short(cipher, names::cipher));
            string_to_key(fields)?;
            fields.rest("Encrypted session key")
        }
        5 | 6 => {
            let cipher = fields.byte("Cipher", names::with_id(names::cipher))?;
            fields.summarize_last(names::short(cipher, names::cipher));
            let aead = fields.byte("AEAD mode", names::with_id(names::aead))?;
            fields.summarize_last(names::short(aead, names::aead));
            if version == 6 {
                fields.number("S2K length", 1, |len| names::count(len as usize, "byte"))?;
            }
            string_to_key(fields)?;
            let nonce_len = AeadAlgorithm::from(aead).nonce_size().unwrap_or_default();
            fields.hex("Nonce", nonce_len)?;
            let key_len = fields.remaining_len().saturating_sub(AEAD_TAG_LEN);
            fields.hex("Encrypted session key", key_len)?;
            fields.hex("Authentication tag", AEAD_TAG_LEN)
        }
        _ => fields.rest("Unknown version data"),
    }
}
