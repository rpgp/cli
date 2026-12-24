//! Session keys, encrypted for a public key or with a password.

use crate::{
    data::nonce_len,
    error::{Error, Result},
    material, names,
    string_to_key::string_to_key,
    transcoder::{Len, Transcoder},
};

pub fn for_public_key(packet: &mut Transcoder<'_>) -> Result {
    let version = packet.number("version", 1)? as u8;
    match version {
        2 | 3 => packet.hex("keyId", Len::Octets(8))?,
        6 => packet.counted(1, |packet| {
            // An anonymous recipient has no octets.
            if !packet.has("recipient") {
                return Ok(());
            }
            packet.object("recipient", |recipient| {
                recipient.number("version", 1)?;
                recipient.hex("fingerprint", Len::Rest)
            })
        })?,
        _ => return Err(Error::Unsupported("the version is unknown")),
    }
    let algorithm = packet.code("algorithm", names::public_key_algorithm)?;
    let parts = material::encrypted_session_key(algorithm);
    packet.material("encryptedSessionKey", Len::Rest, parts, version)
}

pub fn for_password(packet: &mut Transcoder<'_>) -> Result {
    match packet.number("version", 1)? {
        4 => {
            packet.code("cipher", names::cipher)?;
            packet.object("s2k", |s2k| string_to_key(s2k).map(drop))?;
            return packet.octets("encryptedSessionKey", Len::Rest);
        }
        5 => {
            let aead = ciphersuite(packet)?;
            packet.object("s2k", |s2k| string_to_key(s2k).map(drop))?;
            packet.octets("iv", nonce_len(aead)?)?;
        }
        6 => packet.counted(1, |packet| {
            let aead = ciphersuite(packet)?;
            packet.counted(1, |packet| {
                packet.object("s2k", |s2k| string_to_key(s2k).map(drop))
            })?;
            packet.octets("iv", nonce_len(aead)?)
        })?,
        _ => return Err(Error::Unsupported("the version is unknown")),
    }
    packet.octets("encryptedSessionKey", Len::RestBefore(16))?;
    packet.octets("tag", Len::Octets(16))
}

fn ciphersuite(packet: &mut Transcoder<'_>) -> Result<u8> {
    packet.code("cipher", names::cipher)?;
    packet.code("aead", names::aead)
}
