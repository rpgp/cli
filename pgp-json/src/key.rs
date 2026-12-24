//! Keys and subkeys.

use md5::{Digest, Md5};
use serde_json::{Map, Value};
use sha1::Sha1;
use sha2::Sha256;

use crate::{
    data::nonce_len,
    error::{Error, Result},
    material, names,
    string_to_key::{GNUPG_EXTENSION, string_to_key},
    transcoder::{Len, Transcoder},
    value,
};

pub fn public(packet: &mut Transcoder<'_>) -> Result {
    public_part(packet, false)?;
    Ok(())
}

/// Converts the public members, and returns the version and the algorithm.
fn public_part(packet: &mut Transcoder<'_>, is_secret: bool) -> Result<(u8, u8)> {
    let version = packet.number("version", 1)? as u8;
    if !(2..=6).contains(&version) {
        return Err(Error::Unsupported("the version is unknown"));
    }
    packet.time("created")?;
    if version < 4 {
        packet.number("expiresAfterDays", 2)?;
    }
    let algorithm = packet.code("algorithm", names::public_key_algorithm)?;
    let parts = material::public_key(algorithm);
    if version > 4 {
        packet.counted(4, |packet| {
            packet.material("publicKey", Len::Rest, parts, version)
        })?;
    } else {
        let len = match packet.remaining() {
            Some(rest) if is_secret => Len::Octets(material::len(parts, rest)?),
            _ => Len::Rest,
        };
        packet.material("publicKey", len, parts, version)?;
    }
    Ok((version, algorithm))
}

pub fn secret(packet: &mut Transcoder<'_>) -> Result {
    let (version, algorithm) = public_part(packet, true)?;
    let mut usage = 0;
    let mut s2k = None;
    packet.object("protection", |protection| {
        usage = protection.code("usage", names::protection)?;
        if version == 5 || version == 6 && usage != 0 {
            protection.counted(1, |protection| {
                s2k = parameters(protection, version, usage)?;
                Ok(())
            })
        } else {
            s2k = parameters(protection, version, usage)?;
            Ok(())
        }
    })?;

    if usage != 0 {
        if version == 5 && s2k != Some(GNUPG_EXTENSION) {
            return packet.counted(4, |packet| packet.octets("encryptedSecretKey", Len::Rest));
        }
        return packet.octets("encryptedSecretKey", Len::Rest);
    }
    let parts = material::secret_key(algorithm);
    match version {
        6 => return packet.material("secretKey", Len::Rest, parts, version),
        5 => packet.counted(4, |packet| {
            packet.material("secretKey", Len::Rest, parts, version)
        })?,
        _ => packet.material("secretKey", Len::RestBefore(2), parts, version)?,
    }
    packet.octets("checksum", Len::Octets(2))
}

/// Converts what is needed to decrypt a secret key, and returns the S2K type.
fn parameters(protection: &mut Transcoder<'_>, version: u8, usage: u8) -> Result<Option<u8>> {
    let mut cipher = usage;
    let mut aead = None;
    let mut s2k = None;
    if version == 6 && usage == 255 {
        return Err(Error::Unsupported("version 6 has no usage 255"));
    }
    if usage >= 253 {
        cipher = protection.code("cipher", names::cipher)?;
        if usage == 253 {
            aead = Some(protection.code("aead", names::aead)?);
        }
        let mut specifier = |protection: &mut Transcoder<'_>| {
            protection.object("s2k", |specifier| {
                s2k = Some(string_to_key(specifier)?);
                Ok(())
            })
        };
        if version == 6 {
            protection.counted(1, specifier)?;
        } else {
            specifier(protection)?;
        }
    }
    if usage != 0 && s2k != Some(GNUPG_EXTENSION) {
        let len = match aead {
            Some(aead) if version != 5 => nonce_len(aead)?,
            _ => block_len(cipher)?,
        };
        protection.octets("iv", len)?;
    }
    Ok(s2k)
}

fn block_len(cipher: u8) -> Result<Len> {
    match cipher {
        1..=4 => Ok(Len::Octets(8)),
        7..=13 => Ok(Len::Octets(16)),
        _ => Err(Error::Unsupported("the size of the IV is unknown")),
    }
}

/// Returns the fingerprint and the key ID, if the members are enough to compute them.
pub fn identify(members: &Map<String, Value>) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut encoder = Transcoder::encoder(members);
    let (version, _) = public_part(&mut encoder, false).ok()?;
    if version < 4 {
        let material = members.get("publicKey")?;
        let modulus = value::octets_from_json(material.get("n")?)?;
        let exponent = value::octets_from_json(material.get("e")?)?;
        let key_id = modulus.get(modulus.len().checked_sub(8)?..)?.to_vec();
        let fingerprint = Md5::digest([modulus, exponent].concat());
        return Some((fingerprint.to_vec(), key_id));
    }
    let public = &encoder.into_octets()[..];
    let len = (public.len() as u32).to_be_bytes();
    let [_, _, short_len @ ..] = &len;
    let fingerprint = match version {
        4 => Sha1::digest([&[0x99][..], short_len, public].concat()).to_vec(),
        5 => Sha256::digest([&[0x9a][..], &len, public].concat()).to_vec(),
        _ => Sha256::digest([&[0x9b][..], &len, public].concat()).to_vec(),
    };
    let key_id = match version {
        4 => fingerprint.last_chunk::<8>(),
        _ => fingerprint.first_chunk(),
    };
    let key_id = key_id?.to_vec();
    Some((fingerprint, key_id))
}
