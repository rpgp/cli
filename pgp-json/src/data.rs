//! User IDs, literal data, and data that is compressed or encrypted.

use crate::{
    error::{Error, Result},
    names,
    subpacket::attributes,
    transcoder::{Len, Transcoder},
};

pub fn user_id(packet: &mut Transcoder<'_>) -> Result {
    packet.text("userId", Len::Rest)
}

pub fn user_attribute(packet: &mut Transcoder<'_>) -> Result {
    attributes(packet, "subpackets")
}

pub fn literal(packet: &mut Transcoder<'_>) -> Result {
    packet.code("format", names::literal_format)?;
    packet.counted(1, |packet| packet.text("fileName", Len::Rest))?;
    packet.time("date")?;
    packet.text_or_data()
}

pub fn compressed(packet: &mut Transcoder<'_>) -> Result {
    packet.code("algorithm", names::compression)?;
    packet.octets("data", Len::Rest)
}

/// Converts a packet with integrity protection.
pub fn protected(packet: &mut Transcoder<'_>) -> Result {
    match packet.number("version", 1)? {
        1 => {}
        2 => {
            chunked_cipher(packet)?;
            packet.octets("salt", Len::Octets(32))?;
        }
        _ => return Err(Error::Unsupported("the version is unknown")),
    }
    packet.octets("data", Len::Rest)
}

/// Converts an OCB Encrypted Data packet of LibrePGP.
pub fn ocb_encrypted(packet: &mut Transcoder<'_>) -> Result {
    if packet.number("version", 1)? != 1 {
        return Err(Error::Unsupported("the version is unknown"));
    }
    let aead = chunked_cipher(packet)?;
    packet.octets("iv", nonce_len(aead)?)?;
    packet.octets("data", Len::Rest)
}

/// Returns the AEAD algorithm.
fn chunked_cipher(packet: &mut Transcoder<'_>) -> Result<u8> {
    packet.code("cipher", names::cipher)?;
    let aead = packet.code("aead", names::aead)?;
    packet.scaled("chunkSize", |size| (size <= 16).then(|| 64 << size))?;
    Ok(aead)
}

pub fn nonce_len(aead: u8) -> Result<Len> {
    match aead {
        1 => Ok(Len::Octets(16)),
        2 => Ok(Len::Octets(15)),
        3 => Ok(Len::Octets(12)),
        _ => Err(Error::Unsupported("the AEAD algorithm is unknown")),
    }
}
