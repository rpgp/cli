//! Signatures and one-pass signatures.

use crate::{
    error::{Error, Result},
    material, names,
    subpacket::subpackets,
    transcoder::{Len, Transcoder},
};

pub fn signature(packet: &mut Transcoder<'_>) -> Result {
    let version = packet.number("version", 1)? as u8;
    let algorithm = match version {
        2 | 3 => {
            // The number of hashed octets.
            packet.constant(&[5])?;
            packet.code("signatureType", names::signature_type)?;
            packet.time("created")?;
            packet.hex("keyId", Len::Octets(8))?;
            let algorithm = packet.code("algorithm", names::public_key_algorithm)?;
            packet.code("hash", names::hash)?;
            algorithm
        }
        4..=6 => {
            packet.code("signatureType", names::signature_type)?;
            let algorithm = packet.code("algorithm", names::public_key_algorithm)?;
            packet.code("hash", names::hash)?;
            let count_len = if version == 6 { 4 } else { 2 };
            packet.counted(count_len, |packet| subpackets(packet, "hashedSubpackets"))?;
            packet.counted(count_len, |packet| subpackets(packet, "unhashedSubpackets"))?;
            algorithm
        }
        _ => return Err(Error::Unsupported("the version is unknown")),
    };
    packet.octets("digestPrefix", Len::Octets(2))?;
    if version == 6 {
        packet.counted(1, |packet| packet.octets("salt", Len::Rest))?;
    }
    let parts = material::signature(algorithm);
    packet.material("signature", Len::Rest, parts, version)
}

pub fn one_pass(packet: &mut Transcoder<'_>) -> Result {
    let version = packet.number("version", 1)?;
    packet.code("signatureType", names::signature_type)?;
    packet.code("hash", names::hash)?;
    packet.code("algorithm", names::public_key_algorithm)?;
    match version {
        3 => packet.hex("keyId", Len::Octets(8))?,
        6 => {
            packet.counted(1, |packet| packet.octets("salt", Len::Rest))?;
            packet.hex("fingerprint", Len::Octets(32))?;
        }
        _ => return Err(Error::Unsupported("the version is unknown")),
    }
    packet.boolean("last")
}
