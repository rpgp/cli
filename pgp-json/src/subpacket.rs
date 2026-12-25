//! The subpackets of signatures and user attributes.

use serde_json::{Map, Value};

use crate::{
    error::{Error, Result},
    header::{default_size, length_octets, read_length},
    names::{self, Table},
    signature::signature,
    transcoder::{self, Len, Transcoder},
    value,
};

type Layout = fn(u8, &mut Transcoder<'_>) -> Result;

const SIGNATURE: Family = Family {
    critical_bit: 0x80,
    common: &["type", "critical", "lengthSize", "computed"],
    table: names::subpacket,
    layout: signature_members,
};

const ATTRIBUTE: Family = Family {
    critical_bit: 0,
    common: &["type", "lengthSize", "computed"],
    table: names::attribute,
    layout: attribute_members,
};

/// The longest subpacket whose length takes two octets.
const MAX_TWO_OCTETS: usize = 16319;

/// The subpackets of either signatures or user attributes.
struct Family {
    /// The mask of the critical bit in the type octet.
    critical_bit: u8,
    /// The members of every subpacket.
    common: &'static [&'static str],
    table: Table,
    layout: Layout,
}

pub fn subpackets(packet: &mut Transcoder<'_>, name: &'static str) -> Result {
    list(packet, name, &SIGNATURE)
}

pub fn attributes(packet: &mut Transcoder<'_>, name: &'static str) -> Result {
    list(packet, name, &ATTRIBUTE)
}

fn list(packet: &mut Transcoder<'_>, name: &'static str, family: &Family) -> Result {
    packet.list(
        name,
        |input, depth| decode(input, depth, family),
        |object| encode(object, family),
    )
}

fn decode(input: &mut &[u8], depth: usize, family: &Family) -> Result<Map<String, Value>> {
    let (len, size) = read_length(input)?;
    let (octets, rest) = input.split_at_checked(len).ok_or(Error::CutOff)?;
    let (type_octet, body) = octets
        .split_first()
        .ok_or(Error::Unsupported("a subpacket is empty"))?;
    *input = rest;

    let id = type_octet & !family.critical_bit;
    let mut object = Map::new();
    object.insert("type".into(), value::code_to_json(id, family.table));
    if type_octet != &id {
        object.insert("critical".into(), true.into());
    }
    if size != default_size(len, MAX_TWO_OCTETS) {
        object.insert("lengthSize".into(), size.into());
    }
    let (members, _) = transcoder::decode(body, depth, |subpacket| (family.layout)(id, subpacket));
    object.extend(members);
    Ok(object)
}

fn encode(object: &Map<String, Value>, family: &Family) -> Result<Vec<u8>> {
    let id = object.get("type").ok_or(Error::Missing("type"))?;
    let id = value::code_from_json(id).filter(|id| id & family.critical_bit == 0);
    let id = id.ok_or(Error::InvalidValue("type"))?;
    let critical = object.get("critical").map_or(Some(false), Value::as_bool);
    let critical = critical.ok_or(Error::InvalidValue("critical"))?;
    let body = transcoder::encode(object, family.common, |subpacket| {
        (family.layout)(id, subpacket)
    })?;

    let len = body.len() + 1;
    let size = length_size(object)?.unwrap_or_else(|| default_size(len, MAX_TWO_OCTETS));
    let length = length_octets(len, size, MAX_TWO_OCTETS);
    let mut octets = length.ok_or(Error::InvalidValue("lengthSize"))?;
    octets.push(id | u8::from(critical) << 7);
    octets.extend(body);
    Ok(octets)
}

fn signature_members(id: u8, subpacket: &mut Transcoder<'_>) -> Result {
    match id {
        2 => subpacket.time("time"),
        3 | 9 => subpacket.number("seconds", 4).map(drop),
        4 => subpacket.boolean("exportable"),
        5 => {
            subpacket.number("level", 1)?;
            subpacket.number("amount", 1)?;
            Ok(())
        }
        6 => {
            subpacket.text("text", Len::RestBefore(1))?;
            subpacket.constant(&[0])
        }
        7 => subpacket.boolean("revocable"),
        11 => subpacket.codes("ciphers", names::cipher),
        12 => {
            subpacket.boolean_as("sensitive", [0x80, 0xc0])?;
            subpacket.code("algorithm", names::public_key_algorithm)?;
            subpacket.hex("fingerprint", Len::Rest)
        }
        16 => subpacket.hex("keyId", Len::Octets(8)),
        20 => {
            subpacket.flags("flags", Len::Octets(4), names::NOTATION_FLAGS)?;
            subpacket.counted_pair(
                2,
                |subpacket| subpacket.text("notationName", Len::Rest),
                Transcoder::text_or_data,
            )
        }
        21 => subpacket.codes("hashes", names::hash),
        22 => subpacket.codes("compressions", names::compression),
        23 => subpacket.flags("flags", Len::Rest, names::KEY_SERVER_PREFERENCES),
        24 | 26 | 28 => subpacket.text("text", Len::Rest),
        25 => subpacket.boolean("primary"),
        27 => subpacket.flags("flags", Len::Rest, names::KEY_FLAGS),
        29 => {
            subpacket.code("reason", names::revocation_reason)?;
            subpacket.text("text", Len::Rest)
        }
        30 => subpacket.flags("flags", Len::Rest, names::FEATURES),
        31 => {
            subpacket.code("algorithm", names::public_key_algorithm)?;
            subpacket.code("hash", names::hash)?;
            subpacket.octets("digest", Len::Rest)
        }
        32 => subpacket.object("signature", signature),
        33 | 35 => {
            subpacket.number("version", 1)?;
            subpacket.hex("fingerprint", Len::Rest)
        }
        39 => subpacket.list("ciphersuites", decode_ciphersuite, |suite| {
            transcoder::encode_members(suite, &[], ciphersuite)
        }),
        _ => Err(Error::NoMembers),
    }
}

fn ciphersuite(suite: &mut Transcoder<'_>) -> Result {
    suite.code("cipher", names::cipher)?;
    suite.code("aead", names::aead)?;
    Ok(())
}

fn decode_ciphersuite(input: &mut &[u8], depth: usize) -> Result<Map<String, Value>> {
    let (suite, rest) = input.split_at_checked(2).ok_or(Error::CutOff)?;
    *input = rest;
    transcoder::decode_members(suite, depth, ciphersuite)
}

fn attribute_members(id: u8, subpacket: &mut Transcoder<'_>) -> Result {
    if id != 1 {
        return Err(Error::NoMembers);
    }
    // The image header starts with its little-endian length and its version.
    subpacket.constant(&[16, 0, 1])?;
    subpacket.code("format", names::image_format)?;
    subpacket.constant(&[0; 12])?;
    subpacket.octets("data", Len::Rest)
}

/// Returns the `lengthSize` of a subpacket.
fn length_size(object: &Map<String, Value>) -> Result<Option<usize>> {
    let Some(size) = object.get("lengthSize") else {
        return Ok(None);
    };
    let size = size.as_u64().and_then(|size| size.try_into().ok());
    size.map(Some).ok_or(Error::InvalidValue("lengthSize"))
}
