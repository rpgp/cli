//! Packet headers.

use std::borrow::Cow;

use serde_json::{Map, Value};

use crate::{
    error::{Error, Result},
    value::{number, number_octets},
};

/// The longest packet whose length takes two octets.
const MAX_TWO_OCTETS: usize = 8383;

/// A packet with a decoded header.
pub struct Frame<'a> {
    pub id: u8,
    /// How the header differs from the default.
    pub header: Map<String, Value>,
    pub body: Cow<'a, [u8]>,
}

impl<'a> Frame<'a> {
    /// Takes a packet from the start of the input. If this fails, the input stays the same.
    pub fn decode(input: &mut &'a [u8]) -> Result<Self> {
        let mut rest = *input;
        let tag = number(take(&mut rest, 1)?) as u8;
        let frame = match tag {
            0..0x80 => return Err(Error::Unsupported("this is not a packet")),
            0x80..0xc0 => Self::decode_legacy(tag, &mut rest)?,
            _ => Self::decode_openpgp(tag, &mut rest)?,
        };
        *input = rest;
        Ok(frame)
    }

    fn decode_legacy(tag: u8, rest: &mut &'a [u8]) -> Result<Self> {
        let size = match tag & 3 {
            3 => 0,
            exponent => 1 << exponent,
        };
        let len = match size {
            0 => rest.len(),
            _ => number(take(rest, size)?) as usize,
        };
        let body = take(rest, len)?;
        let mut header = Map::from_iter([("format".into(), "legacy".into())]);
        if size != default_legacy_size(len) {
            header.insert("lengthSize".into(), size.into());
        }
        Ok(Self {
            id: tag >> 2 & 15,
            header,
            body: body.into(),
        })
    }

    fn decode_openpgp(tag: u8, rest: &mut &'a [u8]) -> Result<Self> {
        let mut body = Cow::Borrowed(&[][..]);
        let mut partial_lengths = Vec::new();
        while let Some(exponent @ 224..=254) = rest.first() {
            let len = 1 << (exponent & 31);
            take(rest, 1)?;
            body.to_mut().extend(take(rest, len)?);
            partial_lengths.push(Value::from(len));
        }
        let (len, size) = read_length(rest)?;
        let last = take(rest, len)?;
        if partial_lengths.is_empty() {
            body = last.into();
        } else {
            body.to_mut().extend(last);
        }

        let mut header = Map::new();
        if size != default_size(len, MAX_TWO_OCTETS) {
            header.insert("lengthSize".into(), size.into());
        }
        if !partial_lengths.is_empty() {
            header.insert("partialBodyLengths".into(), partial_lengths.into());
        }
        Ok(Self {
            id: tag & 63,
            header,
            body,
        })
    }

    /// Returns the octets of the packet. Only the last packet can have an indeterminate length.
    pub fn encode(&self, is_last: bool) -> Result<Vec<u8>> {
        let mut names = self.header.keys();
        if let Some(name) = names.find(|name| {
            !matches!(
                name.as_str(),
                "format" | "lengthSize" | "partialBodyLengths"
            )
        }) {
            return Err(Error::UnknownMember(name.clone()));
        }
        let size = length_size(&self.header)?;
        match self.header.get("format") {
            Some(format) if format == "legacy" => self.encode_legacy(size, is_last),
            Some(_) => Err(Error::InvalidValue("format")),
            None => self.encode_openpgp(size),
        }
    }

    fn encode_legacy(&self, size: Option<usize>, is_last: bool) -> Result<Vec<u8>> {
        if self.id > 15 {
            return Err(Error::InvalidValue("type"));
        }
        if self.header.contains_key("partialBodyLengths") {
            return Err(Error::InvalidValue("partialBodyLengths"));
        }
        let len = self.body.len();
        let size = size.unwrap_or_else(|| default_legacy_size(len));
        let (length_type, length) = match size {
            0 if !is_last => return Err(Error::NotLast),
            0 => (3, Some(Vec::new())),
            1 => (0, number_octets(len, 1)),
            2 => (1, number_octets(len, 2)),
            4 => (2, number_octets(len, 4)),
            _ => return Err(Error::InvalidValue("lengthSize")),
        };
        let length = length.ok_or(Error::InvalidValue("lengthSize"))?;
        let tag = 0x80 | self.id << 2 | length_type;
        Ok([&[tag], &length[..], &self.body].concat())
    }

    fn encode_openpgp(&self, size: Option<usize>) -> Result<Vec<u8>> {
        if self.id > 63 {
            return Err(Error::InvalidValue("type"));
        }
        let mut octets = vec![0xc0 | self.id];
        let mut rest = &self.body[..];
        let partial_lengths = match self.header.get("partialBodyLengths") {
            Some(partial_lengths) => partial_lengths
                .as_array()
                .ok_or(Error::InvalidValue("partialBodyLengths"))?,
            None => &Vec::new(),
        };
        for length in partial_lengths {
            let len = length.as_u64().filter(|len| len.is_power_of_two());
            let exponent = len.map(u64::ilog2).filter(|exponent| *exponent < 31);
            let exponent = exponent.ok_or(Error::InvalidValue("partialBodyLengths"))?;
            octets.push(224 | exponent as u8);
            octets.extend(
                take(&mut rest, 1 << exponent)
                    .map_err(|_| Error::InvalidValue("partialBodyLengths"))?,
            );
        }
        let size = size.unwrap_or_else(|| default_size(rest.len(), MAX_TWO_OCTETS));
        let length = length_octets(rest.len(), size, MAX_TWO_OCTETS);
        octets.extend(length.ok_or(Error::InvalidValue("lengthSize"))?);
        octets.extend(rest);
        Ok(octets)
    }
}

fn default_legacy_size(len: usize) -> usize {
    match len {
        0..0x100 => 1,
        0x100..0x1_0000 => 2,
        _ => 4,
    }
}

/// Returns the `lengthSize` of a packet or a subpacket.
pub fn length_size(object: &Map<String, Value>) -> Result<Option<usize>> {
    let Some(size) = object.get("lengthSize") else {
        return Ok(None);
    };
    let size = size.as_u64().and_then(|size| size.try_into().ok());
    size.map(Some).ok_or(Error::InvalidValue("lengthSize"))
}

/// Returns how many octets a length takes if there is no `lengthSize`.
pub fn default_size(len: usize, max_two_octets: usize) -> usize {
    match len {
        0..192 => 1,
        _ if len <= max_two_octets => 2,
        _ => 5,
    }
}

/// Reads a length, and returns it with the number of octets it takes.
pub fn read_length(input: &mut &[u8]) -> Result<(usize, usize)> {
    let first = number(take(input, 1)?);
    let (len, size) = match first {
        0..192 => (first, 1),
        192..255 => (((first - 192) << 8) + number(take(input, 1)?) + 192, 2),
        _ => (number(take(input, 4)?), 5),
    };
    Ok((len as usize, size))
}

/// Writes a length, or returns `None` if it cannot take this number of octets.
pub fn length_octets(len: usize, size: usize, max_two_octets: usize) -> Option<Vec<u8>> {
    match size {
        1 if len < 192 => number_octets(len, 1),
        2 if (192..=max_two_octets).contains(&len) => number_octets(len - 192 + (192 << 8), 2),
        5 => Some([vec![255], number_octets(len, 4)?].concat()),
        _ => None,
    }
}

/// Takes octets from the start of the input.
fn take<'a>(input: &mut &'a [u8], len: usize) -> Result<&'a [u8]> {
    let (octets, rest) = input.split_at_checked(len).ok_or(Error::CutOff)?;
    *input = rest;
    Ok(octets)
}
