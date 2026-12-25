//! Packet headers.

use std::borrow::Cow;

use crate::{
    error::{Error, Result},
    value::{number, number_octets},
};

/// The longest packet whose length takes two octets.
const MAX_TWO_OCTETS: usize = 8383;

/// A packet without its header.
pub struct Frame<'a> {
    pub id: u8,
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
        let len = match tag & 3 {
            3 => rest.len(),
            exponent => number(take(rest, 1 << exponent)?) as usize,
        };
        let body = take(rest, len)?.into();
        Ok(Self {
            id: tag >> 2 & 15,
            body,
        })
    }

    fn decode_openpgp(tag: u8, rest: &mut &'a [u8]) -> Result<Self> {
        let mut body = Cow::Borrowed(&[][..]);
        while let Some(exponent @ 224..=254) = rest.first() {
            let len = 1 << (exponent & 31);
            take(rest, 1)?;
            body.to_mut().extend(take(rest, len)?);
        }
        let (len, _) = read_length(rest)?;
        let last = take(rest, len)?;
        if body.is_empty() {
            body = last.into();
        } else {
            body.to_mut().extend(last);
        }

        Ok(Self { id: tag & 63, body })
    }

    /// Returns the octets of the packet, with the shortest header in the OpenPGP format.
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.id > 63 {
            return Err(Error::InvalidValue("type"));
        }
        let len = self.body.len();
        let length = length_octets(len, default_size(len, MAX_TWO_OCTETS), MAX_TWO_OCTETS);
        let length = length.ok_or(Error::Unsupported("the body is longer than 4 GiB"))?;
        Ok([&[0xc0 | self.id], &length[..], &self.body].concat())
    }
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
