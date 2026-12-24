//! Converts an object member by member, from octets to JSON or back.

use serde_json::{Map, Value};

use crate::{
    error::{Error, Result},
    names::Table,
    value,
};

/// Signatures can contain signatures, so nesting needs a limit.
const MAX_DEPTH: usize = 16;

/// How many octets a member takes.
#[derive(Clone, Copy)]
pub enum Len {
    Octets(usize),
    Rest,
    /// Everything except the octets at the end.
    RestBefore(usize),
}

use Len::*;

/// Visits the members of an object in the order of their octets.
///
/// A layout is a function calling these methods. It describes both directions, so they cannot
/// differ.
pub struct Transcoder<'a> {
    /// The object to encode, or `None` when decoding.
    source: Option<&'a Map<String, Value>>,
    /// The members already encoded.
    used: Vec<&'static str>,
    output: Vec<u8>,
    input: &'a [u8],
    members: Map<String, Value>,
    depth: usize,
}

/// Decodes octets into members, or into a `body` if the members cannot represent them.
pub fn decode(
    octets: &[u8],
    depth: usize,
    layout: impl Fn(&mut Transcoder<'_>) -> Result,
) -> (Map<String, Value>, Option<Error>) {
    match decode_members(octets, depth, layout) {
        Ok(members) => (members, None),
        Err(err) => {
            let body = value::octets_to_json(octets);
            (Map::from_iter([("body".into(), body)]), Some(err))
        }
    }
}

/// Decodes octets into members, or fails if they give other octets.
pub fn decode_members(
    octets: &[u8],
    depth: usize,
    layout: impl Fn(&mut Transcoder<'_>) -> Result,
) -> Result<Map<String, Value>> {
    let mut decoder = Transcoder {
        source: None,
        used: Vec::new(),
        output: Vec::new(),
        input: octets,
        members: Map::new(),
        depth,
    };
    layout(&mut decoder)?;
    decoder.expect_end()?;
    let members = decoder.members;
    if encode_members(&members, &[], layout)? != octets {
        return Err(Error::Inexact);
    }
    Ok(members)
}

/// Encodes the members or the `body` of an object. The caller handles the `common` members.
pub fn encode(
    object: &Map<String, Value>,
    common: &[&'static str],
    layout: impl FnOnce(&mut Transcoder<'_>) -> Result,
) -> Result<Vec<u8>> {
    if object.contains_key("body") {
        return encode_members(object, common, |object| object.octets("body", Rest));
    }
    encode_members(object, common, layout)
}

/// Encodes the members of an object without a `body`.
pub fn encode_members(
    object: &Map<String, Value>,
    common: &[&'static str],
    layout: impl FnOnce(&mut Transcoder<'_>) -> Result,
) -> Result<Vec<u8>> {
    if object.contains_key("omitted") {
        return Err(Error::Omitted);
    }
    let mut encoder = Transcoder::encoder(object);
    encoder.used.extend(common);
    layout(&mut encoder)?;
    encoder.expect_all_used()?;
    Ok(encoder.output)
}

impl<'a> Transcoder<'a> {
    pub fn encoder(object: &'a Map<String, Value>) -> Self {
        Self {
            source: Some(object),
            used: Vec::new(),
            output: Vec::new(),
            input: &[],
            members: Map::new(),
            depth: 0,
        }
    }

    pub fn into_octets(self) -> Vec<u8> {
        self.output
    }

    /// Converts a member, and returns its octets.
    fn member(
        &mut self,
        name: &'static str,
        len: Len,
        to_json: impl FnOnce(&[u8]) -> Result<Value>,
        from_json: impl FnOnce(&Value) -> Option<Vec<u8>>,
    ) -> Result<Vec<u8>> {
        let Some(source) = self.source else {
            let octets = self.take(len)?;
            self.members.insert(name.into(), to_json(octets)?);
            return Ok(octets.into());
        };
        let value = source.get(name).ok_or(Error::Missing(name))?;
        let octets = from_json(value).filter(|octets| match len {
            Octets(len) => octets.len() == len,
            Rest | RestBefore(_) => true,
        });
        let octets = octets.ok_or(Error::InvalidValue(name))?;
        self.used.push(name);
        self.output.extend(&octets);
        Ok(octets)
    }

    /// Converts a big-endian number.
    pub fn number(&mut self, name: &'static str, size: usize) -> Result<u32> {
        let octets = self.member(
            name,
            Octets(size),
            |octets| Ok(value::number(octets).into()),
            |value| value::number_from_json(value, size),
        )?;
        Ok(value::number(&octets))
    }

    /// Converts an octet that stands for a larger number.
    pub fn scaled(&mut self, name: &'static str, scale: fn(u8) -> Option<u32>) -> Result {
        self.member(
            name,
            Octets(1),
            |octets| {
                let scaled = octets.first().and_then(|octet| scale(*octet));
                scaled.map(Value::from).ok_or(Error::Inexact)
            },
            |value| {
                let octets = 0..=u8::MAX;
                let is_same = |octet: &u8| scale(*octet).is_some_and(|scaled| *value == scaled);
                octets.into_iter().find(is_same).map(|octet| vec![octet])
            },
        )?;
        Ok(())
    }

    pub fn code(&mut self, name: &'static str, table: Table) -> Result<u8> {
        let octets = self.member(
            name,
            Octets(1),
            |octets| Ok(value::code_to_json(value::number(octets) as u8, table)),
            |value| value::code_from_json(value).map(|code| vec![code]),
        )?;
        Ok(value::number(&octets) as u8)
    }

    /// Converts one code for each octet left.
    pub fn codes(&mut self, name: &'static str, table: Table) -> Result {
        self.member(
            name,
            Rest,
            |octets| {
                let codes = octets.iter().map(|code| value::code_to_json(*code, table));
                Ok(codes.collect())
            },
            |value| {
                value
                    .as_array()?
                    .iter()
                    .map(value::code_from_json)
                    .collect()
            },
        )?;
        Ok(())
    }

    pub fn boolean(&mut self, name: &'static str) -> Result {
        self.boolean_as(name, [0, 1])
    }

    /// Converts a boolean with one octet for `false` and one for `true`.
    pub fn boolean_as(&mut self, name: &'static str, [no, yes]: [u8; 2]) -> Result {
        self.member(
            name,
            Octets(1),
            |octets| match octets {
                [octet] if *octet == no => Ok(false.into()),
                [octet] if *octet == yes => Ok(true.into()),
                _ => Err(Error::Inexact),
            },
            |value| Some(vec![if value.as_bool()? { yes } else { no }]),
        )?;
        Ok(())
    }

    pub fn time(&mut self, name: &'static str) -> Result {
        self.member(
            name,
            Octets(4),
            |octets| Ok(value::time_to_json(octets)),
            value::time_from_json,
        )?;
        Ok(())
    }

    pub fn octets(&mut self, name: &'static str, len: Len) -> Result {
        self.member(
            name,
            len,
            |octets| Ok(value::octets_to_json(octets)),
            value::octets_from_json,
        )?;
        Ok(())
    }

    pub fn hex(&mut self, name: &'static str, len: Len) -> Result {
        self.member(
            name,
            len,
            |octets| Ok(value::hex_to_json(octets)),
            value::hex_from_json,
        )?;
        Ok(())
    }

    pub fn text(&mut self, name: &'static str, len: Len) -> Result {
        self.member(name, len, value::text_to_json, value::text_from_json)?;
        Ok(())
    }

    pub fn flags(&mut self, name: &'static str, len: Len, table: &[&'static str]) -> Result {
        self.member(
            name,
            len,
            |octets| Ok(value::flags_to_json(octets, table)),
            value::flags_from_json,
        )?;
        Ok(())
    }

    pub fn mpi(&mut self, name: &'static str) -> Result {
        let len = self.self_described(mpi_len)?;
        self.member(name, len, value::mpi_to_json, value::mpi_from_json)?;
        Ok(())
    }

    pub fn curve(&mut self, name: &'static str) -> Result {
        let len = self.self_described(prefixed_len)?;
        self.member(name, len, value::curve_to_json, value::curve_from_json)?;
        Ok(())
    }

    /// Converts everything left into `text` or `data`.
    pub fn text_or_data(&mut self) -> Result {
        if let Some(source) = self.source {
            let (name, octets) = value::text_or_data_from_json(source)?;
            self.used.push(name);
            self.output.extend(octets);
        } else {
            let (name, value) = value::text_or_data(self.take(Rest)?);
            self.members.insert(name.into(), value);
        }
        Ok(())
    }

    /// Converts octets that always have the same value, and have no member.
    pub fn constant(&mut self, octets: &[u8]) -> Result {
        if self.source.is_some() {
            self.output.extend(octets);
        } else if self.take(Octets(octets.len()))? != octets {
            return Err(Error::Inexact);
        }
        Ok(())
    }

    /// Converts members that come after a count of their octets.
    pub fn counted(&mut self, size: usize, layout: impl FnOnce(&mut Self) -> Result) -> Result {
        if self.source.is_some() {
            let octets = self.encode_apart(layout)?;
            self.push_count(&octets, size)?;
            self.output.extend(octets);
            return Ok(());
        }
        let len = value::number(self.take(Octets(size))?);
        self.decode_apart(len as usize, layout)
    }

    /// Converts two members that come after both of their counts.
    pub fn counted_pair(
        &mut self,
        size: usize,
        first: impl FnOnce(&mut Self) -> Result,
        second: impl FnOnce(&mut Self) -> Result,
    ) -> Result {
        if self.source.is_some() {
            let first = self.encode_apart(first)?;
            let second = self.encode_apart(second)?;
            self.push_count(&first, size)?;
            self.push_count(&second, size)?;
            self.output.extend(first);
            self.output.extend(second);
            return Ok(());
        }
        let first_len = value::number(self.take(Octets(size))?);
        let second_len = value::number(self.take(Octets(size))?);
        self.decode_apart(first_len as usize, first)?;
        self.decode_apart(second_len as usize, second)
    }

    fn encode_apart(&mut self, layout: impl FnOnce(&mut Self) -> Result) -> Result<Vec<u8>> {
        let output = std::mem::take(&mut self.output);
        layout(self)?;
        Ok(std::mem::replace(&mut self.output, output))
    }

    fn decode_apart(&mut self, len: usize, layout: impl FnOnce(&mut Self) -> Result) -> Result {
        let octets = self.take(Octets(len))?;
        let rest = std::mem::replace(&mut self.input, octets);
        layout(self)?;
        self.expect_end()?;
        self.input = rest;
        Ok(())
    }

    fn push_count(&mut self, octets: &[u8], size: usize) -> Result {
        let count = value::number_octets(octets.len(), size);
        let count = count.ok_or(Error::Unsupported("the content is too long"))?;
        self.output.extend(count);
        Ok(())
    }

    /// Converts an object without a `body` of its own.
    pub fn object(
        &mut self,
        name: &'static str,
        layout: impl FnOnce(&mut Transcoder<'_>) -> Result,
    ) -> Result {
        if self.source.is_some() {
            let octets = encode_members(self.nested(name)?, &[], layout);
            self.output.extend(octets.map_err(|err| err.within(name))?);
            return Ok(());
        }
        let mut decoder = Transcoder {
            source: None,
            used: Vec::new(),
            output: Vec::new(),
            input: self.input,
            members: Map::new(),
            depth: self.depth + 1,
        };
        if decoder.depth > MAX_DEPTH {
            return Err(Error::TooDeep);
        }
        layout(&mut decoder)?;
        self.input = decoder.input;
        self.members.insert(name.into(), decoder.members.into());
        Ok(())
    }

    /// Converts an object, with a `body` if its members cannot represent the octets.
    pub fn part(
        &mut self,
        name: &'static str,
        len: Len,
        layout: impl Fn(&mut Transcoder<'_>) -> Result,
    ) -> Result {
        if self.source.is_some() {
            let octets = encode(self.nested(name)?, &[], layout);
            self.output.extend(octets.map_err(|err| err.within(name))?);
        } else {
            let octets = self.take(len)?;
            let (members, _) = decode(octets, self.depth, layout);
            self.members.insert(name.into(), members.into());
        }
        Ok(())
    }

    /// Converts an array of objects, up to the end.
    pub fn list(
        &mut self,
        name: &'static str,
        decode: impl Fn(&mut &'a [u8], usize) -> Result<Map<String, Value>>,
        encode: impl Fn(&Map<String, Value>) -> Result<Vec<u8>>,
    ) -> Result {
        let Some(source) = self.source else {
            let mut items = Vec::new();
            while !self.input.is_empty() {
                items.push(Value::from(decode(&mut self.input, self.depth)?));
            }
            self.members.insert(name.into(), items.into());
            return Ok(());
        };
        let list = source.get(name).ok_or(Error::Missing(name))?;
        let list = list.as_array().ok_or(Error::InvalidValue(name))?;
        for (index, item) in list.iter().enumerate() {
            let item = item.as_object().ok_or(Error::InvalidValue(name))?;
            let octets = encode(item).map_err(|err| err.within(format!("{name}[{index}]")))?;
            self.output.extend(octets);
        }
        self.used.push(name);
        Ok(())
    }

    fn nested(&mut self, name: &'static str) -> Result<&'a Map<String, Value>> {
        let value = self.source.and_then(|source| source.get(name));
        let value = value.ok_or(Error::Missing(name))?;
        self.used.push(name);
        value.as_object().ok_or(Error::InvalidValue(name))
    }

    /// Returns whether an optional member at the end of the octets exists.
    pub fn has(&self, name: &str) -> bool {
        match self.source {
            Some(source) => source.contains_key(name),
            None => !self.input.is_empty(),
        }
    }

    /// Returns the octets left, or `None` when encoding.
    pub fn remaining(&self) -> Option<&'a [u8]> {
        self.source.is_none().then_some(self.input)
    }

    /// Returns the length of a value starting with its own length.
    fn self_described(&self, len: fn(&[u8]) -> Option<usize>) -> Result<Len> {
        match self.source {
            Some(_) => Ok(Rest),
            None => len(self.input).map(Octets).ok_or(Error::CutOff),
        }
    }

    fn take(&mut self, len: Len) -> Result<&'a [u8]> {
        let len = match len {
            Octets(len) => len,
            Rest => self.input.len(),
            RestBefore(tail) => self.input.len().checked_sub(tail).ok_or(Error::CutOff)?,
        };
        let (octets, rest) = self.input.split_at_checked(len).ok_or(Error::CutOff)?;
        self.input = rest;
        Ok(octets)
    }

    fn expect_end(&self) -> Result {
        if self.input.is_empty() {
            Ok(())
        } else {
            Err(Error::Leftover)
        }
    }

    fn expect_all_used(&self) -> Result {
        let mut names = self.source.into_iter().flat_map(Map::keys);
        match names.find(|name| !self.used.contains(&name.as_str())) {
            Some(name) => Err(Error::UnknownMember(name.clone())),
            None => Ok(()),
        }
    }
}

/// Returns how many octets an MPI takes, including its bit count.
pub fn mpi_len(octets: &[u8]) -> Option<usize> {
    let (bits, _) = octets.split_at_checked(2)?;
    Some(2 + (value::number(bits) as usize).div_ceil(8))
}

/// Returns how many octets a value takes, including the octet with its length.
pub fn prefixed_len(octets: &[u8]) -> Option<usize> {
    Some(1 + usize::from(*octets.first()?))
}
