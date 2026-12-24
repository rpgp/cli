//! Converts single values between octets and JSON.

use std::time::{Duration, UNIX_EPOCH};

use base64::{Engine, prelude::BASE64_STANDARD};
use serde_json::{Map, Value, json};

use crate::{
    error::{Error, Result},
    names::{self, Table},
};

/// Returns octets as base64.
pub fn octets_to_json(octets: &[u8]) -> Value {
    BASE64_STANDARD.encode(octets).into()
}

pub fn octets_from_json(value: &Value) -> Option<Vec<u8>> {
    BASE64_STANDARD.decode(value.as_str()?).ok()
}

pub fn hex_to_json(octets: &[u8]) -> Value {
    hex::encode(octets).into()
}

pub fn hex_from_json(value: &Value) -> Option<Vec<u8>> {
    hex::decode(value.as_str()?).ok()
}

/// Reads a big-endian number of at most four octets.
pub fn number(octets: &[u8]) -> u32 {
    let digits = octets.iter();
    digits.fold(0, |number, octet| number << 8 | u32::from(*octet))
}

/// Writes a big-endian number, or returns `None` if it needs more octets.
pub fn number_octets(number: usize, size: usize) -> Option<Vec<u8>> {
    let octets = (number as u64).to_be_bytes();
    let (high, low) = octets.split_at_checked(octets.len().checked_sub(size)?)?;
    high.iter().all(|octet| *octet == 0).then(|| low.to_vec())
}

pub fn number_from_json(value: &Value, size: usize) -> Option<Vec<u8>> {
    number_octets(value.as_u64()?.try_into().ok()?, size)
}

pub fn time_to_json(octets: &[u8]) -> Value {
    let time = UNIX_EPOCH + Duration::from_secs(number(octets).into());
    humantime::format_rfc3339_seconds(time).to_string().into()
}

pub fn time_from_json(value: &Value) -> Option<Vec<u8>> {
    let time = humantime::parse_rfc3339(value.as_str()?).ok()?;
    let seconds = time.duration_since(UNIX_EPOCH).ok()?.as_secs();
    let octets = number_octets(seconds.try_into().ok()?, 4)?;
    // The parser also accepts fractions of a second.
    (time_to_json(&octets) == *value).then_some(octets)
}

pub fn code_to_json(code: u8, table: Table) -> Value {
    match table(code) {
        Some(name) => json!({ "code": code, "name": name }),
        None => json!({ "code": code }),
    }
}

pub fn code_from_json(value: &Value) -> Option<u8> {
    let code = labeled(value, "code", "name")?;
    code.as_u64()?.try_into().ok()
}

pub fn flags_to_json(octets: &[u8], table: &[&'static str]) -> Value {
    let names = names::bits(octets).map(|bit| match names::bit(bit, table) {
        Some(name) => name.into(),
        None => format!("bit {bit}"),
    });
    json!({ "octets": octets_to_json(octets), "names": names.collect::<Vec<_>>() })
}

pub fn flags_from_json(value: &Value) -> Option<Vec<u8>> {
    octets_from_json(labeled(value, "octets", "names")?)
}

/// Returns a member, if the object has no others except a label for people.
fn labeled<'a>(value: &'a Value, member: &str, label: &str) -> Option<&'a Value> {
    let object = value.as_object()?;
    let is_known = |name: &String| name == member || name == label;
    object.keys().all(is_known).then(|| object.get(member))?
}

pub fn text_to_json(octets: &[u8]) -> Result<Value> {
    let text = std::str::from_utf8(octets).map_err(|_| Error::InvalidUtf8)?;
    if !is_text(text) {
        return Err(Error::InvalidCharacter);
    }
    Ok(text.into())
}

pub fn text_from_json(value: &Value) -> Option<Vec<u8>> {
    let text = value.as_str().filter(|text| is_text(text))?;
    Some(text.into())
}

/// Returns whether I-JSON and common databases accept all characters.
fn is_text(text: &str) -> bool {
    text.chars().all(|char| {
        let is_noncharacter =
            matches!(char, '\u{fdd0}'..='\u{fdef}') || u32::from(char) & 0xfffe == 0xfffe;
        char != '\0' && !is_noncharacter
    })
}

/// Returns the member for content that can be anything: `text` if people can read it, or `data`.
pub fn text_or_data(octets: &[u8]) -> (&'static str, Value) {
    let is_readable = |char: char| !char.is_control() || matches!(char, '\t' | '\n' | '\r');
    match text_to_json(octets) {
        Ok(Value::String(text)) if text.chars().all(is_readable) => ("text", text.into()),
        _ => ("data", octets_to_json(octets)),
    }
}

pub fn text_or_data_from_json(object: &Map<String, Value>) -> Result<(&'static str, Vec<u8>)> {
    let (name, octets) = match (object.get("text"), object.get("data")) {
        (Some(_), Some(_)) => return Err(Error::UnknownMember("data".into())),
        (Some(text), None) => ("text", text_from_json(text)),
        (None, Some(data)) => ("data", octets_from_json(data)),
        (None, None) => return Err(Error::Missing("data")),
    };
    let octets = octets.ok_or(Error::InvalidValue(name))?;
    Ok((name, octets))
}

/// Converts a multiprecision integer that starts with its bit count.
pub fn mpi_to_json(octets: &[u8]) -> Result<Value> {
    let (_, digits) = octets.split_at_checked(2).ok_or(Error::CutOff)?;
    let value = octets_to_json(digits);
    if mpi_from_json(&value).as_deref() != Some(octets) {
        return Err(Error::Inexact);
    }
    Ok(value)
}

pub fn mpi_from_json(value: &Value) -> Option<Vec<u8>> {
    let digits = octets_from_json(value)?;
    let bits = match digits.first() {
        Some(0) => return None,
        Some(first) => digits.len() * 8 - first.leading_zeros() as usize,
        None => 0,
    };
    Some([number_octets(bits, 2)?, digits].concat())
}

/// Converts an object identifier that starts with its length.
pub fn curve_to_json(octets: &[u8]) -> Result<Value> {
    let mut arcs = Vec::new();
    let mut arc = 0_u64;
    for octet in octets.iter().skip(1) {
        let shifted = arc.checked_mul(128).ok_or(Error::Inexact)?;
        arc = shifted | u64::from(octet & 0x7f);
        if octet & 0x80 == 0 {
            arcs.push(std::mem::take(&mut arc));
        }
    }
    let (first, rest) = arcs.split_first().ok_or(Error::CutOff)?;
    let root = (first / 40).min(2);
    let mut oid = format!("{root}.{}", first - root * 40);
    for arc in rest {
        oid += &format!(".{arc}");
    }
    let value = match names::curve(&oid) {
        Some(name) => json!({ "oid": oid, "name": name }),
        None => json!({ "oid": oid }),
    };
    if curve_from_json(&value).as_deref() != Some(octets) {
        return Err(Error::Inexact);
    }
    Ok(value)
}

pub fn curve_from_json(value: &Value) -> Option<Vec<u8>> {
    let oid = labeled(value, "oid", "name")?.as_str()?;
    let is_number = |arc: &str| arc == "0" || !arc.starts_with(['0', '+']);
    let mut arcs = oid
        .split('.')
        .map(|arc| arc.parse::<u64>().ok().filter(|_| is_number(arc)));
    let (root, second) = (arcs.next()??, arcs.next()??);
    if root > 2 || root < 2 && second >= 40 {
        return None;
    }
    let first = second.checked_add(root * 40)?;
    let mut octets = Vec::new();
    for arc in std::iter::once(Some(first)).chain(arcs) {
        push_arc(arc?, &mut octets);
    }
    let len = octets.len().try_into().ok()?;
    octets.insert(0, len);
    Some(octets)
}

/// Writes a number with seven bits in each octet, where all but the last have the top bit.
fn push_arc(arc: u64, octets: &mut Vec<u8>) {
    let groups = (64 - arc.leading_zeros()).div_ceil(7).max(1);
    for group in (0..groups).rev() {
        let more = if group > 0 { 0x80 } else { 0 };
        octets.push((arc >> (group * 7)) as u8 & 0x7f | more);
    }
}
