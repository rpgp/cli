//! Packets in their JSON form.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::{
    data,
    error::{Error, Result},
    header::Frame,
    key, material, names, object, session_key, signature,
    transcoder::{self, Transcoder},
    value,
};

/// The members of every packet.
const COMMON: &[&str] = &["type", "header", "computed"];

/// The JSON object of a packet.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Packet(#[serde(deserialize_with = "object::deserialize")] pub Map<String, Value>);

impl Packet {
    fn decode(frame: &Frame<'_>) -> Self {
        let id = value::code_to_json(frame.id, names::packet);
        let mut object = Map::from_iter([("type".into(), id)]);
        if !frame.header.is_empty() {
            object.insert("header".into(), frame.header.clone().into());
        }
        let (members, err) = transcoder::decode(&frame.body, 0, layout(frame.id));
        let identity = matches!(frame.id, 5 | 6 | 7 | 14)
            .then(|| key::identify(&members))
            .flatten();
        object.extend(members);

        let mut packet = Self(object);
        if let Some((fingerprint, key_id)) = identity {
            packet.add_computed("fingerprint", value::hex_to_json(&fingerprint));
            packet.add_computed("keyId", value::hex_to_json(&key_id));
        }
        if let Some(err) = err.filter(|err| *err != Error::NoMembers) {
            packet.add_warning(err.to_string());
        }
        packet
    }

    /// Keeps octets that are not a complete packet.
    fn from_raw(octets: &[u8], err: &Error) -> Self {
        let raw = value::octets_to_json(octets);
        let mut packet = Self(Map::from_iter([("raw".into(), raw)]));
        packet.add_warning(err.to_string());
        packet
    }

    /// Returns the octets of the packet. Some packets are only possible at the end of the data.
    ///
    /// # Errors
    ///
    /// If the members are not valid, or if some are left out.
    pub fn encode(&self, is_last: bool) -> Result<Vec<u8>> {
        let Self(object) = self;
        if object.contains_key("raw") {
            if !is_last {
                return Err(Error::NotLast);
            }
            return transcoder::encode_members(object, &["computed"], |packet| {
                packet.octets("raw", transcoder::Len::Rest)
            });
        }
        if object.contains_key("omitted") {
            return Err(Error::Omitted);
        }
        let id = self.id().ok_or(Error::InvalidValue("type"))?;
        let header = match object.get("header") {
            Some(header) => header.as_object().ok_or(Error::InvalidValue("header"))?,
            None => &Map::new(),
        };
        let frame = Frame {
            id,
            header: header.clone(),
            body: transcoder::encode(object, COMMON, layout(id))?.into(),
        };
        frame.encode(is_last)
    }

    /// Returns the packet type ID, or `None` for octets that are not a complete packet.
    pub fn id(&self) -> Option<u8> {
        value::code_from_json(self.0.get("type")?)
    }

    /// Adds a value to `computed`, where it has no effect on the octets.
    pub fn add_computed(&mut self, name: &str, value: impl Into<Value>) {
        if let Some(computed) = self.computed() {
            computed.insert(name.into(), value.into());
        }
    }

    /// Adds the material of a secret key after decrypting it, without its checksum.
    pub fn add_secret_key(&mut self, octets: &[u8]) {
        let algorithm = self.0.get("algorithm").and_then(value::code_from_json);
        let parts = algorithm.and_then(material::secret_key);
        let (members, _) = transcoder::decode(octets, 0, |material| material.parts(parts, 0));
        self.add_computed("secretKey", members);
    }

    /// Adds a warning for people.
    pub fn add_warning(&mut self, warning: impl Into<Value>) {
        let warnings = self.computed().map(|computed| {
            computed
                .entry("warnings")
                .or_insert_with(|| Vec::<Value>::new().into())
        });
        if let Some(Value::Array(warnings)) = warnings {
            warnings.push(warning.into());
        }
    }

    fn computed(&mut self) -> Option<&mut Map<String, Value>> {
        let computed = self.0.entry("computed");
        computed
            .or_insert_with(|| Map::new().into())
            .as_object_mut()
    }
}

fn layout(id: u8) -> fn(&mut Transcoder<'_>) -> Result {
    match id {
        1 => session_key::for_public_key,
        2 => signature::signature,
        3 => session_key::for_password,
        4 => signature::one_pass,
        5 | 7 => key::secret,
        6 | 14 => key::public,
        8 => data::compressed,
        11 => data::literal,
        13 => data::user_id,
        17 => data::user_attribute,
        18 => data::protected,
        20 => data::ocb_encrypted,
        _ => |_| Err(Error::NoMembers),
    }
}

/// Converts octets to packets, one at a time.
///
/// All octets have a packet, so this never fails.
#[derive(Clone, Debug)]
pub struct Packets<'a> {
    rest: &'a [u8],
    len: usize,
}

impl<'a> Packets<'a> {
    pub fn new(octets: &'a [u8]) -> Self {
        Self {
            rest: octets,
            len: octets.len(),
        }
    }

    /// Returns where the next packet starts.
    pub fn offset(&self) -> usize {
        self.len - self.rest.len()
    }
}

impl Iterator for Packets<'_> {
    type Item = Packet;

    fn next(&mut self) -> Option<Packet> {
        if self.rest.is_empty() {
            return None;
        }
        let packet = match Frame::decode(&mut self.rest) {
            Ok(frame) => Packet::decode(&frame),
            Err(err) => Packet::from_raw(std::mem::take(&mut self.rest), &err),
        };
        Some(packet)
    }
}
