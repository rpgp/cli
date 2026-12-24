//! Documents with the packets of a file, or of a part of it.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::{
    error::{Error, Result},
    object,
    packet::Packet,
};

const FORMAT_VERSION: u32 = 1;

/// Packets with everything that is known about them.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Document {
    format_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    packets: Option<Vec<Packet>>,
    /// All other members, such as `armor`. They do not change the octets.
    #[serde(flatten, deserialize_with = "object::deserialize")]
    pub others: Map<String, Value>,
}

impl Document {
    pub fn new(packets: impl IntoIterator<Item = Packet>) -> Self {
        Self {
            format_version: FORMAT_VERSION,
            packets: Some(packets.into_iter().collect()),
            others: Map::new(),
        }
    }

    /// Returns the packets, or none if the document only describes certificates.
    pub fn packets(&self) -> &[Packet] {
        self.packets.as_deref().unwrap_or_default()
    }

    /// Returns the octets of all packets.
    ///
    /// # Errors
    ///
    /// If there are no `packets`, or if one of them is not valid.
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.format_version != FORMAT_VERSION {
            return Err(Error::FormatVersion);
        }
        let packets = self.packets.as_ref().ok_or(Error::Missing("packets"))?;
        let mut octets = Vec::new();
        for (index, packet) in packets.iter().enumerate() {
            let packet = packet.encode(index + 1 == packets.len());
            octets.extend(packet.map_err(|err| err.within(format!("packets[{index}]")))?);
        }
        Ok(octets)
    }
}
