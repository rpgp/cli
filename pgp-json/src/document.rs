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
    packets: Vec<Packet>,
    /// All other members, such as `armor`. They do not change the octets.
    #[serde(flatten, deserialize_with = "object::deserialize")]
    pub others: Map<String, Value>,
}

impl Document {
    pub fn new(packets: impl IntoIterator<Item = Packet>) -> Self {
        Self {
            format_version: FORMAT_VERSION,
            packets: packets.into_iter().collect(),
            others: Map::new(),
        }
    }

    /// Returns the packets in the order of their octets.
    pub fn packets(&self) -> &[Packet] {
        &self.packets
    }

    /// Returns the octets of all packets, with new headers.
    ///
    /// # Errors
    ///
    /// If the format version is unknown, or if a packet is not valid.
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.format_version != FORMAT_VERSION {
            return Err(Error::FormatVersion);
        }
        let mut octets = Vec::new();
        for (index, packet) in self.packets.iter().enumerate() {
            let packet = packet.encode(index + 1 == self.packets.len());
            octets.extend(packet.map_err(|err| err.within(format!("packets[{index}]")))?);
        }
        Ok(octets)
    }
}
