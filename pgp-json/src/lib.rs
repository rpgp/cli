//! Converts OpenPGP packets to JSON and back, without losing an octet of their bodies.

mod data;
mod document;
mod error;
mod header;
mod key;
mod material;
pub mod names;
mod object;
mod packet;
mod session_key;
mod signature;
mod string_to_key;
mod subpacket;
mod text;
mod transcoder;
mod value;

pub use self::{
    document::Document,
    error::Error,
    packet::{Packet, Packets},
    text::to_text,
    value::{octets_to_json, text_or_data},
};
