//! Dissects OpenPGP data into a tree in which every byte belongs to a node.

mod armor;
mod decrypt;
mod fields;
mod material;
mod names;
mod node;
mod outline;
mod packet;
mod text;
mod version;

pub use pgp::VERSION as RPGP_VERSION;

pub use self::{
    armor::{Block, split_blocks},
    decrypt::{InvalidSessionKey, Secrets, SessionKey},
    names::subpacket_label,
    node::{Kind, Node, Value},
    outline::{Entry, Outline},
    packet::{Packets, write_json},
    text::{TextOptions, write_block},
    version::VERSION,
};
