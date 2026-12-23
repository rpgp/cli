//! Dissects OpenPGP data for a web page.

mod dump;
mod version;

pub use self::{
    dump::Dump,
    version::{pgp_dump_version, rpgp_version},
};
