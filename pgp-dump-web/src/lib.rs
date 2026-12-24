//! Dissects OpenPGP data for a web page.

mod dump;
mod markdown;
mod path;
mod sections;
mod version;

pub use self::{
    dump::Dump,
    markdown::markdown_to_html,
    version::{pgp_dump_version, rpgp_version},
};
