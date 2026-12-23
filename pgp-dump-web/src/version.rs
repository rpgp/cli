//! The versions the page shows.

use wasm_bindgen::prelude::*;

/// Returns the version of pgp-dump.
#[wasm_bindgen(js_name = pgpDumpVersion)]
pub fn pgp_dump_version() -> String {
    pgp_dump::VERSION.into()
}

/// Returns the version of rPGP.
#[wasm_bindgen(js_name = rpgpVersion)]
pub fn rpgp_version() -> String {
    pgp_dump::RPGP_VERSION.into()
}
