//! How a key is derived from a password.

use crate::{
    error::{Error, Result},
    names,
    transcoder::{Len, Transcoder},
};

/// The type GnuPG uses for a secret key stored elsewhere.
pub const GNUPG_EXTENSION: u8 = 101;

/// Converts a specifier, and returns its type.
pub fn string_to_key(s2k: &mut Transcoder<'_>) -> Result<u8> {
    let id = s2k.code("type", names::s2k)?;
    match id {
        0 | 1 | 3 => {
            s2k.code("hash", names::hash)?;
            if id != 0 {
                s2k.octets("salt", Len::Octets(8))?;
            }
            if id == 3 {
                s2k.scaled("octetCount", |count| {
                    Some((16 + u32::from(count & 15)) << ((count >> 4) + 6))
                })?;
            }
        }
        4 => {
            s2k.octets("salt", Len::Octets(16))?;
            s2k.number("passes", 1)?;
            s2k.number("parallelism", 1)?;
            s2k.scaled("memoryKiB", |exponent| 1_u32.checked_shl(exponent.into()))?;
        }
        GNUPG_EXTENSION => {
            s2k.code("hash", names::hash)?;
            s2k.constant(b"GNU")?;
            match s2k.code("mode", names::missing_key)? {
                1 => {}
                2 => s2k.counted(1, |s2k| s2k.hex("serialNumber", Len::Rest))?,
                _ => return Err(Error::Unsupported("the mode is unknown")),
            }
        }
        _ => return Err(Error::Unsupported("the S2K type is unknown")),
    }
    Ok(id)
}
