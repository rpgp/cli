//! How a key is derived from a password.

use crate::{
    error::{Error, Result},
    names,
    transcoder::{Len, Transcoder},
};

pub fn string_to_key(s2k: &mut Transcoder<'_>) -> Result {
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
        _ => return Err(Error::Unsupported("the S2K type is unknown")),
    }
    Ok(())
}
