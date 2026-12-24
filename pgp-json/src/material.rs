//! The members of keys, signatures and encrypted session keys, by public-key algorithm.

use crate::{
    error::{Error, Result},
    names,
    transcoder::{Len, Transcoder, mpi_len, prefixed_len},
};

pub enum Part {
    Mpi(&'static str),
    Octets(&'static str, usize),
    Curve,
    /// The hash and cipher that ECDH wraps session keys with.
    Kdf,
    WrappedKey,
    /// Like `WrappedKey`, but old packets name the cipher in front of the key.
    WrappedKeyWithCipher,
}

use Part::*;

pub fn public_key(algorithm: u8) -> Option<&'static [Part]> {
    Some(match algorithm {
        1..=3 => &[Mpi("n"), Mpi("e")],
        16 | 20 => &[Mpi("p"), Mpi("g"), Mpi("y")],
        17 => &[Mpi("p"), Mpi("q"), Mpi("g"), Mpi("y")],
        18 => &[Curve, Mpi("point"), Kdf],
        19 | 22 => &[Curve, Mpi("point")],
        25 => &[Octets("x25519", 32)],
        26 => &[Octets("x448", 56)],
        27 => &[Octets("ed25519", 32)],
        28 => &[Octets("ed448", 57)],
        30 => &[Octets("ed25519", 32), Octets("mlDsa65", 1952)],
        31 => &[Octets("ed448", 57), Octets("mlDsa87", 2592)],
        32 | 33 => &[Octets("slhDsa", 32)],
        34 => &[Octets("slhDsa", 64)],
        35 => &[Octets("x25519", 32), Octets("mlKem768", 1184)],
        36 => &[Octets("x448", 56), Octets("mlKem1024", 1568)],
        _ => return None,
    })
}

pub fn secret_key(algorithm: u8) -> Option<&'static [Part]> {
    Some(match algorithm {
        1..=3 => &[Mpi("d"), Mpi("p"), Mpi("q"), Mpi("u")],
        16 | 17 | 20 => &[Mpi("x")],
        18 | 19 | 22 => &[Mpi("secret")],
        25 => &[Octets("x25519", 32)],
        26 => &[Octets("x448", 56)],
        27 => &[Octets("ed25519", 32)],
        28 => &[Octets("ed448", 57)],
        30 => &[Octets("ed25519", 32), Octets("mlDsa65", 32)],
        31 => &[Octets("ed448", 57), Octets("mlDsa87", 32)],
        32 | 33 => &[Octets("slhDsa", 64)],
        34 => &[Octets("slhDsa", 128)],
        35 => &[Octets("x25519", 32), Octets("mlKem768", 64)],
        36 => &[Octets("x448", 56), Octets("mlKem1024", 64)],
        _ => return None,
    })
}

pub fn signature(algorithm: u8) -> Option<&'static [Part]> {
    Some(match algorithm {
        1..=3 => &[Mpi("s")],
        16 | 17 | 19 | 20 | 22 => &[Mpi("r"), Mpi("s")],
        27 => &[Octets("ed25519", 64)],
        28 => &[Octets("ed448", 114)],
        30 => &[Octets("ed25519", 64), Octets("mlDsa65", 3309)],
        31 => &[Octets("ed448", 114), Octets("mlDsa87", 4627)],
        32 => &[Octets("slhDsa", 7856)],
        33 => &[Octets("slhDsa", 17088)],
        34 => &[Octets("slhDsa", 29792)],
        _ => return None,
    })
}

pub fn encrypted_session_key(algorithm: u8) -> Option<&'static [Part]> {
    Some(match algorithm {
        1..=3 => &[Mpi("c")],
        16 | 20 => &[Mpi("c1"), Mpi("c2")],
        18 => &[Mpi("ephemeral"), WrappedKey],
        25 => &[Octets("ephemeral", 32), WrappedKeyWithCipher],
        26 => &[Octets("ephemeral", 56), WrappedKeyWithCipher],
        35 => &[
            Octets("ephemeral", 32),
            Octets("mlKem768", 1088),
            WrappedKeyWithCipher,
        ],
        36 => &[
            Octets("ephemeral", 56),
            Octets("mlKem1024", 1568),
            WrappedKeyWithCipher,
        ],
        _ => return None,
    })
}

/// Returns how many octets the parts take at the start of the input.
pub fn len(parts: Option<&[Part]>, input: &[u8]) -> Result<usize> {
    let parts = parts.ok_or(Error::Unsupported("the algorithm is unknown"))?;
    let mut len = 0;
    for part in parts {
        let rest = input.get(len..).ok_or(Error::CutOff)?;
        let part_len = match part {
            Mpi(_) => mpi_len(rest),
            Octets(_, len) => Some(*len),
            Curve | Kdf | WrappedKey | WrappedKeyWithCipher => prefixed_len(rest),
        };
        len += part_len.ok_or(Error::CutOff)?;
    }
    Ok(len)
}

impl Transcoder<'_> {
    /// Converts key material, where an unknown algorithm has no parts.
    pub fn material(
        &mut self,
        name: &'static str,
        len: Len,
        parts: Option<&'static [Part]>,
        packet_version: u8,
    ) -> Result {
        self.part(name, len, |material| material.parts(parts, packet_version))
    }

    pub fn parts(&mut self, parts: Option<&[Part]>, packet_version: u8) -> Result {
        let parts = parts.ok_or(Error::Unsupported("the algorithm is unknown"))?;
        let mut parts = parts.iter();
        parts.try_for_each(|part| self.material_part(part, packet_version))
    }

    fn material_part(&mut self, part: &Part, packet_version: u8) -> Result {
        match part {
            Mpi(name) => self.mpi(name),
            Octets(name, len) => self.octets(name, Len::Octets(*len)),
            Curve => self.curve("curve"),
            Kdf => self.object("kdf", |kdf| {
                kdf.constant(&[3, 1])?;
                kdf.code("hash", names::hash)?;
                kdf.code("cipher", names::cipher)?;
                Ok(())
            }),
            WrappedKey | WrappedKeyWithCipher => self.counted(1, |material| {
                if matches!(part, WrappedKeyWithCipher) && packet_version < 6 {
                    material.code("cipher", names::cipher)?;
                }
                material.octets("wrappedKey", Len::Rest)
            }),
        }
    }
}
