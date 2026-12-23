//! The layout of keys, signatures and encrypted session keys, by public-key algorithm.

use pgp::crypto::ecc_curve::ecc_curve_from_oid;

use crate::{
    fields::{Fields, Result},
    names,
    node::Value,
};

pub enum Part {
    Mpi(&'static str),
    /// A point of an elliptic curve, encoded as an MPI.
    Point(&'static str),
    Bytes(&'static str, usize),
    /// An object identifier that starts with its length.
    Curve,
    /// The hash and cipher that ECDH wraps session keys with.
    Kdf,
    /// A wrapped session key that starts with its length.
    WrappedKey,
    /// Like `WrappedKey`, but version 3 packets name the cipher in front of the key.
    WrappedKeyWithCipher,
}

use Part::*;

pub fn public_key(algorithm: u8) -> Option<&'static [Part]> {
    Some(match algorithm {
        1..=3 => &[Mpi("n"), Mpi("e")],
        16 | 20 => &[Mpi("p"), Mpi("g"), Mpi("y")],
        17 => &[Mpi("p"), Mpi("q"), Mpi("g"), Mpi("y")],
        18 => &[Curve, Point("Point"), Kdf],
        19 | 22 => &[Curve, Point("Point")],
        25 => &[Bytes("X25519 key", 32)],
        26 => &[Bytes("X448 key", 56)],
        27 => &[Bytes("Ed25519 key", 32)],
        28 => &[Bytes("Ed448 key", 57)],
        30 => &[Bytes("Ed25519 key", 32), Bytes("ML-DSA-65 key", 1952)],
        31 => &[Bytes("Ed448 key", 57), Bytes("ML-DSA-87 key", 2592)],
        32 | 33 => &[Bytes("SLH-DSA key", 32)],
        34 => &[Bytes("SLH-DSA key", 64)],
        35 => &[Bytes("X25519 key", 32), Bytes("ML-KEM-768 key", 1184)],
        36 => &[Bytes("X448 key", 56), Bytes("ML-KEM-1024 key", 1568)],
        _ => return None,
    })
}

pub fn secret_key(algorithm: u8) -> Option<&'static [Part]> {
    Some(match algorithm {
        1..=3 => &[Mpi("d"), Mpi("p"), Mpi("q"), Mpi("u")],
        16 | 17 | 20 => &[Mpi("x")],
        18 | 19 => &[Mpi("Secret scalar")],
        22 => &[Mpi("Ed25519 secret")],
        25 => &[Bytes("X25519 secret", 32)],
        26 => &[Bytes("X448 secret", 56)],
        27 => &[Bytes("Ed25519 secret", 32)],
        28 => &[Bytes("Ed448 secret", 57)],
        30 => &[Bytes("Ed25519 secret", 32), Bytes("ML-DSA-65 seed", 32)],
        31 => &[Bytes("Ed448 secret", 57), Bytes("ML-DSA-87 seed", 32)],
        32 | 33 => &[Bytes("SLH-DSA secret", 64)],
        34 => &[Bytes("SLH-DSA secret", 128)],
        35 => &[Bytes("X25519 secret", 32), Bytes("ML-KEM-768 seed", 64)],
        36 => &[Bytes("X448 secret", 56), Bytes("ML-KEM-1024 seed", 64)],
        _ => return None,
    })
}

pub fn signature(algorithm: u8) -> Option<&'static [Part]> {
    Some(match algorithm {
        1..=3 => &[Mpi("m^d mod n")],
        16 | 17 | 19 | 20 => &[Mpi("r"), Mpi("s")],
        22 => &[Mpi("R"), Mpi("S")],
        27 => &[Bytes("Ed25519 signature", 64)],
        28 => &[Bytes("Ed448 signature", 114)],
        30 => &[
            Bytes("Ed25519 signature", 64),
            Bytes("ML-DSA-65 signature", 3309),
        ],
        31 => &[
            Bytes("Ed448 signature", 114),
            Bytes("ML-DSA-87 signature", 4627),
        ],
        32 => &[Bytes("SLH-DSA signature", 7856)],
        33 => &[Bytes("SLH-DSA signature", 17088)],
        34 => &[Bytes("SLH-DSA signature", 29792)],
        _ => return None,
    })
}

pub fn encrypted_session_key(algorithm: u8) -> Option<&'static [Part]> {
    Some(match algorithm {
        1..=3 => &[Mpi("m^e mod n")],
        16 | 20 => &[Mpi("g^k mod p"), Mpi("m * y^k mod p")],
        18 => &[Point("Ephemeral point"), WrappedKey],
        25 => &[Bytes("Ephemeral X25519 key", 32), WrappedKeyWithCipher],
        26 => &[Bytes("Ephemeral X448 key", 56), WrappedKeyWithCipher],
        35 => &[
            Bytes("Ephemeral X25519 key", 32),
            Bytes("ML-KEM-768 ciphertext", 1088),
            WrappedKeyWithCipher,
        ],
        36 => &[
            Bytes("Ephemeral X448 key", 56),
            Bytes("ML-KEM-1024 ciphertext", 1568),
            WrappedKeyWithCipher,
        ],
        _ => return None,
    })
}

impl Fields<'_> {
    /// Reads the parts of an algorithm. The layout of an unknown algorithm is `None`.
    pub fn material(&mut self, parts: Option<&[Part]>, packet_version: u8) -> Result {
        let Some(parts) = parts else {
            return self.rest("Unknown algorithm data");
        };
        for part in parts {
            match part {
                Mpi(label) => self.mpi(label)?,
                Point(label) => self.point(label)?,
                Bytes(label, len) => self.hex(label, *len)?,
                Curve => self.curve()?,
                Kdf => self.section("KDF parameters", 1, |fields| {
                    fields.byte("Reserved", |byte| byte.to_string())?;
                    fields.byte("Hash", names::with_id(names::hash))?;
                    fields.byte("Cipher", names::with_id(names::cipher))?;
                    Ok(())
                })?,
                WrappedKeyWithCipher if packet_version == 3 => {
                    self.section("Wrapped session key", 1, |fields| {
                        fields.byte("Cipher", names::with_id(names::cipher))?;
                        fields.rest("Key")
                    })?
                }
                WrappedKey | WrappedKeyWithCipher => {
                    self.prefixed_hex("Wrapped session key")?;
                }
            }
        }
        Ok(())
    }

    fn curve(&mut self) -> Result {
        let oid = self.prefixed_hex("Curve")?;
        if let Some(curve) = ecc_curve_from_oid(oid)
            && let Some(node) = self.nodes.last_mut()
        {
            node.value = Value::Text(curve.name().to_string().into());
            node.aside = curve.oid_str().into();
        }
        Ok(())
    }
}
