//! The names of the numbers in OpenPGP data, from the IANA registry and common drafts.

/// Returns the name of a number.
pub type Table = fn(u8) -> Option<&'static str>;

pub fn packet(id: u8) -> Option<&'static str> {
    Some(match id {
        1 => "Public Key Encrypted Session Key",
        2 => "Signature",
        3 => "Symmetric Key Encrypted Session Key",
        4 => "One-Pass Signature",
        5 => "Secret Key",
        6 => "Public Key",
        7 => "Secret Subkey",
        8 => "Compressed Data",
        9 => "Symmetrically Encrypted Data",
        10 => "Marker",
        11 => "Literal Data",
        12 => "Trust",
        13 => "User ID",
        14 => "Public Subkey",
        17 => "User Attribute",
        18 => "Symmetrically Encrypted and Integrity Protected Data",
        19 => "Modification Detection Code",
        20 => "OCB Encrypted Data",
        21 => "Padding",
        60..=63 => "Private Packet",
        _ => return None,
    })
}

pub fn public_key_algorithm(id: u8) -> Option<&'static str> {
    Some(match id {
        1 => "RSA",
        2 => "RSA encrypt-only",
        3 => "RSA sign-only",
        16 => "Elgamal",
        17 => "DSA",
        18 => "ECDH",
        19 => "ECDSA",
        20 => "Elgamal encrypt or sign",
        21 => "Diffie-Hellman",
        22 => "EdDSALegacy",
        23 => "AEDH",
        24 => "AEDSA",
        25 => "X25519",
        26 => "X448",
        27 => "Ed25519",
        28 => "Ed448",
        30 => "ML-DSA-65+Ed25519",
        31 => "ML-DSA-87+Ed448",
        32 => "SLH-DSA-SHAKE-128s",
        33 => "SLH-DSA-SHAKE-128f",
        34 => "SLH-DSA-SHAKE-256s",
        35 => "ML-KEM-768+X25519",
        36 => "ML-KEM-1024+X448",
        100..=110 => "private",
        _ => return None,
    })
}

pub fn cipher(id: u8) -> Option<&'static str> {
    Some(match id {
        0 => "unencrypted",
        1 => "IDEA",
        2 => "TripleDES",
        3 => "CAST5",
        4 => "Blowfish",
        7 => "AES-128",
        8 => "AES-192",
        9 => "AES-256",
        10 => "Twofish",
        11 => "Camellia-128",
        12 => "Camellia-192",
        13 => "Camellia-256",
        100..=110 => "private",
        _ => return None,
    })
}

pub fn hash(id: u8) -> Option<&'static str> {
    Some(match id {
        1 => "MD5",
        2 => "SHA-1",
        3 => "RIPEMD-160",
        8 => "SHA2-256",
        9 => "SHA2-384",
        10 => "SHA2-512",
        11 => "SHA2-224",
        12 => "SHA3-256",
        14 => "SHA3-512",
        100..=110 => "private",
        _ => return None,
    })
}

pub fn aead(id: u8) -> Option<&'static str> {
    Some(match id {
        1 => "EAX",
        2 => "OCB",
        3 => "GCM",
        100..=110 => "private",
        _ => return None,
    })
}

pub fn compression(id: u8) -> Option<&'static str> {
    Some(match id {
        0 => "uncompressed",
        1 => "ZIP",
        2 => "ZLIB",
        3 => "BZip2",
        100..=110 => "private",
        _ => return None,
    })
}

pub fn s2k(id: u8) -> Option<&'static str> {
    Some(match id {
        0 => "simple",
        1 => "salted",
        3 => "iterated and salted",
        4 => "Argon2",
        101 => "GnuPG extension",
        100..=110 => "private",
        _ => return None,
    })
}

pub fn signature_type(id: u8) -> Option<&'static str> {
    Some(match id {
        0x00 => "binary document",
        0x01 => "text document",
        0x02 => "standalone",
        0x10 => "generic certification",
        0x11 => "persona certification",
        0x12 => "casual certification",
        0x13 => "positive certification",
        0x16 => "attested key",
        0x18 => "subkey binding",
        0x19 => "primary key binding",
        0x1f => "direct key",
        0x20 => "key revocation",
        0x28 => "subkey revocation",
        0x30 => "certification revocation",
        0x40 => "timestamp",
        0x50 => "third-party confirmation",
        _ => return None,
    })
}

pub fn subpacket(id: u8) -> Option<&'static str> {
    Some(match id {
        2 => "Signature Creation Time",
        3 => "Signature Expiration Time",
        4 => "Exportable Certification",
        5 => "Trust Signature",
        6 => "Regular Expression",
        7 => "Revocable",
        9 => "Key Expiration Time",
        10 => "Placeholder",
        11 => "Preferred Symmetric Ciphers for v1 SEIPD",
        12 => "Revocation Key",
        16 => "Issuer Key ID",
        20 => "Notation Data",
        21 => "Preferred Hash Algorithms",
        22 => "Preferred Compression Algorithms",
        23 => "Key Server Preferences",
        24 => "Preferred Key Server",
        25 => "Primary User ID",
        26 => "Policy URI",
        27 => "Key Flags",
        28 => "Signer's User ID",
        29 => "Reason for Revocation",
        30 => "Features",
        31 => "Signature Target",
        32 => "Embedded Signature",
        33 => "Issuer Fingerprint",
        34 => "Preferred Encryption Modes",
        35 => "Intended Recipient Fingerprint",
        37 => "Attested Certifications",
        38 => "Key Block",
        39 => "Preferred AEAD Ciphersuites",
        100..=110 => "Private Subpacket",
        _ => return None,
    })
}

pub fn revocation_reason(id: u8) -> Option<&'static str> {
    Some(match id {
        0 => "no reason",
        1 => "superseded",
        2 => "compromised",
        3 => "retired",
        32 => "user ID no longer valid",
        100..=110 => "private",
        _ => return None,
    })
}

pub fn image_format(id: u8) -> Option<&'static str> {
    Some(match id {
        1 => "JPEG",
        100..=110 => "private",
        _ => return None,
    })
}

pub fn literal_format(id: u8) -> Option<&'static str> {
    Some(match id {
        b'b' => "binary",
        b't' => "text",
        b'u' => "UTF-8 text",
        b'l' | b'1' => "local",
        b'm' => "MIME",
        _ => return None,
    })
}

pub fn attribute(id: u8) -> Option<&'static str> {
    (id == 1).then_some("Image")
}

/// Returns how a secret key is protected. Older keys have the number of a cipher here.
pub fn protection(id: u8) -> Option<&'static str> {
    Some(match id {
        0 => "unprotected",
        253 => "AEAD",
        254 => "CFB",
        255 => "MalleableCFB",
        _ => "LegacyCFB",
    })
}

/// Returns why a secret key is missing, for the S2K type of GnuPG.
pub fn missing_key(id: u8) -> Option<&'static str> {
    Some(match id {
        1 => "secret key is missing",
        2 => "secret key is on a card",
        _ => return None,
    })
}

pub const KEY_FLAGS: &[&str] = &[
    "certify",
    "sign",
    "encrypt communications",
    "encrypt storage",
    "split key",
    "authenticate",
    "decrypt forwarded",
    "group key",
    "",
    "",
    "additional decryption subkey",
    "timestamp",
];

pub const FEATURES: &[&str] = &["v1 SEIPD", "OCB", "v5 keys", "v2 SEIPD"];

pub const KEY_SERVER_PREFERENCES: &[&str] = &["", "", "", "", "", "", "", "no modify"];

pub const NOTATION_FLAGS: &[&str] = &["", "", "", "", "", "", "", "human-readable"];

/// Returns the bits that are set, starting from the least significant bit of the first byte.
pub fn bits(bytes: &[u8]) -> impl Iterator<Item = usize> {
    let bytes = bytes.iter().enumerate();
    bytes.flat_map(|(index, byte)| {
        let is_set = move |bit: &usize| byte >> bit & 1 == 1;
        (0..8).filter(is_set).map(move |bit| index * 8 + bit)
    })
}

/// Returns the name of a bit.
pub fn bit(position: usize, names: &[&'static str]) -> Option<&'static str> {
    names.get(position).copied().filter(|name| !name.is_empty())
}

/// Returns the name of a curve by its object identifier.
pub fn curve(oid: &str) -> Option<&'static str> {
    Some(match oid {
        "1.2.840.10045.3.1.7" => "NIST P-256",
        "1.3.132.0.10" => "secp256k1",
        "1.3.132.0.34" => "NIST P-384",
        "1.3.132.0.35" => "NIST P-521",
        "1.3.36.3.3.2.8.1.1.7" => "brainpoolP256r1",
        "1.3.36.3.3.2.8.1.1.11" => "brainpoolP384r1",
        "1.3.36.3.3.2.8.1.1.13" => "brainpoolP512r1",
        "1.3.6.1.4.1.3029.1.5.1" => "Curve25519Legacy",
        "1.3.6.1.4.1.11591.15.1" => "Ed25519Legacy",
        _ => return None,
    })
}
