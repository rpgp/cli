//! The names of the numbers in OpenPGP data, from the IANA registry and common drafts.

use std::time::{Duration, UNIX_EPOCH};

type Table = fn(u8) -> Option<&'static str>;

/// Returns a function that shows a number with its name.
pub fn with_id(table: Table) -> impl Fn(u8) -> String {
    move |id| format!("{} ({id})", table(id).unwrap_or("unknown"))
}

/// Returns a name, and the number only if it has none.
pub fn short(id: u8, table: Table) -> String {
    table(id).map_or_else(|| with_id(table)(id), Into::into)
}

pub fn list(ids: &[u8], table: Table) -> String {
    let names = ids.iter().map(|id| short(*id, table));
    names.collect::<Vec<_>>().join(", ")
}

pub fn packet(tag: u8) -> &'static str {
    match tag {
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
        _ => "Unknown Packet",
    }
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

pub fn cipher_with_aead(cipher_id: u8, aead_id: u8) -> String {
    format!("{} with {}", short(cipher_id, cipher), short(aead_id, aead))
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

pub fn subpacket(id: u8) -> &'static str {
    match id {
        2 => "Created",
        3 => "Expires after",
        4 => "Exportable",
        5 => "Trust signature",
        6 => "Regular expression",
        7 => "Revocable",
        9 => "Key expires after",
        10 => "Placeholder",
        11 => "Preferred ciphers for v1 SEIPD",
        12 => "Revocation key",
        16 => "Issuer key ID",
        20 => "Notation",
        21 => "Preferred hashes",
        22 => "Preferred compression",
        23 => "Key server preferences",
        24 => "Preferred key server",
        25 => "Primary user ID",
        26 => "Policy URI",
        27 => "Key flags",
        28 => "Signer's user ID",
        29 => "Reason for revocation",
        30 => "Features",
        31 => "Signature target",
        32 => "Embedded signature",
        33 => "Issuer fingerprint",
        34 => "Preferred AEAD modes",
        35 => "Intended recipient fingerprint",
        37 => "Attested certifications",
        38 => "Key block",
        39 => "Preferred AEAD ciphersuites",
        100..=110 => "Private subpacket",
        _ => "Unknown subpacket",
    }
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

const KEY_FLAGS: &[&str] = &[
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

const FEATURES: &[&str] = &["v1 SEIPD", "OCB", "v5 keys", "v2 SEIPD"];

const KEY_SERVER_PREFERENCES: &[&str] = &["", "", "", "", "", "", "", "no modify"];

pub fn key_flags(bytes: &[u8]) -> String {
    flags(bytes, KEY_FLAGS)
}

pub fn features(bytes: &[u8]) -> String {
    flags(bytes, FEATURES)
}

pub fn key_server_preferences(bytes: &[u8]) -> String {
    flags(bytes, KEY_SERVER_PREFERENCES)
}

/// Lists the bits that are set, starting from the least significant bit of the first byte.
fn flags(bytes: &[u8], names: &[&str]) -> String {
    let is_set = |bit: &usize| {
        let byte = bytes.get(bit / 8).copied().unwrap_or_default();
        byte >> (bit % 8) & 1 == 1
    };
    let set = (0..bytes.len() * 8).filter(is_set);
    let set = set.map(|bit| match names.get(bit) {
        Some(name) if !name.is_empty() => name.to_string(),
        _ => format!("unknown bit {bit}"),
    });
    let set = set.collect::<Vec<_>>();
    if set.is_empty() {
        return "none".into();
    }
    set.join(", ")
}

pub fn yes_or_no(byte: u8) -> &'static str {
    if byte == 0 { "no" } else { "yes" }
}

pub fn time(seconds: u32) -> String {
    let time = UNIX_EPOCH + Duration::from_secs(seconds.into());
    let time = humantime::format_rfc3339_seconds(time).to_string();
    time.replace('T', " ").replace('Z', " UTC")
}

/// Returns the date and not the time of day, for places with little room.
pub fn date(seconds: u32) -> String {
    let mut time = time(seconds);
    time.truncate("2000-01-01".len());
    time
}

pub fn duration(seconds: u32) -> String {
    let units = [
        (86400, "day"),
        (3600, "hour"),
        (60, "minute"),
        (1, "second"),
    ];
    let mut rest = seconds;
    let mut parts = Vec::new();
    for (len, unit) in units {
        let count = rest / len;
        rest %= len;
        if count > 0 {
            let plural = if count == 1 { "" } else { "s" };
            parts.push(format!("{count} {unit}{plural}"));
        }
    }
    if parts.is_empty() {
        return "never".into();
    }
    parts.join(" ")
}

/// Shows a size that is a power of two.
pub fn size(bytes: u32) -> String {
    match bytes {
        0..1024 => format!("{bytes} bytes"),
        1024..0x10_0000 => format!("{} KiB", bytes >> 10),
        _ => format!("{} MiB", bytes >> 20),
    }
}

pub fn count(number: usize, unit: &str) -> String {
    let plural = if number == 1 { "" } else { "s" };
    format!("{number} {unit}{plural}")
}
