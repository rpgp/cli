//! Shows numbers with their names, and other values as text.

use std::time::{Duration, UNIX_EPOCH};

pub use pgp_json::names::*;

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

/// Returns the label of a signature subpacket.
pub fn subpacket_label(id: u8) -> Option<&'static str> {
    Some(match id {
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
        _ => return None,
    })
}

pub fn cipher_with_aead(cipher_id: u8, aead_id: u8) -> String {
    format!("{} with {}", short(cipher_id, cipher), short(aead_id, aead))
}

pub fn key_flags(bytes: &[u8]) -> String {
    flags(bytes, KEY_FLAGS)
}

pub fn features(bytes: &[u8]) -> String {
    flags(bytes, FEATURES)
}

pub fn key_server_preferences(bytes: &[u8]) -> String {
    flags(bytes, KEY_SERVER_PREFERENCES)
}

/// Lists the bits that are set.
fn flags(bytes: &[u8], names: &[&'static str]) -> String {
    let set = bits(bytes).map(|position| match bit(position, names) {
        Some(name) => name.into(),
        None => format!("unknown bit {position}"),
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
