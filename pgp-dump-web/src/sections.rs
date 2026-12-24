//! The sections of the standards that explain a part of the data.

use serde::Serialize;

use crate::path::{Packet, SIGNATURE, Step};

/// A section of an RFC, by the number of the RFC and its own number.
type RfcSection = (u16, &'static str);

const OPENPGP: u16 = 9580;
const POST_QUANTUM: u16 = 9980;

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Sections {
    pub rfc: RfcSection,
    /// The heading in the specification of the JSON format.
    pub json: &'static str,
    /// What the row about the part starts with, in a table of that section.
    pub json_row: String,
}

impl Sections {
    /// Finds the sections about the end of a path.
    pub fn find(path: &[Step]) -> Self {
        let mut sections = Self {
            rfc: (OPENPGP, "4"),
            json: "2. Document",
            json_row: String::new(),
        };
        let mut packet = Packet::default();
        let mut has_new_json = true;
        for step in path {
            if let Step::Packet(inner) = step {
                packet = *inner;
            }
            if let Some(rfc) = step.rfc_section(packet) {
                sections.rfc = rfc;
            }
            // The row is about the step after the one that the section is about.
            if has_new_json && let Step::Field { name, .. } = step {
                sections.json_row = name.clone();
            }
            has_new_json = false;
            if let Some(json) = step.json_section(packet) {
                sections.json = json;
                sections.json_row = match step {
                    Step::Subpacket(id) => id.to_string(),
                    _ => String::new(),
                };
                has_new_json = !matches!(step, Step::Subpacket(_));
            }
        }
        sections
    }
}

impl Step {
    fn rfc_section(&self, packet: Packet) -> Option<RfcSection> {
        let (name, value) = match self {
            Self::Packet(packet) => return Some((OPENPGP, packet.rfc_section())),
            Self::Subpacket(id) => return Some((OPENPGP, subpacket_section(*id))),
            Self::PublicMaterial | Self::SecretMaterial => return packet.material_section(),
            Self::MpiPart(label) => {
                let is_point = matches!(&**label, "Format" | "x" | "y");
                return Some((OPENPGP, if is_point { "11.2" } else { "3.2" }));
            }
            Self::Field { name, value } => (&**name, &**value),
        };
        let is_key = matches!(packet.id, 5 | 6 | 7 | 14);
        let section = match name {
            "Armor" | "armor" => "6.2",
            "Header" | "headers" => "6.2.2",
            "Checksum" | "checksum" if packet.id == 0 => "6.1",
            "Text" | "text" if packet.id == 0 => "7",
            "header" | "raw" | "Not a packet" => "4.2",
            "Hashed subpackets" | "Unhashed subpackets" => "5.2.3.7",
            "hashedSubpackets" | "unhashedSubpackets" => "5.2.3.7",
            "Type" | "signatureType" => signature_type_section(value),
            "Algorithm" | "algorithm" if packet.id == 8 => "9.4",
            "Algorithm" | "algorithm" if packet.is_post_quantum() => {
                return Some((POST_QUANTUM, "2.1"));
            }
            "Algorithm" | "algorithm" => "9.1",
            "Hash" | "hash" | "S2K hash" => "9.5",
            "Cipher" | "cipher" => "9.3",
            "AEAD mode" | "aead" => "9.6",
            "Curve" | "curve" => "9.2",
            "Protection" | "protection" => "3.7.2.1",
            "S2K" | "s2k" => match value {
                "simple" => "3.7.1.1",
                "salted" => "3.7.1.2",
                "iterated and salted" => "3.7.1.3",
                "Argon2" => "3.7.1.4",
                _ => "3.7.1",
            },
            "S2K hashed bytes" => "3.7.1.3",
            "S2K passes" | "S2K parallelism" | "S2K memory" => "3.7.1.4",
            "S2K salt" | "S2K magic" | "S2K mode" => "3.7.1",
            "Fingerprint" | "fingerprint" | "Key ID" | "keyId" if is_key => match packet.version {
                2 | 3 => "5.5.4.1",
                4 => "5.5.4.2",
                6 => "5.5.4.3",
                _ => "5.5.4",
            },
            "Image" => "5.12.1",
            _ => return None,
        };
        Some((OPENPGP, section))
    }

    fn json_section(&self, packet: Packet) -> Option<&'static str> {
        let name = match self {
            Self::Packet(packet) => return Some(packet.json_section()),
            Self::Subpacket(_) => return Some("6.1 Signature subpackets"),
            Self::SecretMaterial => return Some("7.2 Secret keys"),
            Self::PublicMaterial => {
                return Some(match packet.id {
                    1 => "7.4 Encrypted session keys",
                    SIGNATURE => "7.3 Signatures",
                    _ => "7.1 Public keys",
                });
            }
            Self::MpiPart(_) => return Some("3. Values"),
            Self::Field { name, .. } => &**name,
        };
        Some(match name {
            "Armor" | "armor" => "2.1 Armor",
            "header" => "4.1 Header",
            "body" => "4.2 Body",
            "raw" | "Not a packet" => "4.3 Raw octets",
            "computed" => "4.4 Computed values",
            "s2k" => "5.12 String-to-key specifiers",
            name if name.starts_with("S2K") => "5.12 String-to-key specifiers",
            "Image" | "Unknown attribute" | "subpackets" => "6.2 User attribute subpackets",
            _ => return None,
        })
    }
}

impl Packet {
    fn is_post_quantum(self) -> bool {
        matches!(self.algorithm, 30..=36)
    }

    fn rfc_section(self) -> &'static str {
        match (self.id, self.version) {
            (1, 3) => "5.1.1",
            (1, 6) => "5.1.2",
            (1, _) => "5.1",
            (2, 3) => "5.2.2",
            (2, 4 | 6) => "5.2.3",
            (2, _) => "5.2",
            (3, 4) => "5.3.1",
            (3, 6) => "5.3.2",
            (3, _) => "5.3",
            (4, _) => "5.4",
            (5 | 7, _) => "5.5.3",
            (6 | 14, 2 | 3) => "5.5.2.1",
            (6 | 14, 4) => "5.5.2.2",
            (6 | 14, 6) => "5.5.2.3",
            (6 | 14, _) => "5.5.2",
            (8, _) => "5.6",
            (9, _) => "5.7",
            (10, _) => "5.8",
            (11, _) => "5.9",
            (12, _) => "5.10",
            (13, _) => "5.11",
            (17, _) => "5.12",
            (18, 1) | (19, _) => "5.13.1",
            (18, 2) => "5.13.2",
            (18, _) => "5.13",
            (21, _) => "5.14",
            _ => "5",
        }
    }

    /// Returns the section about the numbers of the algorithm.
    fn material_section(self) -> Option<RfcSection> {
        Some(match (self.id, self.algorithm) {
            (1, 1..=3) => (OPENPGP, "5.1.3"),
            (1, 16 | 20) => (OPENPGP, "5.1.4"),
            (1, 18) => (OPENPGP, "5.1.5"),
            (1, 25) => (OPENPGP, "5.1.6"),
            (1, 26) => (OPENPGP, "5.1.7"),
            (1, 35 | 36) => (POST_QUANTUM, "4.3.1"),
            (2, 1..=3) => (OPENPGP, "5.2.3.1"),
            (2, 17 | 19) => (OPENPGP, "5.2.3.2"),
            (2, 22) => (OPENPGP, "5.2.3.3"),
            (2, 27) => (OPENPGP, "5.2.3.4"),
            (2, 28) => (OPENPGP, "5.2.3.5"),
            (2, 30 | 31) => (POST_QUANTUM, "5.3.1"),
            (2, 32..=34) => (POST_QUANTUM, "6.2.1"),
            (1 | 2, _) => return None,
            (_, 1..=3) => (OPENPGP, "5.5.5.1"),
            (_, 17) => (OPENPGP, "5.5.5.2"),
            (_, 16 | 20) => (OPENPGP, "5.5.5.3"),
            (_, 19) => (OPENPGP, "5.5.5.4"),
            (_, 22) => (OPENPGP, "5.5.5.5"),
            (_, 18) => (OPENPGP, "5.5.5.6"),
            (_, 25) => (OPENPGP, "5.5.5.7"),
            (_, 26) => (OPENPGP, "5.5.5.8"),
            (_, 27) => (OPENPGP, "5.5.5.9"),
            (_, 28) => (OPENPGP, "5.5.5.10"),
            (_, 30 | 31) => (POST_QUANTUM, "5.3.2"),
            (_, 32..=34) => (POST_QUANTUM, "6.2.2"),
            (_, 35 | 36) => (POST_QUANTUM, "4.3.2"),
            _ => return None,
        })
    }

    fn json_section(self) -> &'static str {
        match self.id {
            1 => "5.1 Public Key Encrypted Session Key (1)",
            2 => "5.2 Signature (2)",
            3 => "5.3 Symmetric Key Encrypted Session Key (3)",
            4 => "5.4 One-Pass Signature (4)",
            6 | 14 => "5.5 Public Key (6) and Public Subkey (14)",
            5 | 7 => "5.6 Secret Key (5) and Secret Subkey (7)",
            8 => "5.7 Compressed Data (8)",
            11 => "5.8 Literal Data (11)",
            13 => "5.9 User ID (13)",
            17 => "5.10 User Attribute (17)",
            18 => "5.11 Symmetrically Encrypted and Integrity Protected Data (18)",
            _ => "5. Packet types",
        }
    }
}

fn signature_type_section(name: &str) -> &'static str {
    match name {
        "binary document" => "5.2.1.1",
        "text document" => "5.2.1.2",
        "standalone" => "5.2.1.3",
        "generic certification" => "5.2.1.4",
        "persona certification" => "5.2.1.5",
        "casual certification" => "5.2.1.6",
        "positive certification" => "5.2.1.7",
        "subkey binding" => "5.2.1.8",
        "primary key binding" => "5.2.1.9",
        "direct key" => "5.2.1.10",
        "key revocation" => "5.2.1.11",
        "subkey revocation" => "5.2.1.12",
        "certification revocation" => "5.2.1.13",
        "timestamp" => "5.2.1.14",
        "third-party confirmation" => "5.2.1.15",
        _ => "5.2.1",
    }
}

fn subpacket_section(id: u8) -> &'static str {
    match id {
        2 => "5.2.3.11",
        3 => "5.2.3.18",
        4 => "5.2.3.19",
        5 => "5.2.3.21",
        6 => "5.2.3.22",
        7 => "5.2.3.20",
        9 => "5.2.3.13",
        11 => "5.2.3.14",
        12 => "5.2.3.23",
        16 => "5.2.3.12",
        20 => "5.2.3.24",
        21 => "5.2.3.16",
        22 => "5.2.3.17",
        23 => "5.2.3.25",
        24 => "5.2.3.26",
        25 => "5.2.3.27",
        26 => "5.2.3.28",
        27 => "5.2.3.29",
        28 => "5.2.3.30",
        29 => "5.2.3.31",
        30 => "5.2.3.32",
        31 => "5.2.3.33",
        32 => "5.2.3.34",
        33 => "5.2.3.35",
        35 => "5.2.3.36",
        39 => "5.2.3.15",
        _ => "5.2.3.7",
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::{BTreeMap, BTreeSet},
        fs,
    };

    use pgp_dump::{Outline, Secrets, split_blocks, write_json};

    use super::*;
    use crate::path::{json_path, tree_path};

    const RFC_9580: &str = include_str!("../rfc/rfc9580.txt");
    const RFC_9980: &str = include_str!("../rfc/rfc9980.txt");
    const SPEC: &str = include_str!("../../pgp-json/SPEC.md");

    fn setup_fixtures() -> Vec<(String, Vec<u8>)> {
        let fixtures = concat!(env!("CARGO_MANIFEST_DIR"), "/../pgp-dump/tests/fixtures");
        let files = fs::read_dir(fixtures).unwrap().map(|file| file.unwrap());
        let files = files.map(|file| {
            let name = file.file_name().into_string().unwrap();
            (name, fs::read(file.path()).unwrap())
        });
        files.collect()
    }

    fn setup_secrets(name: &str) -> Secrets {
        let session_key = "9:B6F4A302B515873120E42C898B9CC007A95F99A8CD1ABBE32EA62BE216283446";
        Secrets {
            session_key: (name == "v4-signed-encrypted.asc").then(|| session_key.parse().unwrap()),
            password: (name == "v4-locked-key.asc").then(|| "ecc".into()),
        }
    }

    fn sections_of_rows_and_lines(name: &str, data: &[u8]) -> (Vec<Sections>, Vec<Sections>) {
        let secrets = setup_secrets(name);
        let mut json = Vec::new();
        let mut roots = Vec::new();
        for block in split_blocks(data) {
            write_json(&mut json, &block, &secrets, false).unwrap();
            roots.push(block.into_node(&secrets));
        }
        let json = String::from_utf8(json).unwrap();
        let outline = Outline::new(&roots);
        let rows = (0..outline.entries.len()).map(|row| Sections::find(&tree_path(&outline, row)));
        let lines = (0..json.lines().count()).map(|line| Sections::find(&json_path(&json, line)));
        (rows.collect(), lines.collect())
    }

    fn json_sections(json: &str, text: &str) -> Sections {
        let line = json.lines().position(|line| line.contains(text)).unwrap();
        Sections::find(&json_path(json, line))
    }

    fn rfc_headings(text: &'static str) -> BTreeSet<&'static str> {
        let headings = text.lines().filter_map(|line| line.split_once(".  "));
        headings.map(|(number, _)| number).collect()
    }

    #[test]
    fn sections_exist() {
        let rfcs = [
            (OPENPGP, rfc_headings(RFC_9580)),
            (POST_QUANTUM, rfc_headings(RFC_9980)),
        ];
        let rfcs = BTreeMap::from(rfcs);
        let spec = SPEC.lines().filter(|line| line.starts_with('#'));
        let spec = spec.map(|line| line.trim_start_matches('#').trim());
        let spec = spec.collect::<BTreeSet<_>>();
        for (name, data) in setup_fixtures() {
            let (rows, lines) = sections_of_rows_and_lines(&name, &data);
            for sections in rows.into_iter().chain(lines) {
                let (rfc, number) = sections.rfc;
                assert!(rfcs[&rfc].contains(number), "{name}: RFC {rfc}, {number}");
                assert!(spec.contains(sections.json), "{name}: {}", sections.json);
            }
        }
    }

    #[test]
    fn subpackets_have_the_sections_of_the_registry() {
        let (_, registry) = RFC_9580
            .split_once("The following signature subpackets are defined:")
            .unwrap();
        let (registry, _) = registry.split_once("Table 5:").unwrap();
        let mut count = 0;
        for line in registry.lines() {
            let cells = line.split('|').map(str::trim).collect::<Vec<_>>();
            if let [_, id, _, reference, _] = cells[..]
                && let Some(section) = reference.strip_prefix("Section ")
            {
                assert_eq!(subpacket_section(id.parse().unwrap()), section);
                count += 1;
            }
        }
        assert_eq!(count, 26);
    }

    #[test]
    fn signature_types_have_the_sections_with_their_number() {
        for id in 0..=0x50 {
            let Some(name) = pgp_json::names::signature_type(id) else {
                continue;
            };
            let section = signature_type_section(name);
            if section != "5.2.1" {
                let start = format!("\n{section}.  ");
                let (_, heading) = RFC_9580.split_once(&start).unwrap();
                let heading = heading.lines().next().unwrap();
                assert!(heading.contains(&format!("(Type ID 0x{id:02X})")), "{name}");
            }
        }
    }

    #[test]
    fn both_views_lead_to_the_same_sections() {
        // Headers have no row, integers are not split in the JSON, and short objects such as
        // armor share a line.
        let only_in_one = ["3.2", "3.7.1", "4", "4.2", "6.1", "6.2.2", "7", "11.2"];
        let with_ocb_packets = ["gnupg-ocb.asc", "v4-signed-encrypted.asc"];
        let only_in_rows = ["9.3", "9.6"];
        for (name, data) in setup_fixtures() {
            let (rows, lines) = sections_of_rows_and_lines(&name, &data);
            let collect = |sections: Vec<Sections>| {
                let sections = sections.into_iter().map(|sections| sections.rfc);
                let sections = sections.filter(|(_, number)| {
                    let is_in_body =
                        with_ocb_packets.contains(&&*name) && only_in_rows.contains(number);
                    !only_in_one.contains(number) && !is_in_body
                });
                sections.collect::<BTreeSet<_>>()
            };
            let rows = collect(rows);
            let lines = collect(lines);
            assert!(rows.len() > 1, "{name}");
            assert_eq!(rows, lines, "{name}");
        }
    }

    #[test]
    fn lines_lead_to_the_rows_of_tables() {
        let (_, data) = setup_fixtures()
            .into_iter()
            .find(|(name, _)| name == "v4-public-key.asc")
            .unwrap();
        let mut json = Vec::new();
        for block in split_blocks(&data) {
            write_json(&mut json, &block, &Secrets::default(), false).unwrap();
        }
        let json = String::from_utf8(json).unwrap();
        let expected = [
            (
                "\"digestPrefix\"",
                "5.2.3",
                "5.2 Signature (2)",
                "digestPrefix",
            ),
            (
                "\"Key Flags\"",
                "5.2.3.29",
                "6.1 Signature subpackets",
                "27",
            ),
            ("\"names\"", "5.2.3.29", "6.1 Signature subpackets", "27"),
            ("\"keyId\"", "5.5.4.2", "4.4 Computed values", "keyId"),
            ("\"format\"", "4.2", "4.1 Header", ""),
        ];
        for (text, rfc, heading, row) in expected {
            let sections = json_sections(&json, text);
            assert_eq!(sections.rfc, (OPENPGP, rfc), "{text}");
            assert_eq!(sections.json, heading, "{text}");
            assert_eq!(sections.json_row, row, "{text}");
        }
    }
}
