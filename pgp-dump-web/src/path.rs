//! The parts of the data that a row or a line is in.

use pgp_dump::{Kind, Node, Outline, Value, subpacket_label};
use pgp_json::names;
use serde_json::{Map, Value as Json};

/// The members of the JSON that a path depends on.
const MEMBERS: [&str; 5] = ["type", "code", "name", "version", "algorithm"];

/// The packet type of signatures, which embedded signatures share.
pub const SIGNATURE: u8 = 2;

/// What decides about the layout of a packet. Numbers are 0 if they are missing.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Packet {
    pub id: u8,
    pub version: u8,
    pub algorithm: u8,
}

impl Packet {
    fn from_node(node: &Node) -> Self {
        let mut packet = Self::from_fields(&node.children);
        packet.id = find_id(names::packet, node.label);
        packet
    }

    fn from_fields<'a>(fields: impl IntoIterator<Item = &'a Node>) -> Self {
        let mut packet = Self::default();
        for node in fields {
            match node.label {
                "Version" => packet.version = text(node).parse().unwrap_or_default(),
                "Algorithm" => {
                    let id = text(node).rsplit_once('(');
                    let id = id.and_then(|(_, id)| id.trim_end_matches(')').parse().ok());
                    packet.algorithm = id.unwrap_or_default();
                }
                _ => {}
            }
        }
        packet
    }

    fn from_json(json: &Json) -> Self {
        Self {
            id: to_id(&json["type"]["code"]),
            version: to_id(&json["version"]),
            algorithm: to_id(&json["algorithm"]["code"]),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    Packet(Packet),
    /// A signature subpacket, by its type.
    Subpacket(u8),
    PublicMaterial,
    SecretMaterial,
    /// A part of a multiprecision integer.
    MpiPart(String),
    Field {
        name: String,
        value: String,
    },
}

impl Step {
    fn new_field(name: &str, value: &str) -> Self {
        Self::Field {
            name: name.into(),
            value: value.into(),
        }
    }
}

/// Returns the path to a row of the tree.
pub fn tree_path(outline: &Outline<'_>, row: usize) -> Vec<Step> {
    let mut path = Vec::new();
    let mut packet = Packet::default();
    let mut parent = "";
    for index in outline.ancestors(row).chain([row]) {
        let Some(entry) = outline.entries.get(index) else {
            break;
        };
        let node = entry.node;
        if parent == "Embedded signature" {
            packet = embedded_signature(outline, index);
            path.push(Step::Packet(packet));
        }
        if node.kind == Kind::Packet {
            packet = Packet::from_node(node);
        }
        if packet != Packet::default() && matches!(node.kind, Kind::Derived | Kind::Warning) {
            path.push(Step::new_field("computed", ""));
        }
        path.push(match parent {
            _ if node.kind == Kind::Packet => Step::Packet(packet),
            _ if node.kind == Kind::MpiPart => Step::MpiPart(node.label.into()),
            "Hashed subpackets" | "Unhashed subpackets" => {
                Step::Subpacket(find_id(subpacket_label, node.label))
            }
            _ if is_secret(node, packet) => Step::SecretMaterial,
            _ if is_material(node) => Step::PublicMaterial,
            _ => Step::new_field(
                node.label,
                text(node).split(" (").next().unwrap_or_default(),
            ),
        });
        parent = node.label;
    }
    path
}

/// Returns the path to a line of the JSON.
pub fn json_path(json: &str, line: usize) -> Vec<Step> {
    let lines = json.lines().collect::<Vec<_>>();
    let mut openings = Vec::new();
    let mut limit = usize::MAX;
    for (index, text) in lines.iter().enumerate().take(line + 1).rev() {
        let indent = indentation(text);
        // The line with a closing bracket is about the same part as the one that opens it.
        if index == line && text.trim_start().starts_with(['}', ']']) {
            limit = indent + 1;
        } else if indent < limit {
            openings.push(index);
            limit = indent;
        }
    }

    let mut path = Vec::new();
    let mut packet = Packet::default();
    let mut parent = "";
    // The outermost line is the document itself.
    for index in openings.into_iter().rev().skip(1) {
        let (name, _) = split_member(lines.get(index).copied().unwrap_or_default());
        let json = read_value(&lines, index);
        let in_subpacket = matches!(path.last(), Some(Step::Subpacket(_)));
        path.push(match (parent, name) {
            ("packets", _) if json["type"].is_null() => Step::new_field("raw", ""),
            ("packets", _) => {
                packet = Packet::from_json(&json);
                Step::Packet(packet)
            }
            ("hashedSubpackets" | "unhashedSubpackets", _) => {
                Step::Subpacket(to_id(&json["type"]["code"]))
            }
            (_, "signature") if in_subpacket => {
                packet = Packet::from_json(&json);
                packet.id = SIGNATURE;
                Step::Packet(packet)
            }
            (_, "publicKey" | "signature") => Step::PublicMaterial,
            (_, "encryptedSessionKey") if packet.id == 1 => Step::PublicMaterial,
            (_, "secretKey") => Step::SecretMaterial,
            _ => {
                let names = [&json["name"], &json["type"]["name"]];
                let value = names.into_iter().find_map(Json::as_str);
                Step::new_field(name, value.unwrap_or_default())
            }
        });
        parent = name;
    }
    path
}

/// Returns the embedded signature around a row.
fn embedded_signature(outline: &Outline<'_>, row: usize) -> Packet {
    let parent = outline.ancestors(row).last();
    let parent = parent.and_then(|index| outline.entries.get(index));
    let mut packet = Packet::from_fields(parent.iter().flat_map(|entry| &entry.node.children));
    packet.id = SIGNATURE;
    packet
}

fn text(node: &Node) -> &str {
    match &node.value {
        Value::Text(text) => text,
        _ => "",
    }
}

fn is_material(node: &Node) -> bool {
    let is_named = ["25519 ", "448 ", "ML-", "SLH-"];
    matches!(node.value, Value::Mpi { .. })
        || matches!(node.label, "KDF parameters" | "Wrapped session key")
        || is_named.iter().any(|name| node.label.contains(name))
}

fn is_secret(node: &Node, packet: Packet) -> bool {
    match node.label {
        "d" | "u" | "x" | "Secret scalar" => is_material(node),
        "p" | "q" => matches!(packet.algorithm, 1..=3),
        label => label.ends_with(" secret") || label.ends_with(" seed"),
    }
}

/// Returns the number with a name, or 0 if there is none.
fn find_id(table: names::Table, name: &str) -> u8 {
    let id = (0..=u8::MAX).find(|id| table(*id) == Some(name));
    id.unwrap_or_default()
}

fn to_id(json: &Json) -> u8 {
    let id = json.as_u64().and_then(|id| id.try_into().ok());
    id.unwrap_or_default()
}

fn indentation(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

/// Returns the name in a line, and what follows it.
fn split_member(line: &str) -> (&str, &str) {
    let member = line
        .trim_start()
        .strip_prefix('"')
        .and_then(|line| line.split_once("\": "));
    member.unwrap_or(("", line))
}

/// Reads the value that starts in a line, with only the [`MEMBERS`].
fn read_value(lines: &[&str], index: usize) -> Json {
    let line = lines.get(index).copied().unwrap_or_default();
    let (_, start) = split_member(line);
    if start.ends_with('[') {
        return Json::Null;
    }
    if !start.ends_with('{') {
        let value = serde_json::from_str(start.trim_end_matches(','));
        return value.unwrap_or_default();
    }
    let indent = indentation(line);
    let mut members = Map::new();
    for (index, line) in lines.iter().enumerate().skip(index + 1) {
        let depth = indentation(line);
        let (name, _) = split_member(line);
        // The contents of a packet can be large. They are in the last member.
        if depth <= indent || depth == indent + 2 && name == "computed" {
            break;
        }
        if depth == indent + 2 && MEMBERS.contains(&name) {
            members.insert(name.into(), read_value(lines, index));
        }
    }
    Json::Object(members)
}
