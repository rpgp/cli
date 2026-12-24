use pgp_json::{Document, Error, Packet, Packets, names, to_text};
use serde_json::{Value, json};

const SPEC: &str = include_str!("../SPEC.md");
const EXAMPLES: &str = include_str!("../examples.md");
const INVALID: &str = include_str!("../invalid-documents.md");
const EXAMPLE_COUNT: usize = 7;
const V4_PUBLIC_KEY: &str = include_str!("../../pgp-dump/tests/fixtures/v4-public-key.asc");

struct Example {
    documents: Vec<Document>,
    blocks: Vec<Vec<u8>>,
}

fn setup_examples() -> Vec<Example> {
    let mut parts = EXAMPLES.split("```");
    let mut examples = Vec::new();
    let mut armored = "";
    while let (Some(_), Some(block)) = (parts.next(), parts.next()) {
        if let Some(text) = block.strip_prefix("text\n") {
            armored = text;
        } else if let Some(json) = block.strip_prefix("json\n")
            && !armored.is_empty()
        {
            let documents = serde_json::Deserializer::from_str(json).into_iter();
            examples.push(Example {
                documents: documents.collect::<Result<_, _>>().unwrap(),
                blocks: dearmor(armored),
            });
            armored = "";
        }
    }
    examples
}

fn dearmor(text: &str) -> Vec<Vec<u8>> {
    let blocks = text.split("-----BEGIN PGP ").skip(1);
    let blocks = blocks.map(|block| {
        if block.starts_with("SIGNED MESSAGE") {
            return Vec::new();
        }
        let (_, body) = block.split_once("\n\n").unwrap();
        let (body, _) = body.split_once("-----END").unwrap();
        let lines = body.lines().filter(|line| !line.starts_with('='));
        decode_base64(&lines.collect::<String>())
    });
    blocks.collect()
}

fn decode_base64(text: &str) -> Vec<u8> {
    use base64::{Engine, prelude::BASE64_STANDARD};
    BASE64_STANDARD.decode(text).unwrap()
}

fn setup_certificate() -> Value {
    let blocks = dearmor(V4_PUBLIC_KEY);
    serde_json::to_value(Document::new(Packets::new(&blocks[0]))).unwrap()
}

fn encode(document: &Value) -> Result<Vec<u8>, String> {
    let document = serde_json::from_value::<Document>(document.clone());
    let document = document.map_err(|err| err.to_string())?;
    document.encode().map_err(|err| err.to_string())
}

fn without_context(packet: &Packet) -> Packet {
    let mut packet = packet.clone();
    if let Some(Value::Object(computed)) = packet.0.get_mut("computed") {
        for name in ["packets", "offset", "length"] {
            computed.shift_remove(name);
        }
        if computed.is_empty() {
            packet.0.shift_remove("computed");
        }
    }
    packet
}

#[test]
fn examples_give_their_octets() {
    let examples = setup_examples();
    assert_eq!(examples.len(), EXAMPLE_COUNT);
    for Example { documents, blocks } in examples {
        let octets = documents.iter().map(Document::encode);
        assert_eq!(octets.collect::<Result<Vec<_>, _>>(), Ok(blocks));
    }
}

#[test]
fn octets_give_the_examples() {
    for Example { documents, blocks } in setup_examples() {
        for (document, block) in documents.iter().zip(&blocks) {
            let expected = document.packets().iter().map(without_context);
            let expected = Document::new(expected);
            let actual = Document::new(Packets::new(block));
            assert_eq!(
                serde_json::to_string_pretty(&actual).unwrap(),
                serde_json::to_string_pretty(&expected).unwrap()
            );
        }
    }
}

#[test]
fn text_has_the_layout_of_the_examples() {
    let blocks = [SPEC, EXAMPLES].map(|text| text.split("```json\n").skip(1));
    let mut count = 0;
    for block in blocks.into_iter().flatten() {
        let (expected, _) = block.split_once("```").unwrap();
        let values = serde_json::Deserializer::from_str(expected).into_iter::<Value>();
        let lines = values.map(|value| to_text(&value.unwrap()) + "\n");
        assert_eq!(lines.collect::<String>(), expected);
        count += 1;
    }
    assert_eq!(count, EXAMPLE_COUNT + 1);
}

#[test]
fn subpackets_have_the_names_of_the_registries() {
    let (_, section) = SPEC.split_once("### 6.1 Signature subpackets").unwrap();
    let (section, _) = section.split_once("### 6.2").unwrap();
    let mut count = 0;
    for row in section.lines() {
        let mut cells = row.split(" | ");
        let code = cells.next().unwrap().trim_start_matches("| ");
        if let Ok(code) = code.parse() {
            assert_eq!(names::subpacket(code), cells.next());
            count += 1;
        }
    }
    assert_eq!(count, 26);
}

#[test]
fn invalid_documents_are_rejected() {
    let mut accepted = Vec::new();
    let mut count = 0;
    for row in INVALID.lines().filter(|line| line.contains("`{ ")) {
        let (number, rest) = row.trim_start_matches("| ").split_once(" | `").unwrap();
        let (json, _) = rest.split_once("` | ").unwrap();
        serde_json::from_str::<Value>(json).unwrap();
        let document = serde_json::from_str::<Document>(json);
        if document.is_ok_and(|document| document.encode().is_ok()) {
            accepted.push(number);
        }
        count += 1;
    }
    assert_eq!(count, 56);
    assert!(accepted.is_empty(), "{accepted:?}");
}

#[test]
fn duplicate_names_are_rejected() {
    let documents = [
        r#"{ "formatVersion": 1, "formatVersion": 1, "packets": [] }"#,
        r#"{ "formatVersion": 1, "packets": [], "packets": [] }"#,
        r#"{ "formatVersion": 1, "packets": [{ "raw": "AA==", "raw": "AQ==" }] }"#,
        r#"{ "formatVersion": 1, "packets": [{ "type": { "code": 13, "code": 2 }, "body": "" }] }"#,
        r#"{ "formatVersion": 1, "packets": [{ "raw": "", "computed": { "offset": 0, "offset": 1 } }] }"#,
        r#"{ "formatVersion": 1, "packets": [], "armor": { "type": "MESSAGE" }, "armor": {} }"#,
        r#"{ "formatVersion": 1, "packets": [], "armor": { "type": "MESSAGE", "type": "SIGNATURE" } }"#,
        r#"{ "formatVersion": 1, "packets": [], "example.org:notes": [{ "a": 1, "a": 2 }] }"#,
    ];
    for json in documents {
        let err = serde_json::from_str::<Document>(json).unwrap_err();
        assert!(err.to_string().contains("duplicate"), "{json}: {err}");
    }
    let packet = r#"{ "type": { "code": 13 }, "userId": "Alice", "userId": "Bob" }"#;
    assert!(serde_json::from_str::<Packet>(packet).is_err());
}

#[test]
fn offsets_match_the_example() {
    let example = setup_examples().swap_remove(5);
    let mut packets = Packets::new(&example.blocks[0]);
    for expected in example.documents[0].packets() {
        let offset = packets.offset();
        packets.next().unwrap();
        let position = json!([offset, packets.offset() - offset]);
        let expected = &expected.0["computed"];
        assert_eq!(position, json!([expected["offset"], expected["length"]]));
    }
}

#[test]
fn values_that_give_no_octets_are_ignored() {
    let mut document = setup_certificate();
    let octets = encode(&document).unwrap();
    document["armor"] = 1.into();
    document["other"] = Value::Null;
    document["example.org:score"] = 1.into();
    document["packets"][0]["computed"] = json!([1]);
    document["packets"][0]["type"]["name"] = "other".into();
    document["packets"][2]["hashedSubpackets"][0]["computed"] = json!({ "octets": "?" });
    assert_eq!(encode(&document), Ok(octets));
}

#[test]
fn packets_without_a_header_keep_their_content() {
    let mut document = setup_certificate();
    let octets = encode(&document).unwrap();
    for packet in document["packets"].as_array_mut().unwrap() {
        packet.as_object_mut().unwrap().shift_remove("header");
    }
    let encoded = encode(&document).unwrap();
    assert_ne!(encoded, octets);
    let decoded = serde_json::to_value(Document::new(Packets::new(&encoded))).unwrap();
    assert_eq!(decoded, document);
}

#[test]
fn identifiers_can_have_uppercase_digits() {
    let document = setup_certificate();
    let key_id = &document["packets"][2]["unhashedSubpackets"][0]["keyId"];
    let mut changed = document.clone();
    changed["packets"][2]["unhashedSubpackets"][0]["keyId"] =
        key_id.as_str().unwrap().to_uppercase().into();
    assert_ne!(changed, document);
    assert_eq!(encode(&changed), encode(&document));
}

#[test]
fn documents_without_the_right_octets_are_rejected() {
    let cases = [
        ("/formatVersion", json!(2), "format version"),
        ("/formatVersion", json!(1.0), "expected u32"),
        ("/packets", Value::Null, "expected a sequence"),
        (
            "/packets/0/created",
            json!("1969-12-31T23:59:59Z"),
            "`created`",
        ),
        (
            "/packets/0/created",
            json!("2019-01-22T11:56:25.5Z"),
            "`created`",
        ),
        (
            "/packets/0/created",
            json!("2106-02-07T06:28:16Z"),
            "`created`",
        ),
        (
            "/packets/1",
            json!({ "type": { "code": 64 }, "body": "" }),
            "`type`",
        ),
        ("/packets/1/userId", json!("a\0"), "`userId`"),
        ("/packets/1/userId", json!("\u{fffe}"), "`userId`"),
        ("/packets/1/header", json!({ "format": "old" }), "`format`"),
        (
            "/packets/1/header",
            json!({ "format": "legacy", "lengthSize": 0 }),
            "indeterminate",
        ),
        (
            "/packets/1/header",
            json!({ "format": "legacy", "partialBodyLengths": [1] }),
            "`partialBodyLengths`",
        ),
        (
            "/packets/1/header",
            json!({ "partialBodyLengths": [3] }),
            "`partialBodyLengths`",
        ),
        (
            "/packets/1/header",
            json!({ "partialBodyLengths": [1024] }),
            "`partialBodyLengths`",
        ),
        (
            "/packets/1/header",
            json!({ "lengthSize": 2 }),
            "`lengthSize`",
        ),
        ("/packets/1/header", json!({ "other": 1 }), "`other`"),
        ("/packets/2/digestPrefix", json!("AAAA"), "`digestPrefix`"),
        ("/packets/2/digestPrefix", json!("WdA"), "`digestPrefix`"),
        ("/packets/2/digestPrefix", json!("WdB="), "`digestPrefix`"),
        ("/packets/2/digestPrefix", json!("__8="), "`digestPrefix`"),
        ("/packets/2/digestPrefix", json!("Wd\nA="), "`digestPrefix`"),
        ("/packets/2/signature/r", json!("AP8="), "`r`"),
        (
            "/packets/2/hashedSubpackets/3/seconds",
            json!(1_u64 << 32),
            "`seconds`",
        ),
        (
            "/packets/2/unhashedSubpackets/0/keyId",
            json!("f231550c4f47e38"),
            "`keyId`",
        ),
        (
            "/packets/2/unhashedSubpackets/0/type/code",
            json!(128),
            "`type`",
        ),
    ];
    for (place, value, cause) in cases {
        let mut document = setup_certificate();
        *document.pointer_mut(place).unwrap() = value.clone();
        let err = encode(&document).unwrap_err();
        assert!(err.contains(cause), "{place} as {value}: {err}");
    }
}

#[test]
fn invalid_optional_members_are_rejected() {
    for (name, value) in [("critical", Value::Null), ("lengthSize", json!(2))] {
        let mut document = setup_certificate();
        document["packets"][2]["unhashedSubpackets"][0][name] = value;
        let err = encode(&document).unwrap_err();
        assert!(err.contains(&format!("`{name}`")), "{err}");
    }
}

#[test]
fn unknown_members_are_rejected() {
    let places = [
        "/packets/0",
        "/packets/0/type",
        "/packets/0/publicKey",
        "/packets/2/hashedSubpackets/2",
        "/packets/2/hashedSubpackets/2/flags",
    ];
    for place in places {
        for name in ["note", "body", "raw"] {
            let mut document = setup_certificate();
            document.pointer_mut(place).unwrap()[name] = "AA==".into();
            assert!(encode(&document).is_err(), "{place} can have `{name}`");
        }
    }
}

#[test]
fn missing_members_are_rejected() {
    for place in ["", "/packets/0", "/packets/2", "/packets/2/signature"] {
        let complete = setup_certificate();
        let object = complete.pointer(place).unwrap().as_object().unwrap();
        for name in object
            .keys()
            .filter(|name| !matches!(name.as_str(), "computed" | "header"))
        {
            let mut document = complete.clone();
            let object = document.pointer_mut(place).unwrap().as_object_mut();
            object.unwrap().shift_remove(name);
            assert!(encode(&document).is_err(), "{place} does not need `{name}`");
        }
    }
}

#[test]
fn errors_name_the_place() {
    let mut document = setup_certificate();
    document["packets"][2]["hashedSubpackets"][2]["flags"]["octets"] = 1.into();
    let document = serde_json::from_value::<Document>(document).unwrap();
    let Err(Error::In { place, err }) = document.encode() else {
        panic!("the document is accepted");
    };
    assert_eq!(place, "packets[2].hashedSubpackets[2]");
    assert_eq!(*err, Error::InvalidValue("flags"));
}

#[test]
fn only_the_last_packet_can_have_raw_octets() {
    let raw = json!({ "raw": "AA==" });
    let marker = json!({ "type": { "code": 10 }, "body": "UEdQ" });
    let last = json!({ "formatVersion": 1, "packets": [marker, raw] });
    assert_eq!(encode(&last), Ok(b"\xca\x03PGP\x00".to_vec()));
    let first = json!({ "formatVersion": 1, "packets": [raw, marker] });
    assert!(encode(&first).is_err());
}
