use std::process::Command;

use pgp_dump::{Secrets, SessionKey, split_blocks, write_json};
use pgp_json::{Document, Packets};
use serde_json::{Value, json};

const V4_PUBLIC_KEY: &[u8] = include_bytes!("fixtures/v4-public-key.asc");
const V4_LOCKED_KEY: &[u8] = include_bytes!("fixtures/v4-locked-key.asc");
const V4_PASSWORD: &[u8] = include_bytes!("fixtures/v4-password.asc");
const V4_TWO_RECIPIENTS: &[u8] = include_bytes!("fixtures/v4-two-recipients.asc");
const V6_CLEARTEXT_SIGNED: &[u8] = include_bytes!("fixtures/v6-cleartext-signed.asc");
const V6_PASSWORD: &[u8] = include_bytes!("fixtures/v6-password.asc");
const V6_SECRET_KEY: &[u8] = include_bytes!("fixtures/v6-secret-key.asc");
const PARTIAL_LENGTHS: &[u8] = include_bytes!("fixtures/partial-lengths.pgp");
const QUINE: &[u8] = include_bytes!("fixtures/quine.pgp");

const FIXTURES: [&[u8]; 9] = [
    V4_PUBLIC_KEY,
    V4_LOCKED_KEY,
    V4_PASSWORD,
    V4_TWO_RECIPIENTS,
    V6_CLEARTEXT_SIGNED,
    V6_PASSWORD,
    V6_SECRET_KEY,
    PARTIAL_LENGTHS,
    QUINE,
];

const TWO_RECIPIENTS_SESSION_KEY: &str =
    "9:72BF01FB2DC034523F624A5C2B12C41B19054EB3EAADACC15A9031747CE65189";

fn setup_text(input: &[u8], secrets: &Secrets, offsets: bool) -> String {
    let mut out = Vec::new();
    for block in split_blocks(input) {
        write_json(&mut out, &block, secrets, offsets).unwrap();
    }
    String::from_utf8(out).unwrap()
}

fn setup_documents(input: &[u8], secrets: &Secrets) -> Vec<Value> {
    let text = setup_text(input, secrets, false);
    let documents = serde_json::Deserializer::from_str(&text).into_iter();
    documents.collect::<Result<_, _>>().unwrap()
}

fn setup_password(password: &str) -> Secrets {
    Secrets {
        session_key: None,
        password: Some(password.into()),
    }
}

fn encode(document: &Value) -> Vec<u8> {
    let document = serde_json::from_value::<Document>(document.clone());
    document.unwrap().encode().unwrap()
}

fn with_new_headers(octets: &[u8]) -> Vec<u8> {
    Document::new(Packets::new(octets)).encode().unwrap()
}

fn contents(document: &Value) -> impl Iterator<Item = &Value> {
    let packets = document["packets"].as_array().unwrap().iter();
    packets.filter_map(|packet| packet["computed"]["packets"].as_array()?.first())
}

fn warnings(document: &Value) -> Vec<&Value> {
    let packets = document["packets"].as_array().unwrap().iter();
    packets
        .filter_map(|packet| packet["computed"].get("warnings"))
        .collect()
}

#[test]
fn documents_give_the_packets_of_their_blocks() {
    for input in FIXTURES {
        let secrets = setup_password("password");
        let blocks = split_blocks(input);
        let expected = blocks.iter().map(|block| with_new_headers(&block.bytes));
        let expected = expected.collect::<Vec<_>>().concat();
        let documents = setup_documents(input, &secrets);
        assert_eq!(
            documents.iter().map(encode).collect::<Vec<_>>().concat(),
            expected
        );
    }
}

#[test]
fn every_certificate_has_its_own_document() {
    let certificate = &split_blocks(V4_PUBLIC_KEY)[0].bytes;
    let documents = setup_documents(&certificate.repeat(3), &Secrets::default());
    assert_eq!(documents.len(), 3);
    for document in &documents {
        assert_eq!(encode(document), with_new_headers(certificate));
    }
}

#[test]
fn armor_comes_with_the_last_document() {
    let documents = setup_documents(V6_CLEARTEXT_SIGNED, &Secrets::default());
    let armor = documents.iter().map(|document| document["armor"].clone());
    assert_eq!(
        armor.collect::<Vec<_>>(),
        [
            json!({ "type": "SIGNED MESSAGE", "text": "hello world\n" }),
            json!({ "type": "SIGNATURE" }),
        ]
    );

    let armor = b"-----BEGIN PGP PUBLIC KEY BLOCK-----\nComment: two\n\nzQFBxgA=\n=AAAA\n";
    let documents = setup_documents(armor, &Secrets::default());
    assert_eq!(documents.len(), 2);
    assert_eq!(documents[0].get("armor"), None);
    let armor = json!({
        "type": "PUBLIC KEY BLOCK",
        "headers": ["Comment: two"],
        "checksum": "AAAA",
    });
    assert_eq!(documents[1]["armor"], armor);
}

#[test]
fn password_reveals_the_message() {
    for (input, message) in [(V4_PASSWORD, "hello world"), (V6_PASSWORD, "Hello, world!")] {
        let documents = setup_documents(input, &setup_password("password"));
        let text = serde_json::to_string(&documents).unwrap();
        assert!(text.contains(&format!(r#""text":"{message}""#)), "{text}");
        assert!(warnings(&documents[0]).is_empty());
    }
}

#[test]
fn session_key_reveals_the_message() {
    let secrets = Secrets {
        session_key: Some(TWO_RECIPIENTS_SESSION_KEY.parse::<SessionKey>().unwrap()),
        password: None,
    };
    let documents = setup_documents(V4_TWO_RECIPIENTS, &secrets);
    assert_eq!(contents(&documents[0]).count(), 1);
}

#[test]
fn password_reveals_the_secret_keys() {
    let documents = setup_documents(V4_LOCKED_KEY, &setup_password("ecc"));
    let packets = documents[0]["packets"].as_array().unwrap().iter();
    let secrets = packets.filter(|packet| packet["computed"]["secretKey"]["secret"].is_string());
    assert_eq!(secrets.count(), 2);
}

#[test]
fn wrong_password_is_reported() {
    for (input, locks) in [(V4_PASSWORD, 1), (V6_PASSWORD, 1), (V4_LOCKED_KEY, 2)] {
        let documents = setup_documents(input, &setup_password("wrong"));
        assert_eq!(warnings(&documents[0]).len(), locks);
        assert_eq!(contents(&documents[0]).count(), 0);
    }
}

#[test]
fn packets_that_contain_themselves_end() {
    let text = setup_text(QUINE, &Secrets::default(), false);
    assert_eq!(text.matches("not going deeper").count(), 1);
}

#[test]
fn offsets_are_only_shown_if_asked_for() {
    let text = setup_text(V4_PUBLIC_KEY, &Secrets::default(), false);
    assert!(!text.contains("\"offset\""));
    let text = setup_text(V4_PUBLIC_KEY, &Secrets::default(), true);
    let document = serde_json::from_str::<Value>(&text).unwrap();
    let mut end = 0;
    for packet in document["packets"].as_array().unwrap() {
        assert_eq!(packet["computed"]["offset"], end);
        end += packet["computed"]["length"].as_u64().unwrap();
    }
    assert_eq!(end, split_blocks(V4_PUBLIC_KEY)[0].bytes.len() as u64);
}

#[test]
fn user_id_cannot_control_the_terminal() {
    let user_id = "Al\u{9b}31mice\u{202e}\u{7f}";
    let input = [&[0xcd, user_id.len() as u8], user_id.as_bytes()].concat();
    let text = setup_text(&input, &Secrets::default(), false);
    assert!(text.contains(r#""Al\u009b31mice\u202e\u007f""#), "{text}");
    let document = serde_json::from_str::<Value>(&text).unwrap();
    assert_eq!(document["packets"][0]["userId"], user_id);
}

#[test]
fn command_prints_json() {
    let fixture = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/v4-public-key.asc"
    );
    let mut command = Command::new(env!("CARGO_BIN_EXE_pgp-dump"));
    let output = command.args(["--json", fixture]).output().unwrap();
    assert!(output.status.success());
    let text = setup_text(V4_PUBLIC_KEY, &Secrets::default(), false);
    assert_eq!(String::from_utf8(output.stdout).unwrap(), text);
}
