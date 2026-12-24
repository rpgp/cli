use std::{
    ops::Range,
    process::{Command, Stdio},
};

use pgp::{
    composed::{
        CleartextSignedMessage, Deserializable, PlainSessionKey, SignedPublicKey, SignedSecretKey,
    },
    packet::{Packet, PacketParser},
    types::{
        DecryptionKey, EcdhPublicParamsCurve, EddsaLegacyPublicParams, EskType, KeyDetails,
        KeyVersion, Password, PublicParams,
    },
};
use pgp_dump::{
    Kind, Node, Outline, Secrets, SessionKey, TextOptions, Value, split_blocks, write_block,
};

const V4_STUB_KEY: &[u8] = include_bytes!("fixtures/v4-stub-key.asc");
const V4_SIGNED_ENCRYPTED: &[u8] = include_bytes!("fixtures/v4-signed-encrypted.asc");
const V6_SECRET_KEY: &[u8] = include_bytes!("fixtures/v6-secret-key.asc");
const V6_ENCRYPTED: &[u8] = include_bytes!("fixtures/v6-encrypted.asc");
const V6_CLEARTEXT_SIGNED: &[u8] = include_bytes!("fixtures/v6-cleartext-signed.asc");
const PQC_ENCRYPTED: &[u8] = include_bytes!("fixtures/pqc-encrypted.asc");
const GNUPG_OCB: &[u8] = include_bytes!("fixtures/gnupg-ocb.asc");
const PARTIAL_LENGTHS: &[u8] = include_bytes!("fixtures/partial-lengths.pgp");
const V4_PASSWORD: &[u8] = include_bytes!("fixtures/v4-password.asc");
const V6_PASSWORD: &[u8] = include_bytes!("fixtures/v6-password.asc");
const V4_LOCKED_KEY: &[u8] = include_bytes!("fixtures/v4-locked-key.asc");
const V4_PUBLIC_KEY: &[u8] = include_bytes!("fixtures/v4-public-key.asc");
const V4_SIGNED: &[u8] = include_bytes!("fixtures/v4-signed.pgp");
const V4_TWO_RECIPIENTS: &[u8] = include_bytes!("fixtures/v4-two-recipients.asc");
const QUINE: &[u8] = include_bytes!("fixtures/quine.pgp");

const V4_SESSION_KEY: &str = "9.2:B6F4A302B515873120E42C898B9CC007A95F99A8CD1ABBE32EA62BE216283446";
const GNUPG_OCB_SESSION_KEY: &str =
    "9.2:D52BA48B2907D3D79C56ABF1BCB654E389873EEF939B99EF014D57F6B3C9951B";
const TWO_RECIPIENTS_SESSION_KEY: &str =
    "9:72BF01FB2DC034523F624A5C2B12C41B19054EB3EAADACC15A9031747CE65189";
const PQC_SESSION_KEY: &str = "160867d96032b640208c1c92174d0270bb89189d72320711acd221bbea2a26b6";
const PARTIAL_LENGTHS_SESSION_KEY: &str = "12:4CB3EF480525161C66717759B00882791255BACDFE4449BA";

const SMALL_FIXTURES: [&[u8]; 12] = [
    V4_STUB_KEY,
    V4_SIGNED_ENCRYPTED,
    V6_SECRET_KEY,
    V6_ENCRYPTED,
    V6_CLEARTEXT_SIGNED,
    GNUPG_OCB,
    V4_PASSWORD,
    V6_PASSWORD,
    V4_LOCKED_KEY,
    V4_PUBLIC_KEY,
    V4_SIGNED,
    V4_TWO_RECIPIENTS,
];

fn setup_dump(input: &[u8], session_key: Option<&str>) -> Vec<Node> {
    setup_dump_with(
        input,
        &Secrets {
            session_key: session_key.map(|key| key.parse::<SessionKey>().unwrap()),
            password: None,
        },
    )
}

fn setup_dump_with_password(input: &[u8], password: &str) -> Vec<Node> {
    setup_dump_with(
        input,
        &Secrets {
            session_key: None,
            password: Some(password.into()),
        },
    )
}

fn setup_dump_with(input: &[u8], secrets: &Secrets) -> Vec<Node> {
    let blocks = split_blocks(input).into_iter();
    blocks.map(|block| block.into_node(secrets)).collect()
}

fn setup_text(input: &[u8], hex: bool, full: bool) -> String {
    setup_text_with(input, hex, full, false)
}

fn setup_text_with(input: &[u8], hex: bool, full: bool, mpis: bool) -> String {
    let options = TextOptions {
        hex,
        full,
        mpis,
        offsets: true,
        color: false,
        width: 120,
        secrets: &Secrets::default(),
    };
    let mut out = Vec::new();
    for block in split_blocks(input) {
        write_block(&mut out, &block, &options).unwrap();
    }
    String::from_utf8(out).unwrap()
}

fn setup_packet(tag: u8, body: &[u8]) -> Vec<u8> {
    [&[0xc0 | tag, body.len() as u8], body].concat()
}

fn setup_signature(hashed: &[(u8, &[u8])], unhashed: &[(u8, &[u8])]) -> Vec<Node> {
    let areas = [hashed, unhashed].map(|area| {
        let subpackets = area.iter();
        let subpackets =
            subpackets.map(|(id, value)| [&[value.len() as u8 + 1, *id], *value].concat());
        subpackets.collect::<Vec<_>>().concat()
    });
    setup_signature_with(areas)
}

fn setup_signature_with(areas: [Vec<u8>; 2]) -> Vec<Node> {
    let mut body = vec![4, 0x13, 27, 8];
    for subpackets in areas {
        body.extend((subpackets.len() as u16).to_be_bytes());
        body.extend(subpackets);
    }
    body.extend([0xff; 66]);
    setup_dump(&setup_packet(2, &body), None)
}

fn assert_covers(node: &Node, expected: Range<usize>) {
    assert_eq!(node.span, expected, "{}", node.label);
    match &node.buffer {
        Some(buffer) => assert_children_cover(node, 0..buffer.len()),
        None => assert_children_cover(node, node.own_span().end..node.span.end),
    }
}

fn assert_children_cover(node: &Node, expected: Range<usize>) {
    let mut position = expected.start;
    for child in &node.children {
        if child.span.is_empty() {
            assert_covers(child, 0..0);
        } else {
            assert_covers(child, position..child.span.end);
            position = child.span.end;
        }
    }
    assert_eq!(position, expected.end, "{}", node.label);
}

fn assert_dump_covers(input: &[u8], session_key: Option<&str>) {
    for block in setup_dump(input, session_key) {
        assert_covers(&block, 0..0);
    }
}

fn find<'a>(nodes: &'a [Node], label: &str) -> Vec<&'a Node> {
    let mut found = Vec::new();
    for node in nodes {
        if node.label == label {
            found.push(node);
        }
        found.extend(find(&node.children, label));
    }
    found
}

fn warnings(nodes: &[Node]) -> Vec<&Node> {
    let mut found = Vec::new();
    for node in nodes {
        if node.kind == Kind::Warning {
            found.push(node);
        }
        found.extend(warnings(&node.children));
    }
    found
}

fn text(node: &Node) -> &str {
    match &node.value {
        Value::Text(text) => text,
        value => panic!("{value:?} is not text"),
    }
}

#[test]
fn every_byte_belongs_to_exactly_one_node() {
    for input in SMALL_FIXTURES {
        assert_dump_covers(input, None);
    }
    assert_dump_covers(PQC_ENCRYPTED, None);
    assert_dump_covers(QUINE, None);
    assert_dump_covers(V4_SIGNED_ENCRYPTED, Some(V4_SESSION_KEY));
    assert_dump_covers(GNUPG_OCB, Some(GNUPG_OCB_SESSION_KEY));
    assert_dump_covers(PARTIAL_LENGTHS, Some(PARTIAL_LENGTHS_SESSION_KEY));
}

#[test]
fn every_byte_is_covered_when_data_is_cut_off() {
    for input in SMALL_FIXTURES {
        for block in split_blocks(input) {
            for len in 1..block.bytes.len() {
                assert_dump_covers(&block.bytes[..len], None);
            }
        }
    }
    for len in (1..PARTIAL_LENGTHS.len()).step_by(499) {
        assert_dump_covers(&PARTIAL_LENGTHS[..len], None);
    }
}

#[test]
fn every_byte_is_covered_when_data_is_corrupted() {
    for input in SMALL_FIXTURES {
        for block in split_blocks(input) {
            let mut bytes = block.bytes.to_vec();
            for index in 0..bytes.len() {
                let original = bytes[index];
                for corrupted in [0, original ^ 0x80, original.wrapping_add(1), 0xff] {
                    bytes[index] = corrupted;
                    assert_dump_covers(&bytes, None);
                }
                bytes[index] = original;
            }
        }
    }
}

#[test]
fn intact_data_has_no_warnings() {
    for input in SMALL_FIXTURES {
        let dump = setup_dump(input, None);
        assert!(warnings(&dump).is_empty(), "{:?}", warnings(&dump));
    }
    let dump = setup_dump(V4_SIGNED_ENCRYPTED, Some(V4_SESSION_KEY));
    assert!(warnings(&dump).is_empty(), "{:?}", warnings(&dump));
}

#[test]
fn fingerprints_agree_with_rpgp() {
    let (v4, _) = SignedSecretKey::from_armor_single(V4_STUB_KEY).unwrap();
    let (v6, _) = SignedSecretKey::from_armor_single(V6_SECRET_KEY).unwrap();
    for (input, key) in [(V4_STUB_KEY, v4), (V6_SECRET_KEY, v6)] {
        let key = SignedPublicKey::from(key);
        let subkeys = key.public_subkeys.iter();
        let mut expected = vec![key.primary_key.fingerprint()];
        expected.extend(subkeys.map(|subkey| subkey.fingerprint()));
        let expected = expected.iter().map(|id| hex::encode_upper(id.as_bytes()));

        let dump = setup_dump(input, None);
        let actual = find(&dump, "Fingerprint").into_iter().map(text);
        assert_eq!(actual.collect::<Vec<_>>(), expected.collect::<Vec<_>>());
    }
}

#[test]
fn session_key_reveals_the_message() {
    for (input, session_key) in [
        (V4_SIGNED_ENCRYPTED, V4_SESSION_KEY),
        (GNUPG_OCB, GNUPG_OCB_SESSION_KEY),
        (PARTIAL_LENGTHS, PARTIAL_LENGTHS_SESSION_KEY),
    ] {
        let dump = setup_dump(input, Some(session_key));
        let literals = find(&dump, "Literal Data");
        assert_eq!(literals.len(), 1);
        assert!(text(literals[0]).ends_with("17200 bytes"));
    }
}

#[test]
fn session_key_reveals_a_message_for_two_recipients() {
    assert_dump_covers(V4_TWO_RECIPIENTS, Some(TWO_RECIPIENTS_SESSION_KEY));
    let dump = setup_dump(V4_TWO_RECIPIENTS, Some(TWO_RECIPIENTS_SESSION_KEY));
    let recipients = find(&dump, "Public Key Encrypted Session Key");
    assert_eq!(recipients.len(), 2);
    assert!(text(recipients[0]).contains("1D777619BE310D79"));
    assert!(text(recipients[1]).contains("9185878E4FCD74C0"));
    assert_eq!(find(&dump, "Literal Data").len(), 1);
    assert!(warnings(&dump).is_empty());
}

#[test]
fn session_key_reveals_a_post_quantum_message() {
    assert_dump_covers(PQC_ENCRYPTED, Some(PQC_SESSION_KEY));
    let dump = setup_dump(PQC_ENCRYPTED, Some(PQC_SESSION_KEY));
    let data = find(&dump, "Data")[0];
    let packet = find(&dump, "Decrypted")[0].buffer.as_deref();
    assert_eq!(
        data.value.render(packet.unwrap(), usize::MAX),
        "\"Testing\\n\""
    );
    assert_eq!(find(&dump, "Signature").len(), 1);
    assert!(warnings(&dump).is_empty());
}

#[test]
fn session_key_reveals_a_v6_message() {
    let (key, _) = SignedSecretKey::from_armor_single(V6_SECRET_KEY).unwrap();
    let blocks = split_blocks(V6_ENCRYPTED);
    let mut packets = PacketParser::new(&blocks[0].bytes[..]);
    let Packet::PublicKeyEncryptedSessionKey(pkesk) = packets.next().unwrap().unwrap() else {
        panic!("the message starts with another packet");
    };
    let subkey = &key.secret_subkeys[0].key;
    let session_key = subkey.decrypt(&Password::empty(), pkesk.values().unwrap(), EskType::V6);
    let session_key = session_key.unwrap().unwrap();
    let PlainSessionKey::V6 { key } = &session_key else {
        panic!("the session key has another version");
    };

    let session_key = hex::encode(key.as_ref());
    assert_dump_covers(V6_ENCRYPTED, Some(&session_key));
    let dump = setup_dump(V6_ENCRYPTED, Some(&session_key));
    assert_eq!(find(&dump, "Literal Data").len(), 1);
    assert!(warnings(&dump).is_empty());
}

#[test]
fn cipher_of_a_bare_session_key_is_inferred() {
    let (_, bare) = PARTIAL_LENGTHS_SESSION_KEY.split_once(':').unwrap();
    let dump = setup_dump(PARTIAL_LENGTHS, Some(bare));
    assert_eq!(find(&dump, "Decrypted")[0].aside, "with Camellia-192");
}

#[test]
fn unsuitable_session_key_is_reported() {
    for input in [
        V4_SIGNED_ENCRYPTED,
        V6_ENCRYPTED,
        GNUPG_OCB,
        PARTIAL_LENGTHS,
    ] {
        for len in [1, 16, 24, 32, 64] {
            let dump = setup_dump(input, Some(&"00".repeat(len)));
            assert_eq!(find(&dump, "Decryption").len(), 1, "{len} bytes");
        }
    }
}

#[test]
fn password_reveals_the_message() {
    for (input, message) in [(V4_PASSWORD, "hello world"), (V6_PASSWORD, "Hello, world!")] {
        let dump = setup_dump_with_password(input, "password");
        assert!(warnings(&dump).is_empty(), "{:?}", warnings(&dump));
        let outline = Outline::new(&dump);
        let mut entries = outline.entries.iter();
        let data =
            entries.find(|entry| entry.node.kind == Kind::Field && entry.node.label == "Data");
        assert_eq!(outline.value(data.unwrap(), 100), format!("\"{message}\""));
    }
}

#[test]
fn password_reveals_the_secret_keys() {
    let (key, _) = SignedSecretKey::from_armor_single(V4_LOCKED_KEY).unwrap();
    let mut expected = Vec::new();
    let unlocked = key.primary_key.unlock(&"ecc".into(), |_, secret| {
        secret.to_writer(&mut expected, KeyVersion::V6)
    });
    unlocked.unwrap().unwrap();

    let dump = setup_dump_with_password(V4_LOCKED_KEY, "ecc");
    assert!(warnings(&dump).is_empty(), "{:?}", warnings(&dump));
    let decrypted = find(&dump, "Decrypted");
    assert_eq!(decrypted.len(), 2);
    assert_eq!(decrypted[0].buffer.as_ref(), Some(&expected));
    assert_eq!(find(&dump, "Secret scalar").len(), 2);
}

#[test]
fn wrong_password_is_reported() {
    for (input, locks) in [(V4_PASSWORD, 1), (V6_PASSWORD, 1), (V4_LOCKED_KEY, 2)] {
        let dump = setup_dump_with_password(input, "wrong");
        assert!(find(&dump, "Decrypted").is_empty());
        let labels = warnings(&dump).into_iter().map(|node| node.label);
        assert_eq!(labels.collect::<Vec<_>>(), vec!["Password"; locks]);
    }
}

#[test]
fn packets_that_contain_themselves_end() {
    let dump = setup_dump(QUINE, None);
    assert_eq!(find(&dump, "Nesting").len(), 1);
}

#[test]
fn damaged_armor_still_shows_the_packets() {
    let armor = String::from_utf8(V4_STUB_KEY.to_vec()).unwrap();
    let packet_count = |dump: &[Node]| find(dump, "Fingerprint").len();
    let expected = packet_count(&setup_dump(V4_STUB_KEY, None));

    let (data, _) = armor.rsplit_once("\n=").unwrap();
    let wrong_checksum = format!("{data}\n=AAAA\n-----END PGP PRIVATE KEY BLOCK-----\n");
    let dump = setup_dump(wrong_checksum.as_bytes(), None);
    assert_eq!(packet_count(&dump), expected);
    assert_eq!(warnings(&dump)[0].label, "Checksum");

    let dump = setup_dump(data.as_bytes(), None);
    assert_eq!(packet_count(&dump), expected);
    assert_eq!(warnings(&dump)[0].label, "Armor");
}

#[test]
fn text_around_armor_is_skipped() {
    let input = [b"Hi,\nsee below\n", V4_STUB_KEY, b"\nBye\n", V6_SECRET_KEY].concat();
    assert_eq!(split_blocks(&input).len(), 2);
}

#[test]
fn cleartext_signature_is_separate_from_its_text() {
    let blocks = split_blocks(V6_CLEARTEXT_SIGNED);
    let titles = blocks.iter().map(|block| block.armor.as_deref());
    assert_eq!(
        titles.collect::<Vec<_>>(),
        [Some("SIGNED MESSAGE"), Some("SIGNATURE")]
    );
}

#[test]
fn signed_text_agrees_with_rpgp() {
    let message = std::str::from_utf8(V6_CLEARTEXT_SIGNED).unwrap();
    for input in [
        message.to_string(),
        message.replace('\n', "\r\n"),
        message.replace("hello world", "- - one\n- -----two\n\nthree"),
        message.replace("hello world", &"a long line\n".repeat(100)),
    ] {
        let (expected, _) = CleartextSignedMessage::from_string(&input).unwrap();
        let expected = expected.signed_text().replace("\r\n", "\\n");
        let dump = setup_dump(input.as_bytes(), None);
        let shown = find(&dump, "Text")[0]
            .value
            .render(&[], usize::MAX)
            .replace("\\r", "");
        assert_eq!(shown, format!("\"{expected}\""));
    }
}

#[test]
fn unhashed_subpackets_cannot_replace_the_signed_ones() {
    let signed: [(u8, &[u8]); 2] = [(2, &[0x65, 0, 0, 0]), (16, &[0x11; 8])];
    let forged: [(u8, &[u8]); 2] = [(2, &[0x10, 0, 0, 0]), (33, &[4; 21])];
    let dump = setup_signature(&signed, &forged);
    assert_eq!(
        text(find(&dump, "Signature")[0]),
        "v4, positive certification, by 1111111111111111, 2023-09-12"
    );

    let dump = setup_signature(&[], &forged);
    assert_eq!(
        text(find(&dump, "Signature")[0]),
        "v4, positive certification, by 0404040404040404"
    );
}

#[test]
fn every_key_server_preference_is_shown() {
    for (flags, expected) in [
        (&[0x80][..], "no modify"),
        (&[0x81], "unknown bit 0, no modify"),
        (&[0x80, 1], "no modify, unknown bit 8"),
    ] {
        let dump = setup_signature(&[(23, flags)], &[]);
        assert_eq!(text(find(&dump, "Key server preferences")[0]), expected);
    }
}

#[test]
fn sensitive_revocation_key_is_marked() {
    for (class, expected) in [(0x80, "11 RSA"), (0xc0, "11 RSA, sensitive")] {
        let value = [&[class, 1][..], &[0x11; 20]].concat();
        let dump = setup_signature(&[(12, &value)], &[]);
        assert!(text(find(&dump, "Revocation key")[0]).ends_with(expected));
    }
}

#[test]
fn longer_subpacket_length_than_needed_is_shown() {
    let short = vec![5, 2, 0x65, 0, 0, 0];
    let long = vec![255, 0, 0, 0, 5, 2, 0x65, 0, 0, 0];
    for (subpacket, expected) in [(short, ""), (long, "length in 5 bytes")] {
        let dump = setup_signature_with([subpacket, Vec::new()]);
        assert_eq!(find(&dump, "Created")[0].aside, expected);
    }
}

#[test]
fn image_starts_where_its_header_ends() {
    for (header, len) in [([16, 0, 1, 1], 16), ([20, 0, 2, 9], 20)] {
        let mut body = vec![1 + len as u8 + 3, 1];
        body.extend(header);
        body.resize(2 + len, 0);
        body.extend([0xff, 0xd8, 0xff]);
        let dump = setup_dump(&setup_packet(17, &body), None);
        assert_eq!(find(&dump, "Data")[0].span, 4 + len..7 + len);
        let format = find(&dump, "Format").into_iter().map(text);
        let expected = if len == 16 { vec!["JPEG (1)"] } else { vec![] };
        assert_eq!(format.collect::<Vec<_>>(), expected);
    }
}

#[test]
fn short_first_chunk_is_reported() {
    for (exponent, warning_count) in [(8, 1), (9, 0)] {
        let len = 1 << exponent;
        let mut packet = vec![0xc0 | 11, 0xe0 | exponent, b'b'];
        packet.resize(2 + len, 0);
        packet.extend([1, 0]);
        let dump = setup_dump(&packet, None);
        let literal = find(&dump, "Literal Data")[0];
        assert!(literal.aside.ends_with(&format!("the first of {len}")));
        assert_eq!(warnings(&dump).len(), warning_count);
        assert_eq!(
            PacketParser::new(&packet[..]).next().unwrap().is_err(),
            warning_count == 1
        );
    }
}

#[test]
fn legacy_and_regular_25519_keys_agree_with_rpgp() {
    let (legacy, _) = SignedPublicKey::from_armor_single(V4_PUBLIC_KEY).unwrap();
    let PublicParams::EdDSALegacy(EddsaLegacyPublicParams::Ed25519 { key: signing }) =
        legacy.primary_key.public_params()
    else {
        panic!("the primary key has another algorithm");
    };
    let PublicParams::ECDH(ecdh) = legacy.public_subkeys[0].key.public_params() else {
        panic!("the subkey has another algorithm");
    };
    let EcdhPublicParamsCurve::Curve25519Legacy { p: encryption } = &ecdh.curve_params else {
        panic!("the subkey has another curve");
    };
    let dump = setup_dump(V4_PUBLIC_KEY, None);
    let points = find(&dump, "Point");
    for (point, expected) in points
        .iter()
        .zip([signing.as_bytes(), encryption.as_bytes()])
    {
        assert_eq!(point.aside, "native, with prefix 40");
        let bytes = dump[0].buffer.as_deref().unwrap();
        assert_eq!(
            &bytes[point.children.last().unwrap().span.clone()],
            expected
        );
        assert_eq!(bytes[point.span.start + 2], 0x40);
    }
    assert_eq!(points.len(), 2);

    let (regular, _) = SignedSecretKey::from_armor_single(V6_SECRET_KEY).unwrap();
    let PublicParams::Ed25519(signing) = regular.primary_key.public_params() else {
        panic!("the primary key has another algorithm");
    };
    let PublicParams::X25519(encryption) = regular.secret_subkeys[0].key.public_params() else {
        panic!("the subkey has another algorithm");
    };
    let dump = setup_dump(V6_SECRET_KEY, None);
    let bytes = dump[0].buffer.as_deref().unwrap();
    let key = |label| &bytes[find(&dump, label)[0].span.clone()];
    assert_eq!(key("Ed25519 key"), signing.key.as_bytes());
    assert_eq!(key("X25519 key"), encryption.key.as_bytes());
}

#[test]
fn user_id_cannot_control_the_terminal() {
    let input = setup_packet(13, "Al\u{1b}[31mice\u{202e}\n".as_bytes());
    let text = setup_text(&input, false, false);
    assert!(text.contains(r#""Al\u{1b}[31mice\u{202e}\n""#), "{text}");
}

#[test]
fn packet_that_rpgp_rejects_is_still_dissected() {
    let mut body = vec![4, 0, 0, 0, 0, 27];
    body.extend([0xff; 32]);
    body.push(0);
    let dump = setup_dump(&setup_packet(6, &body), None);
    assert_eq!(find(&dump, "Ed25519 key").len(), 1);
    assert_eq!(find(&dump, "Unparsed").len(), 1);
    assert_eq!(warnings(&dump)[0].label, "rPGP rejects this");
}

#[test]
fn version_6_key_with_usage_255_has_no_s2k_length() {
    let public = [&[6, 0, 0, 0, 0, 27, 0, 0, 0, 32][..], &[2; 32]].concat();
    let body = [&public[..], &[255, 19, 9, 0, 8], &[1; 16], &[3; 34]].concat();
    let dump = setup_dump(&setup_packet(5, &body), None);
    assert!(find(&dump, "S2K length").is_empty());
    assert_eq!(find(&dump, "IV")[0].span.len(), 16);
    assert_eq!(find(&dump, "Encrypted secret key")[0].span.len(), 34);
}

#[test]
fn version_5_key_has_an_iv_of_the_block_size() {
    let body = [
        &[5, 0, 0, 0, 0, 27, 0, 0, 0, 32][..],
        &[2; 32],
        &[253, 20, 9, 2, 0, 8],
        &[1; 16],
        &[0, 0, 0, 48],
        &[3; 48],
    ]
    .concat();
    let dump = setup_dump(&setup_packet(5, &body), None);
    assert_eq!(find(&dump, "IV")[0].span.len(), 16);
    assert_eq!(find(&dump, "Encrypted secret key")[0].span.len(), 48);
}

#[test]
fn packets_look_the_same_wherever_they_start_without_offsets() {
    let render = |input: &[u8], offsets| {
        let options = TextOptions {
            hex: false,
            full: true,
            mpis: false,
            offsets,
            color: false,
            width: 120,
            secrets: &Secrets::default(),
        };
        let mut out = Vec::new();
        write_block(&mut out, &split_blocks(input)[0], &options).unwrap();
        String::from_utf8(out).unwrap()
    };
    let moved = [&setup_packet(13, b"Alice"), V4_SIGNED].concat();
    assert!(render(&moved, false).ends_with(&render(V4_SIGNED, false)));
    assert!(!render(&moved, true).ends_with(&render(V4_SIGNED, true)));
}

#[test]
fn empty_input_does_not_fail() {
    let mut command = Command::new(env!("CARGO_BIN_EXE_pgp-dump"));
    let output = command.stdin(Stdio::null()).output().unwrap();
    assert!(output.status.success());
    assert!(output.stdout.is_empty());
}

#[test]
fn text_with_bytes_shows_all_of_them() {
    let blocks = split_blocks(V6_SECRET_KEY);
    let options = TextOptions {
        hex: true,
        full: true,
        mpis: false,
        offsets: true,
        color: false,
        width: 120,
        secrets: &Secrets::default(),
    };
    let mut out = Vec::new();
    write_block(&mut out, &blocks[0], &options).unwrap();
    let text = String::from_utf8(out).unwrap();
    let digits = text.lines().filter_map(|line| {
        let is_offset = line.get(..8)?.bytes().all(|byte| byte.is_ascii_hexdigit());
        is_offset.then(|| line.chars().skip(10).take(24).collect::<String>())
    });
    let digits = digits.collect::<String>().replace(' ', "");
    assert_eq!(digits, hex::encode(&blocks[0].bytes));
}

#[test]
fn fields_in_the_summary_are_left_out_unless_asked_for() {
    let has_version_field = |hex, full| {
        let text = setup_text(V4_STUB_KEY, hex, full);
        assert!(text.contains("Secret Key  v4, "), "{text}");
        text.contains("─ Version ")
    };
    assert!(!has_version_field(false, false));
    assert!(has_version_field(true, false));
    assert!(has_version_field(false, true));
}

#[test]
fn mpi_parts_are_shown_only_on_request() {
    let last_digits = "1940322eff97176a";
    for (hex, full) in [(false, false), (true, false), (false, true), (true, true)] {
        let without = setup_text_with(V4_TWO_RECIPIENTS, hex, full, false);
        assert!(!without.contains("in 256 bytes"), "{without}");
        let with = setup_text_with(V4_TWO_RECIPIENTS, hex, full, true);
        assert!(with.contains("2048 bits in 256 bytes"), "{with}");
    }
    assert!(!setup_text(V4_TWO_RECIPIENTS, false, false).contains(last_digits));
    assert!(setup_text_with(V4_TWO_RECIPIENTS, false, false, true).contains(last_digits));
}

#[test]
fn point_is_split_by_its_format() {
    let labels = |input| {
        let dump = setup_dump(input, None);
        let children = find(&dump, "Point")[0].children.iter();
        let parts = children.map(|part| (part.label, part.span.len()));
        parts.collect::<Vec<_>>()
    };
    let uncompressed = [("Length", 2), ("Format", 1), ("x", 32), ("y", 32)];
    assert_eq!(labels(V4_LOCKED_KEY), uncompressed);
    let native = [("Length", 2), ("Format", 1), ("Value", 32)];
    assert_eq!(labels(V4_PUBLIC_KEY), native);
}

#[test]
fn small_mpi_is_also_shown_in_decimal() {
    let mut body = vec![4, 0, 0, 0, 0, 1];
    body.extend([0, 128]);
    body.extend([0xff; 16]);
    body.extend([0, 17, 1, 0, 1]);
    let text = setup_text_with(&setup_packet(6, &body), false, false, true);
    assert!(text.contains("010001  65537 in decimal"), "{text}");
    assert_eq!(text.matches("in decimal").count(), 1, "{text}");
}
