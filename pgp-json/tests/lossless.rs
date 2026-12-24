use std::{fs, path::Path};

use pgp_json::{Document, Packets, octets_to_json};
use serde_json::Value;

fn assert_lossless(octets: &[u8]) -> Value {
    let json = serde_json::to_string(&Document::new(Packets::new(octets))).unwrap();
    let document = serde_json::from_str::<Document>(&json).unwrap();
    assert!(document.encode().as_deref() == Ok(octets), "{json}");
    serde_json::from_str(&json).unwrap()
}

fn first_packet(octets: &[u8]) -> Value {
    assert_lossless(octets)["packets"][0].clone()
}

fn setup_user_id(text: &[u8]) -> Vec<u8> {
    [&[0xcd, text.len() as u8], text].concat()
}

fn setup_signature(subpacket_len: usize, size: usize) -> Vec<u8> {
    let length = match size {
        1 => vec![subpacket_len as u8],
        2 => ((subpacket_len - 192 + (192 << 8)) as u16)
            .to_be_bytes()
            .into(),
        _ => [&[255][..], &(subpacket_len as u32).to_be_bytes()].concat(),
    };
    let subpacket = [&length[..], &[100], &vec![0; subpacket_len - 1]].concat();
    let count = (subpacket.len() as u16).to_be_bytes();
    let body = [&[4, 0, 27, 8], &count[..], &subpacket, &[0; 68]].concat();
    [&[0xc2, 255], &(body.len() as u32).to_be_bytes()[..], &body].concat()
}

#[test]
fn damaged_packets_are_lossless() {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("../pgp-dump/tests/fixtures");
    let mut random = 1_u64;
    let mut count = 0;
    for file in fs::read_dir(folder).unwrap() {
        let mut octets = fs::read(file.unwrap().path()).unwrap();
        if octets.starts_with(b"-----") {
            octets = dearmor(&octets);
        }
        assert_lossless(&octets);
        for _ in 0..200 {
            let mut damaged = octets.clone();
            for _ in 0..3 {
                random = random.wrapping_mul(6364136223846793005).wrapping_add(1);
                let position = (random >> 33) as usize % damaged.len();
                damaged[position] = (random >> 24) as u8;
            }
            damaged.truncate((random >> 20) as usize % (damaged.len() * 2) + 1);
            assert_lossless(&damaged);
            count += 1;
        }
    }
    assert!(count >= 15 * 200);
}

fn dearmor(text: &[u8]) -> Vec<u8> {
    use base64::{Engine, prelude::BASE64_STANDARD};
    let text = String::from_utf8_lossy(text).replace('\r', "");
    let (_, block) = text.rsplit_once("-----BEGIN PGP ").unwrap();
    let (_, body) = block.split_once("\n\n").unwrap();
    let (body, _) = body.split_once("-----END").unwrap();
    let lines = body.lines().filter(|line| !line.starts_with('='));
    BASE64_STANDARD.decode(lines.collect::<String>()).unwrap()
}

#[test]
fn texts_that_json_or_databases_do_not_accept_have_a_body() {
    let texts = ["a\0", "\u{fffe}", "\u{fdd0}", "\u{1ffff}"];
    for text in texts.map(str::as_bytes).into_iter().chain([&b"\xff"[..]]) {
        let packet = first_packet(&setup_user_id(text));
        assert!(packet["body"].is_string(), "{packet}");
    }
    for text in ["", "\n", "\u{e4}", "\u{1f600}"] {
        assert_eq!(
            first_packet(&setup_user_id(text.as_bytes()))["userId"],
            text
        );
    }
}

#[test]
fn only_subpackets_of_signatures_have_a_critical_bit() {
    let attribute = first_packet(&[0xd1, 3, 2, 0x81, 7]);
    assert_eq!(attribute["subpackets"][0]["type"]["code"], 0x81);
    assert_eq!(attribute["subpackets"][0].get("critical"), None);

    let body = [&[4, 0, 27, 8, 0, 3, 2, 0x81, 7, 0, 0][..], &[0; 66]].concat();
    let signature = first_packet(&[&[0xc2, body.len() as u8], &body[..]].concat());
    assert_eq!(signature["hashedSubpackets"][0]["type"]["code"], 1);
    assert_eq!(signature["hashedSubpackets"][0]["critical"], true);
}

#[test]
fn version_6_keys_with_usage_255_have_a_body() {
    let public = [&[6, 0, 0, 0, 0, 27, 0, 0, 0, 32][..], &[2; 32]].concat();
    let parameters = [&[9, 0, 8][..], &[1; 16]].concat();
    let body = [&public[..], &[255, 19], &parameters, &[3; 34]].concat();
    let packet = first_packet(&[&[0xc5, body.len() as u8], &body[..]].concat());
    assert_eq!(packet["body"], octets_to_json(&body));
}

#[test]
fn version_5_keys_have_an_iv_of_the_block_size() {
    for (version, iv_len) in [(4, 15), (5, 16)] {
        let parameters = [&[9, 2, 0, 8][..], &vec![1; iv_len]].concat();
        let body = match version {
            4 => [
                &[4, 0, 0, 0, 0, 27][..],
                &[2; 32],
                &[253],
                &parameters,
                &[3; 48],
            ]
            .concat(),
            _ => [
                &[5, 0, 0, 0, 0, 27, 0, 0, 0, 32][..],
                &[2; 32],
                &[253, parameters.len() as u8],
                &parameters,
                &[0, 0, 0, 48],
                &[3; 48],
            ]
            .concat(),
        };
        let packet = first_packet(&[&[0xc5, body.len() as u8], &body[..]].concat());
        let iv = packet["protection"]["iv"].as_str().unwrap();
        assert_eq!(iv, octets_to_json(&vec![1; iv_len]), "version {version}");
        assert_eq!(packet["encryptedSecretKey"], octets_to_json(&[3; 48]));
    }
}

#[test]
fn unusual_lengths_of_subpackets_are_kept() {
    let lengths = [
        (150, 1),
        (191, 1),
        (192, 2),
        (8383, 2),
        (8384, 2),
        (16319, 2),
        (16320, 5),
    ];
    for (len, size) in lengths {
        let packet = first_packet(&setup_signature(len, size));
        assert_eq!(packet["hashedSubpackets"][0].get("lengthSize"), None);
        if size < 5 {
            let packet = first_packet(&setup_signature(len, 5));
            assert_eq!(packet["hashedSubpackets"][0]["lengthSize"], 5);
        }
    }
}

#[test]
fn signatures_below_16_levels_have_a_body() {
    let mut signature = [&[4, 0, 27, 8, 0, 0, 0, 0, 0, 0][..], &[0; 64]].concat();
    for _ in 0..40 {
        let subpacket_len = signature.len() + 1;
        let length = [&[255][..], &(subpacket_len as u32).to_be_bytes()].concat();
        let area_len = (length.len() + subpacket_len) as u16;
        signature = [
            &[4, 0, 27, 8][..],
            &area_len.to_be_bytes(),
            &length,
            &[32],
            &signature,
            &[0; 68],
        ]
        .concat();
    }
    let packet = [
        &[0xc2, 255],
        &(signature.len() as u32).to_be_bytes()[..],
        &signature,
    ]
    .concat();
    let packet = first_packet(&packet);
    let mut subpacket = &packet["hashedSubpackets"][0];
    let mut depth = 0;
    while let Some(signature) = subpacket.get("signature") {
        subpacket = &signature["hashedSubpackets"][0];
        depth += 1;
    }
    assert_eq!(depth, 16);
    assert!(subpacket["body"].is_string());
}
