# pgp-json

Converts OpenPGP packets to JSON and back, without losing an octet.

[SPEC.md](SPEC.md) defines the format. Every sequence of octets has a JSON form, also damaged
packets and packets of unknown types.

## Convert packets to JSON

```rust
use pgp_json::{Document, Packets};

let octets = b"\xcd\x05Alice";
let document = Document::new(Packets::new(octets));
let json = serde_json::to_string(&document)?;
assert_eq!(
    json,
    r#"{"formatVersion":1,"packets":[{"type":{"code":13,"name":"User ID"},"userId":"Alice"}]}"#
);
# Ok::<_, serde_json::Error>(())
```

`Packets` converts one packet at a time, so a large file does not have to fit in memory as JSON. The
octets are without ASCII armor. [`pgp-dump --json`](https://github.com/rpgp/cli/tree/main/pgp-dump)
removes the armor, and also shows what is inside compressed and encrypted data.

`to_text` lays the JSON out for people, as in the examples of the specification.

## Convert JSON to packets

```rust
use pgp_json::Document;

let json = r#"{ "formatVersion": 1, "packets": [{ "type": { "code": 13 }, "userId": "Alice" }] }"#;
let document = serde_json::from_str::<Document>(json)?;
assert_eq!(document.encode()?, b"\xcd\x05Alice");
# Ok::<_, Box<dyn std::error::Error>>(())
```

`encode` rejects a document that cannot give back the right octets, and names the place of the
error.

## What is missing

These parts of the format are optional, and the crate does not write them yet:

- `certificates`, with user IDs, subkeys and their status
- `omitted`, for content that is left out. `encode` rejects documents that have it.
- Less detail, with a `body` for all packets, subpackets or key material

The specification recommends that a reader rejects objects with duplicate names. The crate does not do
this inside of packets, and uses the last value.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.
