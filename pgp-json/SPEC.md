# OpenPGP packets in JSON

Status: draft. Until `pgp-json` 1.0 is released, the format can change without a new format version.

## 1. Purpose

This document defines a JSON format for OpenPGP packets. A program can convert packets to JSON and back without losing an octet, and people can read, compare and edit the JSON.

The format has three goals:

- **Lossless.** Every sequence of octets has a JSON form, and converting it back gives the same octets. This includes damaged packets and packets of unknown types.
- **Readable.** Values have their meaning, such as `"2019-01-22T11:56:25Z"`, and codes have names.
- **Predictable.** The same octets give the same JSON, whichever program writes it. Only names, computed values and the armor can differ.

The format describes what packets contain. A document can also describe the ASCII armor around them, but a reader does not need it to get the packets back. The format does not say whether a signature is valid, or whether packets are in an order that makes sense.

### 1.1 Terms

The key words MUST, MUST NOT, SHOULD and MAY have the meaning defined in BCP 14 ([RFC 2119], [RFC 8174]).

- A **writer** converts packets to JSON.
- A **reader** converts JSON to packets.
- A **member** is a name and its value in a JSON object.

Packets are defined in [RFC 9580], with post-quantum algorithms from [RFC 9980]. Version 5 packets and the OCB Encrypted Data packet are defined in [LibrePGP].

## 2. Document

A document is a JSON object ([RFC 8259]) that follows the restrictions of I-JSON ([RFC 7493]). It has these members:

| Member | Value | Present |
| --- | --- | --- |
| `formatVersion` | The number `1` | Always |
| `armor` | The ASCII armor around the packets (section 2.1) | Optional |
| `packets` | An array of packets (section 4), in the order of the octets | Always |

This is a document with a single User ID packet, for the octets `cd05416c696365`:

```json
{
  "formatVersion": 1,
  "packets": [{ "type": { "code": 13, "name": "User ID" }, "userId": "Alice" }]
}
```

### 2.1 Armor

`armor` is an object with these members:

| Member | Type | Present | Meaning |
| --- | --- | --- | --- |
| `type` | text | always | The words after `BEGIN PGP`, such as `PUBLIC KEY BLOCK` |
| `headers` | array of texts | if there are any | The lines of the armor headers, without line endings |
| `checksum` | octets | if there is one | The checksum in the armor, 3 octets, even if it is wrong |
| `text` or `data` | text or octets | for the type `SIGNED MESSAGE` | The text of a cleartext signed message (section 3.1) |

The text of a cleartext signed message is without dash escapes, and without the line ending before the signature. Its other line endings are those of the file.

The packets do not depend on the armor. A reader MUST NOT reject a document because of its `armor`.

### 2.2 Files with several blocks

A file can have several armored blocks. Each block gives a document of its own. A writer puts the documents one after another, in the order of the blocks, with a line feed after each.

A cleartext signed message gives two documents. The first has the type `SIGNED MESSAGE`, the text, and no packets. The second has the signature.

## 3. Values

The tables in this document use these types:

| Type | JSON | Example |
| --- | --- | --- |
| number | A whole number, without a fraction or an exponent | `4` |
| boolean | `true` for the octet 1, `false` for the octet 0 | `true` |
| octets | A string with two hexadecimal digits for each octet | `"59d0"` |
| text | A string with the characters that the octets encode in UTF-8 | `"Alice"` |
| time | A string with a UTC time as in [RFC 3339], without a fraction of a second | `"2019-01-22T11:56:25Z"` |
| MPI | The digits of a multiprecision integer as octets, without its bit count | `"010001"` |
| code | An object with a `code`, and optionally its `name` | `{ "code": 8, "name": "SHA2-256" }` |
| flags | An object with the `octets` of the flags, and optionally the `names` of those that are set | `{ "octets": "03", "names": ["certify", "sign"] }` |
| curve | An object with the `oid` of a curve, and optionally its `name` | `{ "oid": "1.3.132.0.34", "name": "NIST P-384" }` |

These rules apply to them:

- **Octets.** A writer MUST use lowercase digits. A reader MUST accept both cases. Key IDs and fingerprints are octets as well.
- **MPIs.** The first octet MUST NOT be zero, and the number zero is `""`. The bit count follows from the digits.
- **Names.** `name` and `names` are for people. A reader MUST ignore them. This document does not define them, so programs can use different ones. The examples have the names that `pgp-dump` uses. A writer SHOULD leave out the name of a code that it does not know. A flag without a name is `bit` and its position, such as `bit 12`, where bit 0 is the least significant bit of the first octet.

Octet counts are not in the JSON, because a reader can compute them. This applies to every count that [RFC 9580] and [LibrePGP] define inside a packet.

### 3.1 Text or data

Some content can be text or anything else, such as the content of a Literal Data packet. It is in one of two members:

- `text`, if the octets are valid UTF-8 without control characters. Tabs, line feeds and carriage returns are allowed. The control characters are U+0000 to U+001F and U+007F to U+009F.
- `data`, as octets, in all other cases.

A writer MUST choose the member by this rule. A reader MUST accept either one, but not both.

## 4. Packets

A packet is an object with these members:

| Member | Value | Present |
| --- | --- | --- |
| `type` | The packet type ID, as a code | Always, except with `raw` |
| `header` | How the header is encoded (section 4.1) | If it is not the default |
| The members of the type | Section 5 | If they can represent the packet |
| `body` | The body of the packet, as octets (section 4.2) | If the members of the type cannot |
| `raw` | Octets that are not a complete packet (section 4.3) | Instead of all other members except `computed` |
| `computed` | Values that a reader ignores (section 4.4) | Optional |

### 4.1 Header

By default, a header has the OpenPGP format, and its length takes the default number of octets:

| Format | Lengths and their default number of octets |
| --- | --- |
| OpenPGP | 1 octet up to 191, 2 octets up to 8383, and 5 octets above |
| Legacy | 1 octet up to 255, 2 octets up to 65535, and 4 octets above |

If a header differs from this, `header` is an object with these members:

| Member | Value | Present |
| --- | --- | --- |
| `format` | The string `"legacy"` | If the header has the Legacy format |
| `lengthSize` | How many octets the length takes: 1, 2 or 5 in the OpenPGP format, and 0, 1, 2 or 4 in the Legacy format | If it is not the default |
| `chunks` | An array with the lengths of all chunks except the last | If the packet has partial body lengths |

A `lengthSize` of 0 is an indeterminate length. Such a packet extends to the end of the data, so it MUST be the last one in its array.

With `chunks`, the contents are those of all chunks together. The last chunk holds what the others leave, and `lengthSize` describes its length.

### 4.2 Body

Three kinds of objects have either their own members or a `body`:

| Object | What `body` contains |
| --- | --- |
| A packet | Everything after the packet header |
| A subpacket (section 6) | Everything after the subpacket type |
| Key material (section 7) | All octets of the material |

A writer MUST use the members if they give back the same octets, and `body` if they do not. This happens if the version, type or algorithm is unknown, if a field is cut off, if a text is not valid UTF-8, or if a number is encoded in an unusual way.

A writer MUST use `body` for the smallest object that needs it. A signature with a damaged MPI, for example, has a `body` in its key material, and its other members stay readable.

An object MUST NOT have both a `body` and members of its own. The members `type`, `header`, `critical`, `lengthSize` and `computed` can be next to a `body`.

### 4.3 Raw octets

Some octets are not a complete packet: the first octet is below 0x80, a header is cut off, or fewer octets follow than the header promises. A writer MUST put everything from there to the end into a last entry with only `raw`, and optionally `computed`.

### 4.4 Computed values

`computed` is an object with values that are not in the packet itself. A reader MUST ignore it, whatever it contains. These members are defined:

| Member | Value |
| --- | --- |
| `fingerprint` | The fingerprint of a key, as octets |
| `keyId` | The key ID of a key, as octets |
| `packets` | The packets inside compressed data, or inside encrypted data that the writer can decrypt |
| `secretKey` | A secret key that the writer can decrypt, with the members of section 7.2 |
| `warnings` | An array of texts for people, such as why a packet has a `body`, that a program rejects the packet, or that a password is wrong |
| `offset` | Where the packet starts, as a number of octets. The first packet of an array starts at 0 |
| `length` | How many octets the packet takes, including its header |

A writer MAY add others.

## 5. Packet types

Packet types that are not in this section always have a `body`. These are the Symmetrically Encrypted Data (9), Marker (10), Trust (12), Modification Detection Code (19) and Padding (21) packets, and all private and unknown types.

Members are required, unless the table says otherwise. The number in parentheses is the packet type ID.

### 5.1 Public Key Encrypted Session Key (1)

| Member | Type | Versions | Meaning |
| --- | --- | --- | --- |
| `version` | number | all | 2, 3 or 6 |
| `keyId` | octets | 2, 3 | The key ID of the recipient |
| `recipient` | object | 6 | The `version` (number) and `fingerprint` (octets) of the recipient's key. It is absent for an anonymous recipient |
| `algorithm` | code | all | The public-key algorithm |
| `encryptedSessionKey` | key material | all | Section 7.4 |

### 5.2 Signature (2)

| Member | Type | Versions | Meaning |
| --- | --- | --- | --- |
| `version` | number | all | 2 to 6 |
| `signatureType` | code | all | The signature type |
| `created` | time | 2, 3 | When the signature was made |
| `keyId` | octets | 2, 3 | The key ID of the signer |
| `algorithm` | code | all | The public-key algorithm |
| `hash` | code | all | The hash algorithm |
| `hashedSubpackets` | array | 4 to 6 | Subpackets that the signature covers (section 6.1) |
| `unhashedSubpackets` | array | 4 to 6 | Subpackets that it does not cover (section 6.1) |
| `digestPrefix` | octets | all | The first two octets of the signed hash value |
| `salt` | octets | 6 | The salt |
| `signature` | key material | all | Section 7.3 |

### 5.3 Symmetric Key Encrypted Session Key (3)

| Member | Type | Versions | Meaning |
| --- | --- | --- | --- |
| `version` | number | all | 4, 5 or 6 |
| `cipher` | code | all | The symmetric cipher |
| `aead` | code | 5, 6 | The AEAD mode |
| `s2k` | object | all | How the key is derived from the password (section 5.12) |
| `iv` | octets | 5, 6 | The initialization vector |
| `encryptedSessionKey` | octets | all | The session key. It is `""` in a version 4 packet without one |
| `tag` | octets | 5, 6 | The authentication tag, 16 octets |

### 5.4 One-Pass Signature (4)

| Member | Type | Versions | Meaning |
| --- | --- | --- | --- |
| `version` | number | all | 3 or 6 |
| `signatureType` | code | all | The signature type |
| `hash` | code | all | The hash algorithm |
| `algorithm` | code | all | The public-key algorithm |
| `keyId` | octets | 3 | The key ID of the signer |
| `salt` | octets | 6 | The salt |
| `fingerprint` | octets | 6 | The fingerprint of the signer's key, 32 octets |
| `last` | boolean | all | `false` if another One-Pass Signature packet for the same data follows |

### 5.5 Public Key (6) and Public Subkey (14)

| Member | Type | Versions | Meaning |
| --- | --- | --- | --- |
| `version` | number | all | 2 to 6 |
| `created` | time | all | When the key was made |
| `expiresAfterDays` | number | 2, 3 | How many days the key is valid, or 0 if it does not expire |
| `algorithm` | code | all | The public-key algorithm |
| `publicKey` | key material | all | Section 7.1 |

### 5.6 Secret Key (5) and Secret Subkey (7)

These packets have all members of a public key (section 5.5), and the following ones:

| Member | Type | Present | Meaning |
| --- | --- | --- | --- |
| `protection` | object | always | How the secret key is protected |
| `secretKey` | key material | without encryption | Section 7.2 |
| `checksum` | octets | without encryption, versions 2 to 5 | The checksum of the secret key, 2 octets |
| `encryptedSecretKey` | octets | with encryption | Everything after the IV, including a checksum, hash or authentication tag |

`protection` has these members:

| Member | Type | Present | Meaning |
| --- | --- | --- | --- |
| `usage` | code | always | The S2K usage octet. 0 means that the secret key is not encrypted |
| `cipher` | code | usage 253 to 255 | The symmetric cipher. For other usages, the usage octet is the cipher |
| `aead` | code | usage 253 | The AEAD mode |
| `s2k` | object | usage 253 to 255 | How the key is derived from the password (section 5.12) |
| `iv` | octets | with encryption, except S2K type 101 | The initialization vector |

Two cases need a `body` for the whole packet. Before version 5, nothing in the packet says where a public key of an unknown algorithm ends. For an unknown cipher or AEAD mode, the size of the IV is not known.

### 5.7 Compressed Data (8)

| Member | Type | Meaning |
| --- | --- | --- |
| `algorithm` | code | The compression algorithm |
| `data` | octets | The compressed data |

The decompressed packets can be in `computed`. They cannot replace `data`, because compressing them again can give other octets.

### 5.8 Literal Data (11)

| Member | Type | Meaning |
| --- | --- | --- |
| `format` | code | The format of the content, where the code is the octet, such as 98 for `b` |
| `fileName` | text | The file name |
| `date` | time | The date, or `"1970-01-01T00:00:00Z"` if there is none |
| `text` or `data` | text or octets | The content (section 3.1) |

### 5.9 User ID (13)

| Member | Type | Meaning |
| --- | --- | --- |
| `userId` | text | The user ID |

### 5.10 User Attribute (17)

| Member | Type | Meaning |
| --- | --- | --- |
| `subpackets` | array | The attributes (section 6.2) |

### 5.11 Encrypted data (18, 20)

These are the Symmetrically Encrypted and Integrity Protected Data packet (18), and the OCB Encrypted Data packet (20).

| Member | Type | Present | Meaning |
| --- | --- | --- | --- |
| `version` | number | always | 1 or 2 for type 18, and 1 for type 20 |
| `cipher` | code | type 18 version 2, type 20 | The symmetric cipher |
| `aead` | code | type 18 version 2, type 20 | The AEAD mode |
| `chunkSize` | number | type 18 version 2, type 20 | The size of a chunk in octets: a power of two from 64 to 4194304 |
| `salt` | octets | type 18 version 2 | The salt, 32 octets |
| `iv` | octets | type 20 | The initialization vector |
| `data` | octets | always | The encrypted data, including all authentication tags |

### 5.12 String-to-key specifiers

An `s2k` object describes how a key is derived from a password. If a specifier does not fit into it, the whole packet has a `body`.

| Member | Type | S2K types | Meaning |
| --- | --- | --- | --- |
| `type` | code | all | 0, 1, 3, 4 or 101 |
| `hash` | code | 0, 1, 3, 101 | The hash algorithm |
| `salt` | octets | 1, 3, 4 | The salt: 16 octets for type 4, or else 8 |
| `octetCount` | number | 3 | How many octets are hashed, after decoding the count |
| `passes` | number | 4 | The number of passes |
| `parallelism` | number | 4 | The degree of parallelism |
| `memoryKiB` | number | 4 | The memory in KiB: a power of two up to 2147483648 |
| `mode` | code | 101 | 1 if the secret key is missing, or 2 if it is on a smart card |
| `serialNumber` | octets | 101 with mode 2 | The serial number of the smart card |

Type 101 is an extension of GnuPG for secret keys that are stored elsewhere.

## 6. Subpackets

A subpacket is an object with these members:

| Member | Type | Present | Meaning |
| --- | --- | --- | --- |
| `type` | code | always | The subpacket type, without the critical bit |
| `critical` | boolean | if it is `true` | Whether the critical bit is set |
| `lengthSize` | number | if it is not the default | How many octets the length takes: 1, 2 or 5 |
| Members of the type, or `body` | | always | Sections 6.1, 6.2 and 4.2 |

The default for a length is 1 octet up to 191, 2 octets up to 16319, and 5 octets above. This differs from packet headers, where two octets reach only up to 8383.

If the subpackets do not fill their area exactly, the whole packet has a `body`.

### 6.1 Signature subpackets

| Code | Subpacket | Members |
| --- | --- | --- |
| 2 | Signature Creation Time | `time` (time) |
| 3 | Signature Expiration Time | `seconds` (number) after the creation of the signature |
| 4 | Exportable Certification | `exportable` (boolean) |
| 5 | Trust Signature | `level` (number), `amount` (number) |
| 6 | Regular Expression | `text` (text), without the zero octet at the end |
| 7 | Revocable | `revocable` (boolean) |
| 9 | Key Expiration Time | `seconds` (number) after the creation of the key |
| 11 | Preferred Symmetric Ciphers for v1 SEIPD | `ciphers` (array of codes) |
| 12 | Revocation Key | `sensitive` (boolean), `algorithm` (code), `fingerprint` (octets) |
| 16 | Issuer Key ID | `keyId` (octets) |
| 20 | Notation Data | `flags` (flags, 4 octets), `notationName` (text), and the value as `text` or `data` (section 3.1) |
| 21 | Preferred Hash Algorithms | `hashes` (array of codes) |
| 22 | Preferred Compression Algorithms | `compressions` (array of codes) |
| 23 | Key Server Preferences | `flags` (flags) |
| 24 | Preferred Key Server | `text` (text) |
| 25 | Primary User ID | `primary` (boolean) |
| 26 | Policy URI | `text` (text) |
| 27 | Key Flags | `flags` (flags) |
| 28 | Signer's User ID | `text` (text) |
| 29 | Reason for Revocation | `reason` (code), `text` (text) |
| 30 | Features | `flags` (flags) |
| 31 | Signature Target | `algorithm` (code), `hash` (code), `digest` (octets) |
| 32 | Embedded Signature | `signature`, an object with the members of a Signature packet (section 5.2) |
| 33 | Issuer Fingerprint | `version` (number), `fingerprint` (octets) |
| 34 | Preferred AEAD Modes | `aeads` (array of codes) |
| 35 | Intended Recipient Fingerprint | `version` (number), `fingerprint` (octets) |
| 39 | Preferred AEAD Ciphersuites | `ciphersuites`, an array of objects with a `cipher` (code) and an `aead` (code) |

All other types have a `body`.

The class octet of a Revocation Key subpacket is 0xC0 if `sensitive` is `true`, and 0x80 if it is `false`. A subpacket with another class has a `body`.

### 6.2 User attribute subpackets

| Code | Subpacket | Members |
| --- | --- | --- |
| 1 | Image | `format` (code), `data` (octets) |

The members are for an image with a version 1 header whose reserved octets are zero. Other images and all other types have a `body`.

## 7. Key material

The members of key material depend on the public-key algorithm. Material of an unknown algorithm has a `body`, and so does material with octets after its last field.

Composite algorithms have a member for each of their parts, in the order of the octets. Members named after an algorithm, such as `ed25519`, are octets of a fixed size.

### 7.1 Public keys

| Algorithms | Members |
| --- | --- |
| RSA (1, 2, 3) | `n` (MPI), `e` (MPI) |
| Elgamal (16, 20) | `p` (MPI), `g` (MPI), `y` (MPI) |
| DSA (17) | `p` (MPI), `q` (MPI), `g` (MPI), `y` (MPI) |
| ECDH (18) | `curve` (curve), `point` (MPI), `kdf` |
| ECDSA (19), EdDSALegacy (22) | `curve` (curve), `point` (MPI) |
| X25519 (25) | `x25519` |
| X448 (26) | `x448` |
| Ed25519 (27) | `ed25519` |
| Ed448 (28) | `ed448` |
| ML-DSA-65+Ed25519 (30) | `ed25519`, `mlDsa65` |
| ML-DSA-87+Ed448 (31) | `ed448`, `mlDsa87` |
| SLH-DSA (32, 33, 34) | `slhDsa` |
| ML-KEM-768+X25519 (35) | `x25519`, `mlKem768` |
| ML-KEM-1024+X448 (36) | `x448`, `mlKem1024` |

`kdf` is an object with the `hash` (code) and the `cipher` (code) that ECDH uses to wrap a session key. It stands for the usual parameters with a reserved octet of 1. Material with other parameters has a `body`.

### 7.2 Secret keys

| Algorithms | Members |
| --- | --- |
| RSA (1, 2, 3) | `d` (MPI), `p` (MPI), `q` (MPI), `u` (MPI) |
| Elgamal (16, 20), DSA (17) | `x` (MPI) |
| ECDH (18), ECDSA (19), EdDSALegacy (22) | `secret` (MPI) |
| All others | The members of the public key |

The members of the other algorithms contain the secret key or its seed.

### 7.3 Signatures

| Algorithms | Members |
| --- | --- |
| RSA (1, 2, 3) | `s` (MPI) |
| Elgamal (16, 20), DSA (17), ECDSA (19), EdDSALegacy (22) | `r` (MPI), `s` (MPI) |
| Ed25519 (27) | `ed25519` |
| Ed448 (28) | `ed448` |
| ML-DSA-65+Ed25519 (30) | `ed25519`, `mlDsa65` |
| ML-DSA-87+Ed448 (31) | `ed448`, `mlDsa87` |
| SLH-DSA (32, 33, 34) | `slhDsa` |

### 7.4 Encrypted session keys

| Algorithms | Members |
| --- | --- |
| RSA (1, 2, 3) | `c` (MPI) |
| Elgamal (16, 20) | `c1` (MPI), `c2` (MPI) |
| ECDH (18) | `ephemeral` (MPI), `wrappedKey` (octets) |
| X25519 (25), X448 (26) | `ephemeral` (octets), `cipher` (code), `wrappedKey` (octets) |
| ML-KEM-768+X25519 (35) | `ephemeral` (octets), `mlKem768`, `cipher` (code), `wrappedKey` (octets) |
| ML-KEM-1024+X448 (36) | `ephemeral` (octets), `mlKem1024`, `cipher` (code), `wrappedKey` (octets) |

`cipher` is present in version 3 packets only. `c1` is the value g^k mod p, and `c2` contains the session key.

## 8. Conformance

### 8.1 Writers

- A writer MUST accept any octets.
- A writer MUST only write a document that gives back the octets it was made from. The simplest way to ensure this is to convert each object back, and to use a `body` if the result differs.
- A writer SHOULD write members in the order of the tables in this document. This makes documents easy to compare.
- A writer SHOULD limit how deeply it decompresses packets and parses embedded signatures.

### 8.2 Readers

A reader MUST reject a document in any of these cases, because it could not give back the right octets:

- The format version is unknown.
- A required member is missing.
- An object has a member that this document does not define. The exceptions are `armor` and `computed`, which can contain anything.
- A value has the wrong type or size, or cannot be encoded in its field. Examples are a time after `"2106-02-07T06:28:15Z"`, and an `octetCount` that no count octet stands for.
- A length does not fit into its `lengthSize`, or a chunk is not a power of two.

A reader MUST NOT depend on the order of members.

## 9. Security considerations

- **Secrets.** The JSON form of a secret key contains the same secrets as the key. `computed` can also contain decrypted data. Such a document needs the same protection as the original.
- **Trust.** The format does not verify anything. A name can contradict its code, and `computed` can contain wrong values. A program MUST NOT base decisions on them, and has to compute a fingerprint itself. No signature covers the armor headers.
- **Display.** Text comes from the packets, and anyone can put anything there. A program that shows it SHOULD escape control characters and characters that change the direction of text.
- **Resources.** Small compressed data can decompress to very large data, and it can contain itself. A writer SHOULD limit how much it decompresses.

## 10. Examples

The examples show complete documents. Converting the JSON gives the octets in the armor.

### 10.1 Signed message

This message has headers in the Legacy format.

```text
-----BEGIN PGP MESSAGE-----

kA0DAAgWE5VjaCoCDQoBy05iAFdqvvtJZiBvcHBvcnR1bml0eSBjYW1lIGRpc2d1
aXNlZCBhcyB0ZW1wdGF0aW9uLCBvbmUga25vY2sgd291bGQgYmUgZW5vdWdoLgqI
ewQAFggAIwUCV2q++xwccGF0cmljZS5sdW11bWJhQGV4YW1wbGUubmV0AAoJEBOV
Y2gqAg0KPSsA/i+iCfgwI9snylPJLs/4Cb68noU8T+JGDI45yxmXL91mAQDQxkQK
3t1MDiUMMSgFyv7AVv5f9Xmo+J2AmP6Xr3ftCg==
-----END PGP MESSAGE-----
```

```json
{
  "formatVersion": 1,
  "packets": [
    {
      "type": { "code": 4, "name": "One-Pass Signature" },
      "header": { "format": "legacy" },
      "version": 3,
      "signatureType": { "code": 0, "name": "binary document" },
      "hash": { "code": 8, "name": "SHA2-256" },
      "algorithm": { "code": 22, "name": "EdDSALegacy" },
      "keyId": "139563682a020d0a",
      "last": true
    },
    {
      "type": { "code": 11, "name": "Literal Data" },
      "format": { "code": 98, "name": "binary" },
      "fileName": "",
      "date": "2016-06-22T16:38:19Z",
      "text": "If opportunity came disguised as temptation, one knock would be enough.\n"
    },
    {
      "type": { "code": 2, "name": "Signature" },
      "header": { "format": "legacy" },
      "version": 4,
      "signatureType": { "code": 0, "name": "binary document" },
      "algorithm": { "code": 22, "name": "EdDSALegacy" },
      "hash": { "code": 8, "name": "SHA2-256" },
      "hashedSubpackets": [
        { "type": { "code": 2, "name": "Created" }, "time": "2016-06-22T16:38:19Z" },
        {
          "type": { "code": 28, "name": "Signer's user ID" },
          "text": "patrice.lumumba@example.net"
        }
      ],
      "unhashedSubpackets": [
        { "type": { "code": 16, "name": "Issuer key ID" }, "keyId": "139563682a020d0a" }
      ],
      "digestPrefix": "3d2b",
      "signature": {
        "r": "2fa209f83023db27ca53c92ecff809bebc9e853c4fe2460c8e39cb19972fdd66",
        "s": "d0c6440adedd4c0e250c312805cafec056fe5ff579a8f89d8098fe97af77ed0a"
      }
    }
  ]
}
```

### 10.2 Certificate

This is the version 6 certificate from appendix A.3 of [RFC 9580].

```text
-----BEGIN PGP PUBLIC KEY BLOCK-----

xioGY4d/4xsAAAAg+U2nu0jWCmHlZ3BqZYfQMxmZu52JGggkLq2EVD34laPCsQYf
GwoAAABCBYJjh3/jAwsJBwUVCg4IDAIWAAKbAwIeCSIhBssYbE8GCaaX5NUt+mxy
KwwfHifBilZwj2Ul7Ce62azJBScJAgcCAAAAAK0oIBA+LX0ifsDm185Ecds2v8lw
gyU2kCcUmKfvBXbAf6rhRYWzuQOwEn7E/aLwIwRaLsdry0+VcallHhSu4RN6HWaE
QsiPlR4zxP/TP7mhfVEe7XWPxtnMUMtf15OyA51YBM4qBmOHf+MZAAAAIIaTJINn
+eUBXbki+PSAld2nhJh/LVmFsS+60WyvXkQ1wpsGGBsKAAAALAWCY4d/4wKbDCIh
BssYbE8GCaaX5NUt+mxyKwwfHifBilZwj2Ul7Ce62azJAAAAAAQBIKbpGG2dWTX8
j+VjFM21J0hqWlEg+bdiojWnKfA5AQpWUWtnNwDEM0g12vYxoWM8Y81W+bHBw805
I8kWVkXU6vFOi+HWvv/ira7ofJu16NnoUkhclkUrk0mXubZvyl4GBg==
-----END PGP PUBLIC KEY BLOCK-----
```

```json
{
  "formatVersion": 1,
  "packets": [
    {
      "type": { "code": 6, "name": "Public Key" },
      "version": 6,
      "created": "2022-11-30T16:08:03Z",
      "algorithm": { "code": 27, "name": "Ed25519" },
      "publicKey": { "ed25519": "f94da7bb48d60a61e567706a6587d0331999bb9d891a08242ead84543df895a3" },
      "computed": {
        "fingerprint": "cb186c4f0609a697e4d52dfa6c722b0c1f1e27c18a56708f6525ec27bad9acc9",
        "keyId": "cb186c4f0609a697"
      }
    },
    {
      "type": { "code": 2, "name": "Signature" },
      "version": 6,
      "signatureType": { "code": 31, "name": "direct key" },
      "algorithm": { "code": 27, "name": "Ed25519" },
      "hash": { "code": 10, "name": "SHA2-512" },
      "hashedSubpackets": [
        {
          "type": { "code": 2, "name": "Created" },
          "critical": true,
          "time": "2022-11-30T16:08:03Z"
        },
        {
          "type": { "code": 11, "name": "Preferred ciphers for v1 SEIPD" },
          "ciphers": [{ "code": 9, "name": "AES-256" }, { "code": 7, "name": "AES-128" }]
        },
        {
          "type": { "code": 21, "name": "Preferred hashes" },
          "hashes": [
            { "code": 10, "name": "SHA2-512" },
            { "code": 14, "name": "SHA3-512" },
            { "code": 8, "name": "SHA2-256" },
            { "code": 12, "name": "SHA3-256" }
          ]
        },
        {
          "type": { "code": 22, "name": "Preferred compression" },
          "compressions": [{ "code": 0, "name": "uncompressed" }]
        },
        {
          "type": { "code": 27, "name": "Key flags" },
          "critical": true,
          "flags": { "octets": "03", "names": ["certify", "sign"] }
        },
        {
          "type": { "code": 30, "name": "Features" },
          "flags": { "octets": "09", "names": ["v1 SEIPD", "v2 SEIPD"] }
        },
        {
          "type": { "code": 33, "name": "Issuer fingerprint" },
          "version": 6,
          "fingerprint": "cb186c4f0609a697e4d52dfa6c722b0c1f1e27c18a56708f6525ec27bad9acc9"
        },
        {
          "type": { "code": 39, "name": "Preferred AEAD ciphersuites" },
          "ciphersuites": [
            { "cipher": { "code": 9, "name": "AES-256" }, "aead": { "code": 2, "name": "OCB" } },
            { "cipher": { "code": 7, "name": "AES-128" }, "aead": { "code": 2, "name": "OCB" } }
          ]
        }
      ],
      "unhashedSubpackets": [],
      "digestPrefix": "ad28",
      "salt": "103e2d7d227ec0e6d7ce4471db36bfc97083253690271498a7ef0576c07faae1",
      "signature": {
        "ed25519": "4585b3b903b0127ec4fda2f023045a2ec76bcb4f9571a9651e14aee1137a1d668442c88f951e33c4ffd33fb9a17d511eed758fc6d9cc50cb5fd793b2039d5804"
      }
    },
    {
      "type": { "code": 14, "name": "Public Subkey" },
      "version": 6,
      "created": "2022-11-30T16:08:03Z",
      "algorithm": { "code": 25, "name": "X25519" },
      "publicKey": { "x25519": "8693248367f9e5015db922f8f48095dda784987f2d5985b12fbad16caf5e4435" },
      "computed": {
        "fingerprint": "12c83f1e706f6308fe151a417743a1f033790e93e9978488d1db378da9930885",
        "keyId": "12c83f1e706f6308"
      }
    },
    {
      "type": { "code": 2, "name": "Signature" },
      "version": 6,
      "signatureType": { "code": 24, "name": "subkey binding" },
      "algorithm": { "code": 27, "name": "Ed25519" },
      "hash": { "code": 10, "name": "SHA2-512" },
      "hashedSubpackets": [
        {
          "type": { "code": 2, "name": "Created" },
          "critical": true,
          "time": "2022-11-30T16:08:03Z"
        },
        {
          "type": { "code": 27, "name": "Key flags" },
          "critical": true,
          "flags": { "octets": "0c", "names": ["encrypt communications", "encrypt storage"] }
        },
        {
          "type": { "code": 33, "name": "Issuer fingerprint" },
          "version": 6,
          "fingerprint": "cb186c4f0609a697e4d52dfa6c722b0c1f1e27c18a56708f6525ec27bad9acc9"
        }
      ],
      "unhashedSubpackets": [],
      "digestPrefix": "0401",
      "salt": "a6e9186d9d5935fc8fe56314cdb527486a5a5120f9b762a235a729f039010a56",
      "signature": {
        "ed25519": "516b673700c4334835daf631a1633c63cd56f9b1c1c3cd3923c9165645d4eaf14e8be1d6beffe2adaee87c9bb5e8d9e852485c96452b934997b9b66fca5e0606"
      }
    }
  ]
}
```

### 10.3 Message encrypted with a password

```text
-----BEGIN PGP MESSAGE-----

wz8GHQcCCwMIVqKY0vXjZFP/z8xcEWZO2520JZDX3EawckG2EsOBLP/76gDyNHsl
ZBEj+IeuYNT9YU4IN9gZ02zSaQIHAgYgpmH3MfyaMDK1YjMmAn46XY21dI6+/wsM
WRDQns3WQf+f04VidYA1vEl1TOG/P/+n2tCjuBBPUTPPQqQQCoPu9MobSAGohGv0
K82nyM6dZeIS8wHLzZj9yt5pSod61CRzI/boVw==
-----END PGP MESSAGE-----
```

```json
{
  "formatVersion": 1,
  "packets": [
    {
      "type": { "code": 3, "name": "Symmetric Key Encrypted Session Key" },
      "version": 6,
      "cipher": { "code": 7, "name": "AES-128" },
      "aead": { "code": 2, "name": "OCB" },
      "s2k": {
        "type": { "code": 3, "name": "iterated and salted" },
        "hash": { "code": 8, "name": "SHA2-256" },
        "salt": "56a298d2f5e36453",
        "octetCount": 65011712
      },
      "iv": "cfcc5c11664edb9db42590d7dc46b0",
      "encryptedSessionKey": "7241b612c3812cfffbea00f2347b2564",
      "tag": "1123f887ae60d4fd614e0837d819d36c"
    },
    {
      "type": { "code": 18, "name": "Symmetrically Encrypted and Integrity Protected Data" },
      "version": 2,
      "cipher": { "code": 7, "name": "AES-128" },
      "aead": { "code": 2, "name": "OCB" },
      "chunkSize": 4096,
      "salt": "20a661f731fc9a3032b5623326027e3a5d8db5748ebeff0b0c5910d09ecdd641",
      "data": "ff9fd38562758035bc49754ce1bf3fffa7dad0a3b8104f5133cf42a4100a83eef4ca1b4801a8846bf42bcda7c8ce9d65e212f301cbcd98fdcade694a877ad4247323f6e857"
    }
  ]
}
```

### 10.4 Locked secret key

This is the first packet of the locked key from appendix A.5 of [RFC 9580].

```text
-----BEGIN PGP PRIVATE KEY BLOCK-----

xYIGY4d/4xsAAAAg+U2nu0jWCmHlZ3BqZYfQMxmZu52JGggkLq2EVD34laP9JgkC
FARdb9ccngltHraRe25uHuyuAQQVtKipJ0+r5jL4dacGWSAheCWPpITYiyfyIOPS
3gIDyg8f7strd1OB4+LZsUhcIjOMpVHgmiY/IutJkulneoBY
-----END PGP PRIVATE KEY BLOCK-----
```

```json
{
  "formatVersion": 1,
  "packets": [
    {
      "type": { "code": 5, "name": "Secret Key" },
      "version": 6,
      "created": "2022-11-30T16:08:03Z",
      "algorithm": { "code": 27, "name": "Ed25519" },
      "publicKey": { "ed25519": "f94da7bb48d60a61e567706a6587d0331999bb9d891a08242ead84543df895a3" },
      "protection": {
        "usage": { "code": 253, "name": "AEAD" },
        "cipher": { "code": 9, "name": "AES-256" },
        "aead": { "code": 2, "name": "OCB" },
        "s2k": {
          "type": { "code": 4, "name": "Argon2" },
          "salt": "5d6fd71c9e096d1eb6917b6e6e1eecae",
          "passes": 1,
          "parallelism": 4,
          "memoryKiB": 2097152
        },
        "iv": "b4a8a9274fabe632f875a706592021"
      },
      "encryptedSecretKey": "78258fa484d88b27f220e3d2de0203ca0f1feecb6b775381e3e2d9b1485c22338ca551e09a263f22eb4992e9677a8058",
      "computed": {
        "fingerprint": "cb186c4f0609a697e4d52dfa6c722b0c1f1e27c18a56708f6525ec27bad9acc9",
        "keyId": "cb186c4f0609a697"
      }
    }
  ]
}
```

### 10.5 Compressed data

The decompressed packets are in `computed`, and a reader ignores them.

```text
-----BEGIN PGP MESSAGE-----

yBUBOy2cxAACHqk5Ofk6CuX5RTkpXAA=
-----END PGP MESSAGE-----
```

```json
{
  "formatVersion": 1,
  "packets": [
    {
      "type": { "code": 8, "name": "Compressed Data" },
      "algorithm": { "code": 1, "name": "ZIP" },
      "data": "3b2d9cc400021ea93939f93a0ae5f94539295c00",
      "computed": {
        "packets": [
          {
            "type": { "code": 11, "name": "Literal Data" },
            "format": { "code": 98, "name": "binary" },
            "fileName": "",
            "date": "1970-01-01T00:00:00Z",
            "text": "Hello, world\n"
          }
        ]
      }
    }
  ]
}
```

### 10.6 Unusual and damaged packets

This document has, in this order:

1. A Marker packet, which has no members of its own.
2. A User ID packet whose length takes five octets, although one is enough.
3. A User ID packet that is not valid UTF-8.
4. A signature whose first MPI has a bit count of 8 for the number 1. Only its key material has a `body`.
5. A User ID packet that is cut off.

The writer also gives the position of each packet.

```text
-----BEGIN PGP MESSAGE-----

ygNQR1DN/wAAAANCb2LNA0Jv/8IQBAARCAAAAACrzQAIAQABAc0FQWw=
-----END PGP MESSAGE-----
```

```json
{
  "formatVersion": 1,
  "packets": [
    {
      "type": { "code": 10, "name": "Marker" },
      "body": "504750",
      "computed": { "offset": 0, "length": 5 }
    },
    {
      "type": { "code": 13, "name": "User ID" },
      "header": { "lengthSize": 5 },
      "userId": "Bob",
      "computed": { "offset": 5, "length": 9 }
    },
    {
      "type": { "code": 13, "name": "User ID" },
      "body": "426fff",
      "computed": { "warnings": ["a text is not valid UTF-8"], "offset": 14, "length": 5 }
    },
    {
      "type": { "code": 2, "name": "Signature" },
      "version": 4,
      "signatureType": { "code": 0, "name": "binary document" },
      "algorithm": { "code": 17, "name": "DSA" },
      "hash": { "code": 8, "name": "SHA2-256" },
      "hashedSubpackets": [],
      "unhashedSubpackets": [],
      "digestPrefix": "abcd",
      "signature": { "body": "000801000101" },
      "computed": { "offset": 19, "length": 18 }
    },
    {
      "raw": "cd05416c",
      "computed": { "warnings": ["the data is cut off"], "offset": 37, "length": 4 }
    }
  ]
}
```

### 10.7 Cleartext signed message

This file has two armored blocks, so it gives two documents.

```text
-----BEGIN PGP SIGNED MESSAGE-----

hello world

-----BEGIN PGP SIGNATURE-----

wpgGARsKAAAAKQWCZtnC+iKhBssYbE8GCaaX5NUt+mxyKwwfHifBilZwj2Ul7Ce6
2azJAAAAAIAIIPuKJbpVeuOADIgntUE26uxXnH3KU6knl8LloyFiu1GHBEJs9bQB
8fDeQTHtvKAQdeAAv7VvyB6HoqUnljHQ8ogUqwKbwStpG/XnsWhG4afBuXAko3zE
HlGDdw36UY70Cw==
-----END PGP SIGNATURE-----
```

```json
{
  "formatVersion": 1,
  "armor": { "type": "SIGNED MESSAGE", "text": "hello world\n" },
  "packets": []
}
{
  "formatVersion": 1,
  "armor": { "type": "SIGNATURE" },
  "packets": [
    {
      "type": { "code": 2, "name": "Signature" },
      "version": 6,
      "signatureType": { "code": 1, "name": "text document" },
      "algorithm": { "code": 27, "name": "Ed25519" },
      "hash": { "code": 10, "name": "SHA2-512" },
      "hashedSubpackets": [
        {
          "type": { "code": 2, "name": "Created" },
          "critical": true,
          "time": "2024-09-05T14:40:58Z"
        },
        {
          "type": { "code": 33, "name": "Issuer fingerprint" },
          "critical": true,
          "version": 6,
          "fingerprint": "cb186c4f0609a697e4d52dfa6c722b0c1f1e27c18a56708f6525ec27bad9acc9"
        }
      ],
      "unhashedSubpackets": [],
      "digestPrefix": "8008",
      "salt": "fb8a25ba557ae3800c8827b54136eaec579c7dca53a92797c2e5a32162bb5187",
      "signature": {
        "ed25519": "04426cf5b401f1f0de4131edbca01075e000bfb56fc81e87a2a5279631d0f28814ab029bc12b691bf5e7b16846e1a7c1b97024a37cc41e5183770dfa518ef40b"
      }
    }
  ]
}
```

## 11. References

- [LibrePGP]: LibrePGP Message Format, draft-koch-librepgp
- [RFC 2119]: Key words for use in RFCs to Indicate Requirement Levels
- [RFC 3339]: Date and Time on the Internet: Timestamps
- [RFC 7493]: The I-JSON Message Format
- [RFC 8174]: Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words
- [RFC 8259]: The JavaScript Object Notation (JSON) Data Interchange Format
- [RFC 9580]: OpenPGP
- [RFC 9980]: Post-Quantum Cryptography in OpenPGP

[LibrePGP]: https://datatracker.ietf.org/doc/draft-koch-librepgp/
[RFC 2119]: https://www.rfc-editor.org/rfc/rfc2119
[RFC 3339]: https://www.rfc-editor.org/rfc/rfc3339
[RFC 7493]: https://www.rfc-editor.org/rfc/rfc7493
[RFC 8174]: https://www.rfc-editor.org/rfc/rfc8174
[RFC 8259]: https://www.rfc-editor.org/rfc/rfc8259
[RFC 9580]: https://www.rfc-editor.org/rfc/rfc9580
[RFC 9980]: https://www.rfc-editor.org/rfc/rfc9980
