# OpenPGP in JSON

Status: draft. Until `pgp-json` 1.0 is released, the format can change without a new format version.

## 1. Purpose

This document defines a JSON format for OpenPGP data. It has parts for packets, for the ASCII armor around them, and for certificates and their status. Each part works on its own, and a program combines the parts that it needs.

The format has four goals:

- **Lossless.** Every sequence of octets has a JSON form, and converting it back gives the same octets. This includes damaged packets and packets of unknown types.
- **Readable.** Values have their meaning, such as `"2019-01-22T11:56:25Z"`, and codes have names.
- **Predictable.** The same octets give the same packets in JSON, whichever program writes them. Only names, computed values and the level of detail can differ.
- **Composable.** An object has the same form wherever it appears, also inside other formats.

### 1.1 Parts

| Part | Section | What it holds |
| --- | --- | --- |
| `packets` | 4 to 7 | Packets with all their octets |
| `computed` | 4.4 | What a program finds out about a packet, such as its fingerprint, its position or its decrypted contents |
| `armor` | 2.1 | The ASCII armor around the packets |
| `certificates` | 8 | Keys with their user IDs, subkeys, signatures and status |

Two rules make it possible to combine them freely:

- **Only `packets` holds the octets.** The other parts describe them, and a reader ignores these parts.
- **Every part is optional.** A document needs only `packets` or `certificates`. Section 9 shows which parts fit which use.

### 1.2 Terms

The key words MUST, MUST NOT, SHOULD and MAY have the meaning defined in BCP 14 ([RFC 2119], [RFC 8174]).

- A **writer** converts packets to JSON.
- A **reader** converts JSON to packets. A program that only shows or searches a document is not a reader in this sense.
- A **member** is a name and its value in a JSON object.

Packets are defined in [RFC 9580], with post-quantum algorithms from [RFC 9980]. Version 5 packets and the OCB Encrypted Data packet are defined in [LibrePGP].

## 2. Document

A document is a JSON object ([RFC 8259]) that follows the restrictions of I-JSON ([RFC 7493]). It has these members:

| Member | Value | Present |
| --- | --- | --- |
| `formatVersion` | The number `1` | Always |
| `packets` | An array of packets (section 4), in the order of the octets | Unless there are `certificates` |
| `armor` | The ASCII armor around the packets (section 2.1) | Optional |
| `checkedAt` | The time for which the document gives a status (section 8.5) | If it gives any |
| `certificates` | An array of certificates (section 8) | Optional |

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

### 2.2 Several documents

A file can give several documents. A writer puts them one after another, with a line feed after each:

- **Armored blocks.** Each armored block has a document of its own, in the order of the blocks. A cleartext signed message gives two documents. The first has the type `SIGNED MESSAGE`, the text, and no packets. The second has the signature.
- **Parts of a block.** A writer can start a new document before any packet. If there are many certificates, it SHOULD start one before each certificate. Only the last document of a block has `armor`.

The octets of a block are those of all its documents together. Only its last document can contain `raw` octets (section 4.3) or a packet with an indeterminate length (section 4.1).

### 2.3 Other members

A program can add members of its own to a document, to `armor`, to `computed`, and to every object in `certificates`. The name of such a member MUST start with a domain name that belongs to its author, followed by a colon, such as `example.org:score`. This keeps it apart from the members of later versions.

A program MUST ignore members that it does not know in these places. In all other objects, a reader MUST reject them (section 10.2), because they could stand for octets.

## 3. Values

The tables in this document use these types:

| Type | JSON | Example |
| --- | --- | --- |
| number | A whole number, without a fraction or an exponent | `4` |
| boolean | `true` or `false`, in a packet for the octets 1 and 0 | `true` |
| octets | A string with the octets in base64 | `"WdA="` |
| hex | A string with two hexadecimal digits for each octet | `"f231550c4f47e38e"` |
| text | A string with the characters that the octets encode in UTF-8 | `"Alice"` |
| time | A string with a UTC time as in [RFC 3339], without a fraction of a second | `"2019-01-22T11:56:25Z"` |
| MPI | The value of a multiprecision integer as octets, without its bit count | `"AQAB"` |
| code | An object with a `code`, and optionally its `name` | `{ "code": 8, "name": "SHA2-256" }` |
| flags | An object with the `octets` of the flags, and optionally the `names` of those that are set | `{ "octets": "Aw==", "names": ["certify", "sign"] }` |
| curve | An object with the `oid` of a curve, and optionally its `name` | `{ "oid": "1.3.132.0.34", "name": "NIST P-384" }` |

These rules apply to them:

- **Octets.** The encoding is base64 as in section 4 of [RFC 4648], with padding and without line breaks. A reader MUST reject other characters, missing padding, and unused bits that are not zero. The same octets therefore always have the same form. I-JSON recommends the variant base64url, but this format uses the alphabet of ASCII armor.
- **Identifiers.** Fingerprints, key IDs and similar identifiers have the type hex, because people compare them with what other programs show. A writer MUST use lowercase digits. A reader MUST accept both cases.
- **Text.** Octets are text if they are valid UTF-8 without the character U+0000 and without noncharacters, such as U+FFFE. I-JSON does not allow noncharacters, and some databases do not accept U+0000. An object with a text that breaks this rule has a `body` (section 4.2).
- **MPIs.** The first octet MUST NOT be zero, and the number zero is `""`. The bit count follows from the value.
- **Names.** `name` and `names` are for people. A reader MUST ignore them. This document does not define them, so programs can use different ones. The examples have the names that `pgp-dump` uses. A writer SHOULD leave out the name of a code that it does not know. A flag without a name is `bit` and its position, such as `bit 12`, where bit 0 is the least significant bit of the first octet.

Octet counts are not in the JSON, because a reader can compute them. This applies to every count that [RFC 9580] and [LibrePGP] define inside a packet.

### 3.1 Text or data

Some content can be text or anything else, such as the content of a Literal Data packet. It is in one of two members:

- `text`, if the octets are text without control characters. Tabs, line feeds and carriage returns are allowed. The control characters are U+0000 to U+001F and U+007F to U+009F.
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
| `omitted` | Members that the writer left out (section 4.5) | If there are any |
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

A writer MUST use the members if they give back the same octets, and `body` if they do not. This happens if the version, type or algorithm is unknown, if a field is cut off, if octets are not text, or if a number is encoded in an unusual way. A writer can also use `body` to give less detail (section 4.6).

A writer MUST use `body` for the smallest object that needs it. A signature with a damaged MPI, for example, has a `body` in its key material, and its other members stay readable.

An object MUST NOT have both a `body` and members of its own. The members `type`, `header`, `critical`, `lengthSize` and `computed` can be next to a `body`.

### 4.3 Raw octets

Some octets are not a complete packet: the first octet is below 0x80, a header is cut off, or fewer octets follow than the header promises. A writer MUST put everything from there to the end into a last entry with only `raw`, and optionally `computed`.

### 4.4 Computed values

A packet or a subpacket can have `computed`, an object with values that are not needed to get the octets back. A reader MUST ignore it, whatever it contains. All members are optional:

| Member | Value |
| --- | --- |
| `fingerprint` | The fingerprint of a key, as hex |
| `keyId` | The key ID of a key, as hex |
| `keygrip` | The keygrip that GnuPG uses for a key, as hex |
| `packets` | The packets inside compressed data, or inside encrypted data that the writer can decrypt |
| `secretKey` | A secret key that the writer can decrypt, with the members of section 7.2 |
| `warnings` | An array of texts for people, such as why a packet has a `body`, that a program rejects the packet, or that a password is wrong |
| `signer` | The fingerprint of the key that made a signature, as hex |
| `status` | Whether a signature is valid (section 8.5) |
| `octets` | All octets of the packet or subpacket, including its header |
| `offset` | Where the packet starts, as a number of octets from the start of the block, or of the decompressed or decrypted data |
| `length` | How many octets the packet takes, including its header |

### 4.5 Omitted members

A writer can leave out members, for example the content of a large message, or a private user ID. The object then has the member `omitted`. This is an object with the name of each member that is left out, and these values:

| Member | Type | Meaning |
| --- | --- | --- |
| `length` | number | How many octets were left out |
| `sha256` | hex | The SHA-256 hash of these octets |
| `id` | number | The same number wherever the document leaves out the same value |

All three are optional. This is a Literal Data packet without its content:

```json
{
  "type": { "code": 11, "name": "Literal Data" },
  "format": { "code": 98, "name": "binary" },
  "fileName": "movie.mp4",
  "date": "2026-12-24T10:00:00Z",
  "omitted": { "data": { "length": 734003200, "sha256": "73300871f44c168e7c949de2c750e60c2c9bb8ff530017c5a267234e9cb4db8e" } }
}
```

These rules apply:

- Any object inside a packet can have `omitted`, and so can the packet itself. A `type` MUST NOT be left out.
- `length` and `sha256` are only for octets and text. If the content can be `text` or `data`, its name in `omitted` is `data`.
- The octets in `raw` can be left out as well. The entry then has only `omitted`, and optionally `computed`.
- If a value is left out because it is private, the writer MUST NOT give its `length` or `sha256`. Anyone could check a guess with them.

A document with `omitted` does not give back all octets. A reader MUST reject it, unless it gets the missing octets from somewhere else. It MUST then check them against `length` and `sha256`, if these are present.

### 4.6 Level of detail

By default, a writer uses `body` only where it has to. It can also give less detail, and use `body` for all objects of one or more of these kinds:

- packets, to show only which packets there are
- subpackets
- key material, to leave out the cryptographic details

Such a document is still lossless, and a reader treats it like any other.

## 5. Packet types

Packet types that are not in this section always have a `body`. These are the Symmetrically Encrypted Data (9), Marker (10), Trust (12), Modification Detection Code (19) and Padding (21) packets, and all private and unknown types.

Members are required, unless the table says otherwise. The number in parentheses is the packet type ID.

### 5.1 Public Key Encrypted Session Key (1)

| Member | Type | Versions | Meaning |
| --- | --- | --- | --- |
| `version` | number | all | 2, 3 or 6 |
| `keyId` | hex | 2, 3 | The key ID of the recipient |
| `recipient` | object | 6 | The `version` (number) and `fingerprint` (hex) of the recipient's key. It is absent for an anonymous recipient |
| `algorithm` | code | all | The public-key algorithm |
| `encryptedSessionKey` | key material | all | Section 7.4 |

### 5.2 Signature (2)

| Member | Type | Versions | Meaning |
| --- | --- | --- | --- |
| `version` | number | all | 2 to 6 |
| `signatureType` | code | all | The signature type |
| `created` | time | 2, 3 | When the signature was made |
| `keyId` | hex | 2, 3 | The key ID of the signer |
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
| `keyId` | hex | 3 | The key ID of the signer |
| `salt` | octets | 6 | The salt |
| `fingerprint` | hex | 6 | The fingerprint of the signer's key, 32 octets |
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
| `serialNumber` | hex | 101 with mode 2 | The serial number of the smart card |

Type 101 is an extension of GnuPG for secret keys that are stored elsewhere.

## 6. Subpackets

A subpacket is an object with these members:

| Member | Type | Present | Meaning |
| --- | --- | --- | --- |
| `type` | code | always | The subpacket type, without the critical bit |
| `critical` | boolean | if it is `true` | Whether the critical bit is set |
| `lengthSize` | number | if it is not the default | How many octets the length takes: 1, 2 or 5 |
| Members of the type, or `body` | | always | Sections 6.1, 6.2 and 4.2 |
| `omitted` | object | if members are left out | Section 4.5 |
| `computed` | object | optional | Section 4.4 |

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
| 12 | Revocation Key | `sensitive` (boolean), `algorithm` (code), `fingerprint` (hex) |
| 16 | Issuer Key ID | `keyId` (hex) |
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
| 33 | Issuer Fingerprint | `version` (number), `fingerprint` (hex) |
| 34 | Preferred AEAD Modes | `aeads` (array of codes) |
| 35 | Intended Recipient Fingerprint | `version` (number), `fingerprint` (hex) |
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

## 8. Certificates

`certificates` shows keys together with their user IDs, subkeys and signatures. It describes certificates and does not replace their packets. A document can have both parts, or only `certificates` if the reader does not need the octets.

Each Public Key or Secret Key packet starts a certificate. A signature belongs to the closest key, user ID or user attribute before it. Packets of other types do not appear here. If a writer cannot compute the fingerprint of a key, it leaves out the key and the packets that belong to it.

### 8.1 Certificate

| Member | Type | Present | Meaning |
| --- | --- | --- | --- |
| `primaryKey` | object | always | The primary key (section 8.2) |
| `userIds` | array | optional | The user IDs (section 8.3) |
| `userAttributes` | array | optional | The user attributes (section 8.3) |
| `subkeys` | array | optional | The subkeys (section 8.2) |

A writer can leave out each array. A missing array does not mean that the certificate has no such packets, but an empty one does.

The objects in these members have the following members in common. All of them are optional:

| Member | Type | Meaning |
| --- | --- | --- |
| `packet` | number | The position of the packet in `packets`, where the first one is 0 |
| `status` | object | Whether the object is valid (section 8.5) |
| `signatures` | array | The signatures that belong to the object (section 8.4) |

### 8.2 Keys

| Member | Type | Present | Meaning |
| --- | --- | --- | --- |
| `version` | number | always | The key version |
| `fingerprint` | hex | always | The fingerprint |
| `keyId` | hex | optional | The key ID |
| `keygrip` | hex | optional | The keygrip that GnuPG uses |
| `created` | time | optional | When the key was made |
| `algorithm` | code | optional | The public-key algorithm |
| `bitLength` | number | optional | The size of an RSA, DSA or Elgamal key in bits |
| `curve` | curve | optional | The curve of an ECDH, ECDSA or EdDSALegacy key |
| `keyFlags` | flags | optional | What the key can be used for |

### 8.3 User IDs and user attributes

| Member | Type | Present | Meaning |
| --- | --- | --- | --- |
| `userId` or `body` | text or octets | for a user ID | The user ID, with `body` if it is not text |
| `created` | time | optional | When the first signature of the primary key over it was made |
| `primary` | boolean | optional | Whether it is the primary one |
| `confidence` | number | optional | How sure a keyserver is that it belongs to the key: 0 to 255, where 120 and more is complete confidence |

### 8.4 Signatures

| Member | Type | Present | Meaning |
| --- | --- | --- | --- |
| `signatureType` | code | optional | The signature type |
| `fingerprint` | hex | optional | The fingerprint of the key that made it |
| `keyId` | hex | optional | The key ID of the key that made it |
| `created` | time | optional | When the signature was made |

### 8.5 Status

A `status` says whether a key, a user ID, a user attribute or a signature is valid at the time in `checkedAt`.

| Member | Type | Present | Meaning |
| --- | --- | --- | --- |
| `state` | string | always | One of the states below |
| `expires` | time | if it is known and there is one | When the object stops being valid, even if this time has passed |
| `revocation` | object | if the object is revoked | The revocation |
| `warnings` | array of texts | optional | Details for people, such as why the object is invalid |

| State | Meaning |
| --- | --- |
| `valid` | The object is valid |
| `expired` | Its time is over |
| `revoked` | It is revoked. This state comes first if the object has also expired |
| `invalid` | A signature that it needs is missing or wrong, or the writer does not accept it |
| `unknown` | The writer cannot tell, for example because it does not have the key that made a signature |

If the primary key is not valid, its user IDs and subkeys are not valid either, and have the state of the primary key unless their own is worse. The order from bad to worse is `expired`, `revoked`, `invalid`.

A `revocation` has these members:

| Member | Type | Present | Meaning |
| --- | --- | --- | --- |
| `time` | time | always | When the revocation was made |
| `hard` | boolean | always | Whether it also applies to the time before it, such as for a compromised key |
| `reason` | code | if there is one | The reason for revocation |
| `text` | text | if there is one | The explanation |

The members `status`, `keyFlags`, `primary` and the `created` of a user ID depend on signatures. A writer MUST verify these signatures before it writes such a member, and MUST leave the member out if it does not verify signatures. The octets of a packet show what a signature claims, in any case.

## 9. Use

### 9.1 Combinations

| Use | Parts |
| --- | --- |
| Show what is in a file | `packets` with contents and warnings in `computed`, and `armor` |
| Exchange data without loss | `packets` without `omitted` |
| Compare two files | `packets` without `offset`, because a new packet changes the offsets of all packets after it |
| Answer a search on a keyserver | `certificates` |
| Show whether a certificate is valid | `certificates` with `status` |
| Show whether a message is signed correctly | `packets` with `signer` and `status` in `computed` |
| Store certificates and search them | `packets` with `octets`, and `certificates` for the search |
| Describe a large or streamed message | `packets` with the content in `omitted` (section 9.4) |
| Process a file with many certificates | One document for each certificate (section 9.4) |
| Share a file without private values | `packets` with these values in `omitted` |

Other combinations are possible.

### 9.2 Objects in other formats

Other formats can contain a packet, a subpacket, key material, a certificate or a status without the document around it. The rules for the object stay the same. The other format has to say which `formatVersion` applies and, for a status, which time.

For example, a database can store every packet on its own, and a profile for new certificates can list the subpackets that each of them gets.

### 9.3 Storage

A program that stores OpenPGP data in this format SHOULD also store the original octets, for example in `octets`. It can then create the JSON again, and does not have to convert it to verify a signature.

### 9.4 Streaming

A program can read and write a document one packet at a time, because no packet depends on a later one. It needs enough memory for the largest packet. These rules keep the memory small:

- **Large content.** The program keeps the content of a large packet outside the JSON, for example in a file of its own, and describes it in `omitted` with `length` and `sha256`. A writer can then pass on the content as it arrives, and write the packet afterwards. A reader knows the length before it copies the content.
- **Many certificates.** The program uses one document for each certificate (section 2.2). It then never needs `certificates` for more than one of them.

## 10. Conformance

### 10.1 Writers

- A writer MUST accept any octets.
- A writer MUST only write `packets` that give back the octets they were made from, except for members in `omitted`. The simplest way to ensure this is to convert each object back, and to use a `body` if the result differs.
- A writer SHOULD write members in the order of the tables in this document. This makes documents easy to compare.
- A writer SHOULD limit how deeply it decompresses packets and parses embedded signatures.

### 10.2 Readers

A reader MUST reject a document in any of these cases, because it could not give back the right octets:

- The format version is unknown.
- The document has no `packets`.
- A required member is missing, or is in `omitted` and the reader cannot get it from somewhere else.
- An object has a member that this document does not define. This does not apply to the places in section 2.3.
- A value has the wrong type or size, or cannot be encoded in its field. Examples are a time after `"2106-02-07T06:28:15Z"`, and an `octetCount` that no count octet stands for.
- A length does not fit into its `lengthSize`, or a chunk is not a power of two.

A reader MUST ignore `armor`, `checkedAt`, `certificates` and `computed`. A reader MUST NOT depend on the order of members.

## 11. Security considerations

- **Secrets.** The JSON form of a secret key contains the same secrets as the key. `computed` can also contain decrypted data. Such a document needs the same protection as the original.
- **Trust.** Anyone can write a document with wrong values. A name can contradict its code, and `computed` and `certificates` can contradict the packets. A program MUST NOT base decisions on them unless it trusts the writer. Otherwise it has to compute fingerprints and verify signatures itself. No signature covers the armor headers.
- **Time.** A status is only right for the time in `checkedAt`. A key can expire or be revoked later.
- **Omitted values.** Leaving out a value does not make a document anonymous. The same value can also be in `computed`, `certificates`, `armor` or `octets`, and a writer that hides a value MUST leave it out there as well. Key IDs, fingerprints and signatures can also identify a person.
- **Display.** Text comes from the packets, and anyone can put anything there. A program that shows it SHOULD escape control characters and characters that change the direction of text.
- **Resources.** Small compressed data can decompress to very large data, and it can contain itself. A writer SHOULD limit how much it decompresses.

## 12. Examples

The examples show complete documents. Converting the JSON gives the octets in the armor.

### 12.1 Signed message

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
      "digestPrefix": "PSs=",
      "signature": {
        "r": "L6IJ+DAj2yfKU8kuz/gJvryehTxP4kYMjjnLGZcv3WY=",
        "s": "0MZECt7dTA4lDDEoBcr+wFb+X/V5qPidgJj+l6937Qo="
      }
    }
  ]
}
```

### 12.2 Certificate

This is the version 6 certificate from appendix A.3 of [RFC 9580].

The writer has verified its signatures, so the document also has `certificates` with a status.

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
      "publicKey": { "ed25519": "+U2nu0jWCmHlZ3BqZYfQMxmZu52JGggkLq2EVD34laM=" },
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
          "flags": { "octets": "Aw==", "names": ["certify", "sign"] }
        },
        {
          "type": { "code": 30, "name": "Features" },
          "flags": { "octets": "CQ==", "names": ["v1 SEIPD", "v2 SEIPD"] }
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
      "digestPrefix": "rSg=",
      "salt": "ED4tfSJ+wObXzkRx2za/yXCDJTaQJxSYp+8FdsB/quE=",
      "signature": {
        "ed25519": "RYWzuQOwEn7E/aLwIwRaLsdry0+VcallHhSu4RN6HWaEQsiPlR4zxP/TP7mhfVEe7XWPxtnMUMtf15OyA51YBA=="
      }
    },
    {
      "type": { "code": 14, "name": "Public Subkey" },
      "version": 6,
      "created": "2022-11-30T16:08:03Z",
      "algorithm": { "code": 25, "name": "X25519" },
      "publicKey": { "x25519": "hpMkg2f55QFduSL49ICV3aeEmH8tWYWxL7rRbK9eRDU=" },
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
          "flags": { "octets": "DA==", "names": ["encrypt communications", "encrypt storage"] }
        },
        {
          "type": { "code": 33, "name": "Issuer fingerprint" },
          "version": 6,
          "fingerprint": "cb186c4f0609a697e4d52dfa6c722b0c1f1e27c18a56708f6525ec27bad9acc9"
        }
      ],
      "unhashedSubpackets": [],
      "digestPrefix": "BAE=",
      "salt": "pukYbZ1ZNfyP5WMUzbUnSGpaUSD5t2KiNacp8DkBClY=",
      "signature": {
        "ed25519": "UWtnNwDEM0g12vYxoWM8Y81W+bHBw805I8kWVkXU6vFOi+HWvv/ira7ofJu16NnoUkhclkUrk0mXubZvyl4GBg=="
      }
    }
  ],
  "checkedAt": "2026-12-24T00:00:00Z",
  "certificates": [
    {
      "primaryKey": {
        "packet": 0,
        "version": 6,
        "fingerprint": "cb186c4f0609a697e4d52dfa6c722b0c1f1e27c18a56708f6525ec27bad9acc9",
        "keyId": "cb186c4f0609a697",
        "created": "2022-11-30T16:08:03Z",
        "algorithm": { "code": 27, "name": "Ed25519" },
        "keyFlags": { "octets": "Aw==", "names": ["certify", "sign"] },
        "status": { "state": "valid" },
        "signatures": [
          {
            "packet": 1,
            "signatureType": { "code": 31, "name": "direct key" },
            "created": "2022-11-30T16:08:03Z",
            "fingerprint": "cb186c4f0609a697e4d52dfa6c722b0c1f1e27c18a56708f6525ec27bad9acc9",
            "status": { "state": "valid" }
          }
        ]
      },
      "subkeys": [
        {
          "packet": 2,
          "version": 6,
          "fingerprint": "12c83f1e706f6308fe151a417743a1f033790e93e9978488d1db378da9930885",
          "keyId": "12c83f1e706f6308",
          "created": "2022-11-30T16:08:03Z",
          "algorithm": { "code": 25, "name": "X25519" },
          "keyFlags": { "octets": "DA==", "names": ["encrypt communications", "encrypt storage"] },
          "status": { "state": "valid" },
          "signatures": [
            {
              "packet": 3,
              "signatureType": { "code": 24, "name": "subkey binding" },
              "created": "2022-11-30T16:08:03Z",
              "fingerprint": "cb186c4f0609a697e4d52dfa6c722b0c1f1e27c18a56708f6525ec27bad9acc9",
              "status": { "state": "valid" }
            }
          ]
        }
      ]
    }
  ]
}
```

### 12.3 Message encrypted with a password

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
        "salt": "VqKY0vXjZFM=",
        "octetCount": 65011712
      },
      "iv": "z8xcEWZO2520JZDX3Eaw",
      "encryptedSessionKey": "ckG2EsOBLP/76gDyNHslZA==",
      "tag": "ESP4h65g1P1hTgg32BnTbA=="
    },
    {
      "type": { "code": 18, "name": "Symmetrically Encrypted and Integrity Protected Data" },
      "version": 2,
      "cipher": { "code": 7, "name": "AES-128" },
      "aead": { "code": 2, "name": "OCB" },
      "chunkSize": 4096,
      "salt": "IKZh9zH8mjAytWIzJgJ+Ol2NtXSOvv8LDFkQ0J7N1kE=",
      "data": "/5/ThWJ1gDW8SXVM4b8//6fa0KO4EE9RM89CpBAKg+70yhtIAaiEa/QrzafIzp1l4hLzAcvNmP3K3mlKh3rUJHMj9uhX"
    }
  ]
}
```

### 12.4 Locked secret key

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
      "publicKey": { "ed25519": "+U2nu0jWCmHlZ3BqZYfQMxmZu52JGggkLq2EVD34laM=" },
      "protection": {
        "usage": { "code": 253, "name": "AEAD" },
        "cipher": { "code": 9, "name": "AES-256" },
        "aead": { "code": 2, "name": "OCB" },
        "s2k": {
          "type": { "code": 4, "name": "Argon2" },
          "salt": "XW/XHJ4JbR62kXtubh7srg==",
          "passes": 1,
          "parallelism": 4,
          "memoryKiB": 2097152
        },
        "iv": "tKipJ0+r5jL4dacGWSAh"
      },
      "encryptedSecretKey": "eCWPpITYiyfyIOPS3gIDyg8f7strd1OB4+LZsUhcIjOMpVHgmiY/IutJkulneoBY",
      "computed": {
        "fingerprint": "cb186c4f0609a697e4d52dfa6c722b0c1f1e27c18a56708f6525ec27bad9acc9",
        "keyId": "cb186c4f0609a697"
      }
    }
  ]
}
```

### 12.5 Compressed data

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
      "data": "Oy2cxAACHqk5Ofk6CuX5RTkpXAA=",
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

### 12.6 Unusual and damaged packets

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
      "body": "UEdQ",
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
      "body": "Qm//",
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
      "digestPrefix": "q80=",
      "signature": { "body": "AAgBAAEB" },
      "computed": { "offset": 19, "length": 18 }
    },
    {
      "raw": "zQVBbA==",
      "computed": { "warnings": ["the data is cut off"], "offset": 37, "length": 4 }
    }
  ]
}
```

### 12.7 Cleartext signed message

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
      "digestPrefix": "gAg=",
      "salt": "+4olulV644AMiCe1QTbq7FecfcpTqSeXwuWjIWK7UYc=",
      "signature": {
        "ed25519": "BEJs9bQB8fDeQTHtvKAQdeAAv7VvyB6HoqUnljHQ8ogUqwKbwStpG/XnsWhG4afBuXAko3zEHlGDdw36UY70Cw=="
      }
    }
  ]
}
```

### 12.8 Keyserver index

This describes a certificate without its packets. The key expired in 2021.

```json
{
  "formatVersion": 1,
  "checkedAt": "2026-12-24T00:00:00Z",
  "certificates": [
    {
      "primaryKey": {
        "version": 4,
        "fingerprint": "eb85bb5fa33a75e15e944e63f231550c4f47e38e",
        "keyId": "f231550c4f47e38e",
        "created": "2019-01-22T11:56:25Z",
        "algorithm": { "code": 22, "name": "EdDSALegacy" },
        "curve": { "oid": "1.3.6.1.4.1.11591.15.1", "name": "Ed25519Legacy" },
        "keyFlags": { "octets": "Aw==", "names": ["certify", "sign"] },
        "status": { "state": "expired", "expires": "2021-01-21T11:56:25Z" }
      },
      "userIds": [
        {
          "userId": "alice@autocrypt.example",
          "created": "2019-01-22T11:56:25Z",
          "primary": true,
          "status": { "state": "expired", "expires": "2021-01-21T11:56:25Z" }
        }
      ],
      "subkeys": [
        {
          "version": 4,
          "fingerprint": "ea02b24ffd4c1b96616d3df24766f6b9d5f21eb6",
          "keyId": "4766f6b9d5f21eb6",
          "created": "2019-01-22T11:56:25Z",
          "algorithm": { "code": 18, "name": "ECDH" },
          "curve": { "oid": "1.3.6.1.4.1.3029.1.5.1", "name": "Curve25519Legacy" },
          "keyFlags": { "octets": "DA==", "names": ["encrypt communications", "encrypt storage"] },
          "status": { "state": "expired", "expires": "2021-01-21T11:56:25Z" }
        }
      ]
    }
  ]
}
```

### 12.9 Message without its content

This is the message from section 12.1, without its content and with less detail. The key material of the signature has a `body`.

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
      "omitted": {
        "data": {
          "length": 72,
          "sha256": "bc1f41e7171e6a76ad8a1d740227694bd22811b5a9ca26964ea87b76e2e15498"
        }
      }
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
      "digestPrefix": "PSs=",
      "signature": {
        "body": "AP4vogn4MCPbJ8pTyS7P+Am+vJ6FPE/iRgyOOcsZly/dZgEA0MZECt7dTA4lDDEoBcr+wFb+X/V5qPidgJj+l6937Qo="
      }
    }
  ]
}
```

## 13. References

- [LibrePGP]: LibrePGP Message Format, draft-koch-librepgp
- [RFC 2119]: Key words for use in RFCs to Indicate Requirement Levels
- [RFC 3339]: Date and Time on the Internet: Timestamps
- [RFC 4648]: The Base16, Base32, and Base64 Data Encodings
- [RFC 7493]: The I-JSON Message Format
- [RFC 8174]: Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words
- [RFC 8259]: The JavaScript Object Notation (JSON) Data Interchange Format
- [RFC 9580]: OpenPGP
- [RFC 9980]: Post-Quantum Cryptography in OpenPGP

[LibrePGP]: https://datatracker.ietf.org/doc/draft-koch-librepgp/
[RFC 2119]: https://www.rfc-editor.org/rfc/rfc2119
[RFC 3339]: https://www.rfc-editor.org/rfc/rfc3339
[RFC 4648]: https://www.rfc-editor.org/rfc/rfc4648
[RFC 7493]: https://www.rfc-editor.org/rfc/rfc7493
[RFC 8174]: https://www.rfc-editor.org/rfc/rfc8174
[RFC 8259]: https://www.rfc-editor.org/rfc/rfc8259
[RFC 9580]: https://www.rfc-editor.org/rfc/rfc9580
[RFC 9980]: https://www.rfc-editor.org/rfc/rfc9980
