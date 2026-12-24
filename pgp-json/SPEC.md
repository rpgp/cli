# OpenPGP in JSON

Status: draft. Until `pgp-json` 1.0 is released, the format can change without a new format version.

## Abstract

This document defines a JSON format for OpenPGP packets. Every sequence of octets has a JSON form that shows the fields of its packets. An encoder converts OpenPGP data to this format, and a decoder converts it back to the same octets.

## 1. Introduction

OpenPGP data is a sequence of binary packets ([RFC 9580]). Tools print packets as text for people, but each tool has a layout of its own, and the text cannot be converted back to packets. This format is for people and for programs, and it has four goals:

- **Lossless.** Every sequence of octets has a JSON form, and converting it back gives the same octets. This includes damaged packets and packets of unknown types.
- **Readable.** Values have their meaning, such as `"2019-01-22T11:56:25Z"`, and codes have names.
- **Predictable.** The same octets give the same packets in JSON, whichever program writes them. Only names and computed values can differ.
- **Composable.** A packet, a subpacket and key material have the same form everywhere. Another format can contain them without the document around them, if it says which `formatVersion` applies.

This is the Public Key packet of a version 6 key:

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
    }
  ]
}
```

Its octets are `c62a0663877fe31b00000020f94da7bb48d60a61e567706a6587d0331999bb9d891a08242ead84543df895a3`.

The file `examples.md` has more examples, with the armored data for each of them ([EXAMPLES]).

### 1.1 Scope

The format shows what the octets say. It does not say whether a key, a user ID or a signature is valid, because the octets alone do not answer this. The answer also depends on the time, on the other keys and signatures that a program has, and on the algorithms that it accepts. A program that reports validity has to define what it means by it, and can add the result as a member of its own (section 2.3).

For the same reason, the format has no objects for certificates or messages. It has their packets, and a program finds out itself which of them belong together.

### 1.2 Terms

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 ([RFC 2119], [RFC 8174]) when, and only when, they appear in all capitals, as shown here.

- A **block** is one sequence of octets with OpenPGP data: the decoded contents of one armored block, or a whole file without armor.
- A **document** is the JSON object of section 2.
- An **encoder** converts a block to one or more documents, from OpenPGP to JSON.
- A **decoder** converts a document to octets, from JSON to OpenPGP.
- A **member** is a name and its value in a JSON object.
- A **field** is a part of a packet.

Numbers are decimal, unless they start with `0x`. Lengths and sizes are numbers of octets.

### 1.3 Sources

[RFC 9580] defines the packets, their fields, the ASCII armor, and the registries of all codes ([IANA]). These parts are from elsewhere:

| Part | Defined in |
| --- | --- |
| Version 2 of keys, signatures and Public Key Encrypted Session Key packets | Section 5.5.2 of [RFC 4880] for keys. Here, every version 2 packet has the layout of version 3 |
| Algorithms 30 to 36 | [RFC 9980] |
| Signatures of the algorithms 16 and 20 | Section 7.3. [RFC 2440] allows signatures with the algorithm 20, but does not define their fields. The algorithm 16 is only for encryption |
| S2K type 101 | [GNUPG] |

Version 5 of keys, signatures and Symmetric Key Encrypted Session Key packets, the packet type 20, and the subpackets 34, 37 and 38 are from [LibrePGP]. That document is a draft and can still change. These parts therefore have no members here, and always have a `body` (section 4.2).

### 1.4 Existing formats

There are other JSON formats for OpenPGP data. This format is not based on any of them, and its names and its structure are new:

- **Packets.** [RNP] (`rnp --list-packets --json`) and [GPGPDUMP] (`gpgpdump --json`) show the fields of packets. They do not define how to get the octets back from the fields.
- **Certificates.** [HOCKEYPUCK] and the index in section 7.1.1 of [HKP] describe the certificates on a keyserver. This is outside the scope of this format.

## 2. Document

A document is a JSON object ([RFC 8259]) that follows the restrictions of I-JSON ([RFC 7493]): the encoding is UTF-8, no object has two members with the same name, and no string has a surrogate without its pair or a noncharacter. It has these members:

| Member | Type | Present | Value |
| --- | --- | --- | --- |
| `formatVersion` | number | always | `1` (section 2.4) |
| `packets` | array | always | The packets (section 4), in the order of their octets |
| `armor` | object | optional | The ASCII armor around the block (section 2.1) |

The octets of a document are those of the entries of `packets`, one after another. An empty array stands for no octets.

### 2.1 Armor

`armor` describes the ASCII armor around a block (section 6 of [RFC 9580]):

| Member | Type | Present | Meaning |
| --- | --- | --- | --- |
| `type` | text | always | The words between `-----BEGIN PGP ` and `-----` in the first line, such as `PUBLIC KEY BLOCK` |
| `headers` | array of texts | if there are any | The armor headers, one entry for each line, without white space at its end |
| `checksum` | base64 | if there is one | The checksum in the armor, 3 octets, even if it is wrong |
| `text` or `data` | text or base64 | for the type `SIGNED MESSAGE` | The text of a cleartext signed message (section 3.1), without dash escapes and without the line ending before the signature |

In a header, the character U+FFFD replaces octets that are not valid UTF-8. `armor` does not keep everything: the length of the lines, white space, and text outside of the armor are lost.

### 2.2 Several documents

A file can give several documents. They follow one another, each with a line feed (U+000A) after it.

- **Armored blocks.** Each armored block has a document of its own. A cleartext signed message gives two: the first has `armor` with the text and an empty `packets`, and the second has the signature.
- **Parts of a block.** An encoder MAY start a new document before any packet of a block. In a file with many certificates, it SHOULD start one before each Public Key (6) or Secret Key (5) packet, so that a program can process one certificate at a time.

The octets of a block are those of all its documents together. Only the last of them has `armor`, and only the last can end with `raw` octets (section 4.3) or with a packet of indeterminate length (section 4.1).

### 2.3 Other members

A program MAY add members of its own to a document, to `armor` and to `computed` (section 4.4). Their names MUST have the form of a domain name ([RFC 1034]), a colon, and a local name, such as `example.org:score`. The domain name SHOULD belong to the author of the member.

### 2.4 Versions

`formatVersion` names the rules of this document. A later revision keeps the format version if it only adds descriptions in the places of section 2.3, or members for objects that have a `body` under this revision, such as a new algorithm. An older decoder rejects the new members, because it does not know them. Every other change needs a new format version.

A new code in a registry needs no change. It is a number like any other, and only its `name` is missing.

## 3. Values

The tables in this document use these types:

| Type | JSON | Example |
| --- | --- | --- |
| number | A whole number that is not negative | `4` |
| boolean | `true` or `false` | `true` |
| base64 | A string with octets in base64, with padding (section 4 of [RFC 4648]) | `"WdA="` |
| hex | A string with octets in base16, which is two hexadecimal digits for each octet (section 8 of [RFC 4648]) | `"f231550c4f47e38e"` |
| text | A string with the characters that the octets encode in UTF-8 | `"Alice"` |
| time | A string with a UTC time as in [RFC 3339] | `"2019-01-22T11:56:25Z"` |
| MPI | A string with the value of a multiprecision integer in base64, without its bit count | `"AQAB"` |
| code | An object with a `code`, and optionally its `name` | `{ "code": 8, "name": "SHA2-256" }` |
| flags | An object with the `octets` of the flags in base64, and optionally the `names` of those that are set | `{ "octets": "Aw==", "names": ["certify", "sign"] }` |
| curve | An object with the `oid` of a curve, and optionally its `name` | `{ "oid": "1.3.132.0.34", "name": "NIST P-384" }` |

These rules apply to them:

- **Numbers.** A number stands for a field of a fixed size, and has the range of this field. A field of one octet has the range 0 to 255. The largest fields have four octets and the range 0 to 4294967295. This limits a single length field, but not the data, because a packet with partial body lengths or an indeterminate length can be longer (section 4.1). A number has no minus sign, no fraction and no exponent.
- **Booleans.** `true` stands for the octet 1 and `false` for the octet 0, unless the table of the member gives other octets.
- **Base64.** The string has the standard alphabet with `+` and `/`, padding with `=`, no line breaks, and no unused bits that are set. The same octets therefore always have the same form. I-JSON recommends the variant base64url, but this format uses the alphabet of ASCII armor.
- **Hex.** Fingerprints, key IDs and similar identifiers have this type, because people compare them with what other programs show.
- **Text.** Octets are text if they are valid UTF-8 ([RFC 3629]) without U+0000 and without noncharacters ([UNICODE]). I-JSON does not allow noncharacters, and some databases do not accept U+0000. An encoder MUST NOT normalize a text.
- **Times.** A time stands for a field of four octets with the seconds since 1970-01-01T00:00:00Z. Its form is exactly `YYYY-MM-DDThh:mm:ssZ`, and its range is `1970-01-01T00:00:00Z` to `2106-02-07T06:28:15Z`.
- **MPIs.** The first octet is not zero, and the number zero is `""`. The bit count follows from the value.
- **Codes.** `code` is a number from 0 to 255, unless a table gives a smaller range. Its meaning comes from the registry of the field ([IANA]).
- **Flags.** `octets` has all octets of the field, including zero octets at its end. Bit 0 is the least significant bit of the first octet, and bit 8 is that of the second octet.
- **Curves.** `oid` is the object identifier of the curve, without leading zeros in its numbers. The field has its octets in their shortest form ([X.690]), after one octet with their count (section 9.2 of [RFC 9580]). Each number is below 18446744073709551616.
- **Names.** `name` and `names` are for people. A program MUST NOT use them in the place of a code. This document does not define them, and different programs can use different names. `names` has one entry for each bit that is set, in the order of the bits. A flag without a name is `bit` and its position, such as `bit 12`.

No member is ever `null`.

The counts inside a packet, such as the bit count of an MPI or the length of a file name, are not in the JSON, because a decoder can compute them. A value has to fit its count, so a file name has at most 255 octets.

### 3.1 Text or data

Some content can be text or anything else, such as the content of a Literal Data packet. It is in one of two members:

- `text`, if the octets are text without control characters. Tabs, line feeds and carriage returns are allowed. The control characters are U+0000 to U+001F and U+007F to U+009F.
- `data`, in base64, in all other cases.

## 4. Packets

A packet is an object with these members:

| Member | Value | Present |
| --- | --- | --- |
| `type` | The packet type ID, as a code from 0 to 63 | Always, except with `raw` |
| `header` | The form of the header (section 4.1) | If it is not the default |
| The members of the type | Section 5 | If they can represent the packet |
| `body` | The body of the packet, in base64 (section 4.2) | If the members of the type cannot |
| `raw` | Octets that are not a complete packet (section 4.3) | For such octets, with no other member except `computed` |
| `computed` | Values that a decoder ignores (section 4.4) | Optional |

The octets of a packet are its header and its body. In a packet with partial body lengths, the body is the contents of all parts together.

The members do not say that the packet is correct. A packet can have members and still break the rules of [RFC 9580], for example with a salt of the wrong length. A program that uses a packet has to check these rules itself.

### 4.1 Header

The first octet of a packet gives the format of its header (section 4.2 of [RFC 9580]). The values 0xC0 to 0xFF are the OpenPGP format, and the values 0x80 to 0xBF are the Legacy format. The Legacy format has only the packet types 0 to 15.

By default, a header has the OpenPGP format, and its length has the default size for the length of the body. `lengthSize` is the number of octets of the length field:

| Format | `lengthSize` | Possible lengths | Default for the lengths |
| --- | --- | --- | --- |
| OpenPGP | 1 | 0 to 191 | 0 to 191 |
| OpenPGP | 2 | 192 to 8383 | 192 to 8383 |
| OpenPGP | 5 | 0 to 4294967295 | 8384 to 4294967295 |
| Legacy | 1 | 0 to 255 | 0 to 255 |
| Legacy | 2 | 0 to 65535 | 256 to 65535 |
| Legacy | 4 | 0 to 4294967295 | 65536 to 4294967295 |
| Legacy | 0 | Any length, because it is indeterminate | None |

If a header differs from the default, `header` is an object with these members:

| Member | Value | Present |
| --- | --- | --- |
| `format` | The string `"legacy"` | If the header has the Legacy format |
| `lengthSize` | A number from the table above | If it is not the default for the length |
| `partialBodyLengths` | An array with the lengths of all parts except the last | If the packet has partial body lengths |

These rules apply:

- **Indeterminate length.** Such a packet extends to the end of the block, so it is the last entry of `packets`.
- **Partial body lengths.** Each entry of `partialBodyLengths` is a power of two from 1 to 1073741824. Together, they are not longer than the body. The last part holds what the others leave, and `lengthSize` is the size of its length. Only the OpenPGP format has partial body lengths.

### 4.2 Body

Three kinds of objects have either their own members or a `body` with the type base64:

| Object | What `body` contains |
| --- | --- |
| A packet | Everything after the packet header |
| A subpacket (section 6) | Everything after the subpacket type |
| Key material (section 7) | All octets of the material |

An encoder MUST use the members if they reproduce the original octets, and `body` otherwise. The only exception is an embedded signature that is nested more than 16 levels deep (section 6.1). The members cannot reproduce them in cases such as these:

- The packet type, the subpacket type, the version or the algorithm has no members in this document.
- A field is cut off, octets follow the last field, or a count does not agree with what it counts.
- A field has a value that its member cannot have, such as a text that is not valid UTF-8 or a boolean octet of 2.
- A field is not in its usual form, such as an MPI whose bit count is not exact, or a reserved octet that is not zero.

The `body` is in the smallest object that needs it. A signature with a damaged MPI, for example, has a `body` in its key material, and its other members stay readable. Other objects, such as `protection` or `s2k`, have no `body`. If one of them cannot represent its octets, the closest object of the three kinds around it has the `body`.

An object never has both a `body` and members of its own. The members `type`, `header`, `critical`, `lengthSize` and `computed` can be next to a `body`.

### 4.3 Raw octets

Some octets are not a complete packet: the first octet is below 0x80, a header is cut off, or fewer octets follow than the header promises. Everything from there to the end of the block is in one entry with `raw`, which has the type base64. This entry is the last one of `packets`.

### 4.4 Computed values

A packet or a subpacket can have `computed`, an object with what a program finds out about it. These values are not needed to get the octets back. All members are optional:

| Member | Type | Value |
| --- | --- | --- |
| `fingerprint` | hex | The fingerprint of a key (section 5.5.4 of [RFC 9580]) |
| `keyId` | hex | The key ID of a key |
| `packets` | array of packets | The packets inside compressed data, or inside encrypted data that the encoder can decrypt |
| `secretKey` | key material | A secret key that the encoder can decrypt, with the members of section 7.2 |
| `warnings` | array of texts | Notes for people, such as why a packet has a `body`, or that a password is wrong |
| `offset` | number | Where the packet starts, as a number of octets from the start of the block, or of the decompressed or decrypted data |
| `length` | number | How many octets the packet takes, including its header |

`offset` and `length` stand for no field, so they have no limit.

## 5. Packet types

Packet types that are not in this section always have a `body`. These are the Symmetrically Encrypted Data (9), Marker (10), Trust (12) and Padding (21) packets, the former Modification Detection Code packet (19), and all reserved, private and unknown types.

In the tables, members are required unless they say otherwise. A packet of a version that is not in its table has a `body`. The size of each `iv` is in section 5.13.

### 5.1 Public Key Encrypted Session Key (1)

| Member | Type | Versions | Meaning |
| --- | --- | --- | --- |
| `version` | number | all | 2, 3 or 6 |
| `keyId` | hex | 2, 3 | The key ID of the recipient, 8 octets |
| `recipient` | object | 6 | The `version` (number) and `fingerprint` (hex) of the recipient's key. It is absent for an anonymous recipient, whose count octet is 0 |
| `algorithm` | code | all | The public-key algorithm |
| `encryptedSessionKey` | key material | all | Section 7.4 |

### 5.2 Signature (2)

| Member | Type | Versions | Meaning |
| --- | --- | --- | --- |
| `version` | number | all | 2, 3, 4 or 6 |
| `signatureType` | code | all | The signature type |
| `created` | time | 2, 3 | When the signature was made |
| `keyId` | hex | 2, 3 | The key ID of the signer, 8 octets |
| `algorithm` | code | all | The public-key algorithm |
| `hash` | code | all | The hash algorithm |
| `hashedSubpackets` | array | 4, 6 | Subpackets that the signature covers (section 6.1) |
| `unhashedSubpackets` | array | 4, 6 | Subpackets that it does not cover (section 6.1) |
| `digestPrefix` | base64 | all | The first two octets of the signed hash value |
| `salt` | base64 | 6 | The salt, 0 to 255 octets |
| `signature` | key material | all | Section 7.3 |

In the versions 2 and 3, the first field after the version is the number of hashed octets. It has no member, and a packet with a number other than 5 has a `body`.

### 5.3 Symmetric Key Encrypted Session Key (3)

| Member | Type | Versions | Meaning |
| --- | --- | --- | --- |
| `version` | number | all | 4 or 6 |
| `cipher` | code | all | The symmetric cipher |
| `aead` | code | 6 | The AEAD algorithm |
| `s2k` | object | all | How the key is derived from the password (section 5.12) |
| `iv` | base64 | 6 | The initialization vector |
| `encryptedSessionKey` | base64 | all | The session key. It is `""` in a version 4 packet without one |
| `tag` | base64 | 6 | The authentication tag, 16 octets |

### 5.4 One-Pass Signature (4)

| Member | Type | Versions | Meaning |
| --- | --- | --- | --- |
| `version` | number | all | 3 or 6 |
| `signatureType` | code | all | The signature type |
| `hash` | code | all | The hash algorithm |
| `algorithm` | code | all | The public-key algorithm |
| `keyId` | hex | 3 | The key ID of the signer, 8 octets |
| `salt` | base64 | 6 | The salt, 0 to 255 octets |
| `fingerprint` | hex | 6 | The fingerprint of the signer's key, 32 octets |
| `last` | boolean | all | `false` if another One-Pass Signature packet for the same data follows |

### 5.5 Public Key (6) and Public Subkey (14)

| Member | Type | Versions | Meaning |
| --- | --- | --- | --- |
| `version` | number | all | 2, 3, 4 or 6 |
| `created` | time | all | When the key was made |
| `expiresAfterDays` | number | 2, 3 | After how many days the key expires, from 0 to 65535, where 0 means that it does not expire |
| `algorithm` | code | all | The public-key algorithm |
| `publicKey` | key material | all | Section 7.1 |

### 5.6 Secret Key (5) and Secret Subkey (7)

These packets have all members of a public key (section 5.5), and the following ones:

| Member | Type | Present | Meaning |
| --- | --- | --- | --- |
| `protection` | object | always | How the secret key is protected |
| `secretKey` | key material | without encryption | Section 7.2 |
| `checksum` | base64 | without encryption, versions 2 to 4 | The checksum of the secret key, 2 octets |
| `encryptedSecretKey` | base64 | with encryption | Everything after the IV, including a checksum, hash or authentication tag |

`protection` has these members:

| Member | Type | Present | Meaning |
| --- | --- | --- | --- |
| `usage` | code | always | The S2K usage octet. 0 means that the secret key is not encrypted |
| `cipher` | code | usage 253 to 255 | The symmetric cipher. For the usages 1 to 252, the usage octet is the cipher |
| `aead` | code | usage 253 | The AEAD algorithm |
| `s2k` | object | usage 253 to 255 | How the key is derived from the password (section 5.12) |
| `iv` | base64 | with encryption, except S2K type 101 | The initialization vector |

These rules apply:

- **Version 6.** A version 6 packet with encryption has a count of one octet after the usage octet, and a count of one octet before the S2K specifier. A packet of this version with the usage 255, which [RFC 9580] does not allow, has a `body`.
- **Whole packet.** The whole packet has a `body` if the size of one of its parts is unknown. This is the case for an unknown algorithm before version 6, for an IV that is not in section 5.13, and for an unknown S2K type.

### 5.7 Compressed Data (8)

| Member | Type | Meaning |
| --- | --- | --- |
| `algorithm` | code | The compression algorithm |
| `data` | base64 | The compressed data |

The decompressed packets can be in `computed`. They cannot replace `data`, because compressing them again can give other octets.

### 5.8 Literal Data (11)

| Member | Type | Meaning |
| --- | --- | --- |
| `format` | code | The format of the content, where the code is the octet, such as 98 for `b` |
| `fileName` | text | The file name, at most 255 octets in UTF-8 |
| `date` | time | The date, or `"1970-01-01T00:00:00Z"` if there is none |
| `text` or `data` | text or base64 | The content (section 3.1) |

### 5.9 User ID (13)

| Member | Type | Meaning |
| --- | --- | --- |
| `userId` | text | The user ID |

### 5.10 User Attribute (17)

| Member | Type | Meaning |
| --- | --- | --- |
| `subpackets` | array | The attributes (section 6.2) |

### 5.11 Symmetrically Encrypted and Integrity Protected Data (18)

| Member | Type | Versions | Meaning |
| --- | --- | --- | --- |
| `version` | number | all | 1 or 2 |
| `cipher` | code | 2 | The symmetric cipher |
| `aead` | code | 2 | The AEAD algorithm |
| `chunkSize` | number | 2 | The size of a chunk in octets: a power of two from 64 to 4194304 |
| `salt` | base64 | 2 | The salt, 32 octets |
| `data` | base64 | all | The encrypted data, including all authentication tags |

The field of `chunkSize` is one octet c from 0 to 16, and the member is `2^(c + 6)`.

### 5.12 String-to-key specifiers

An `s2k` object describes how a key is derived from a password. If a specifier does not fit into it, the whole packet has a `body`.

| Member | Type | S2K types | Meaning |
| --- | --- | --- | --- |
| `type` | code | all | 0, 1, 3, 4 or 101 |
| `hash` | code | 0, 1, 3, 101 | The hash algorithm |
| `salt` | base64 | 1, 3, 4 | The salt: 16 octets for type 4, or else 8 |
| `octetCount` | number | 3 | How many octets are hashed, computed from the count octet |
| `passes` | number | 4 | The number of passes, from 0 to 255 |
| `parallelism` | number | 4 | The degree of parallelism, from 0 to 255 |
| `memoryKiB` | number | 4 | The memory in KiB: a power of two from 1 to 2147483648 |
| `mode` | code | 101 | 1 if the secret key is missing, or 2 if it is on a smart card |
| `serialNumber` | hex | 101 with mode 2 | The serial number of the smart card, 0 to 255 octets |

These rules apply:

- **Octet count.** The field is one octet c, and `octetCount` is `(16 + (c mod 16)) * 2^((c div 16) + 6)`, where `div` is the division without a remainder. The values are from 1024 to 65011712, and each of them has exactly one octet.
- **Memory.** The field is one octet m from 0 to 31, and `memoryKiB` is `2^m`.
- **Type 101.** This type is an extension of GnuPG for secret keys that are stored elsewhere ([GNUPG]). After the hash algorithm, it has the three octets `GNU` and the mode. In mode 2, a count of one octet and the serial number follow.

### 5.13 Sizes of initialization vectors

The size of an `iv` depends on the AEAD algorithm if the object has an `aead`, and on the cipher in all other cases:

| Algorithm | Codes | Size of `iv` |
| --- | --- | --- |
| AEAD algorithm EAX | 1 | 16 |
| AEAD algorithm OCB | 2 | 15 |
| AEAD algorithm GCM | 3 | 12 |
| Ciphers with a block of 8 octets | 1 to 4 | 8 |
| Ciphers with a block of 16 octets | 7 to 13 | 16 |

The size for any other code is not known, and a packet that needs it has a `body`.

## 6. Subpackets

A subpacket is an object with these members:

| Member | Type | Present | Meaning |
| --- | --- | --- | --- |
| `type` | code | always | The subpacket type: 0 to 127 in a signature, and 0 to 255 in a user attribute |
| `critical` | boolean | in a signature, if it is `true` | Whether the critical bit is set |
| `lengthSize` | number | if it is not the default | How many octets the length takes: 1, 2 or 5 |
| Members of the type, or `body` | | always | Sections 6.1, 6.2 and 4.2 |
| `computed` | object | optional | Section 4.4 |

These rules apply:

- **Type.** In a signature, the highest bit of the type octet is the critical bit, and the other seven bits are the type (section 5.2.3.7 of [RFC 9580]). In a user attribute, all eight bits are the type (section 5.12 of [RFC 9580]), and a subpacket has no `critical`.
- **Length.** The length of a subpacket counts the type octet and everything after it. A `lengthSize` of 1 is possible for the lengths 1 to 191, 2 for 192 to 16319, and 5 for all lengths up to 4294967295. The default is the smallest of them. This differs from packet headers, where two octets reach only up to 8383.
- **Area.** The subpackets fill their area exactly. If they do not, or if a subpacket has the length 0, the object around the area has a `body`. This object is the packet, or the subpacket of an embedded signature.

### 6.1 Signature subpackets

| Code | Subpacket | Members |
| --- | --- | --- |
| 2 | Signature Creation Time | `time` (time) |
| 3 | Signature Expiration Time | `seconds` (number, up to 4294967295) after the creation of the signature |
| 4 | Exportable Certification | `exportable` (boolean) |
| 5 | Trust Signature | `level` (number, up to 255), `amount` (number, up to 255) |
| 6 | Regular Expression | `text` (text), without the zero octet at the end |
| 7 | Revocable | `revocable` (boolean) |
| 9 | Key Expiration Time | `seconds` (number, up to 4294967295) after the creation of the key |
| 11 | Preferred Symmetric Ciphers for v1 SEIPD | `ciphers` (array of codes) |
| 12 | Revocation Key | `sensitive` (boolean), `algorithm` (code), `fingerprint` (hex) |
| 16 | Issuer Key ID | `keyId` (hex, 8 octets) |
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
| 31 | Signature Target | `algorithm` (code), `hash` (code), `digest` (base64) |
| 32 | Embedded Signature | `signature`, an object with the members of a Signature packet (section 5.2) |
| 33 | Issuer Fingerprint | `version` (number, up to 255), `fingerprint` (hex) |
| 35 | Intended Recipient Fingerprint | `version` (number, up to 255), `fingerprint` (hex) |
| 39 | Preferred AEAD Ciphersuites | `ciphersuites`, an array of objects with a `cipher` (code) and an `aead` (code) |

All other types have a `body`.

These rules apply:

- **Sizes.** A member without a size in the table takes all octets that are left. A `fingerprint`, a `digest` and the `octets` of flags can have any number of octets, also none.
- **Arrays of codes.** An array of codes has one entry for each octet, in the order of the octets.
- **Revocation Key.** The class octet is 0xC0 if `sensitive` is `true`, and 0x80 if it is `false`. A subpacket with another class has a `body`.
- **Embedded Signature.** The object in `signature` has no `type`, no `header`, no `body` and no `computed`. An embedded signature can contain other embedded signatures. The one in a Signature packet is level 1, and every subpacket for a level above 16 has a `body`.

### 6.2 User attribute subpackets

| Code | Subpacket | Members |
| --- | --- | --- |
| 1 | Image | `format` (code), `data` (base64) |

The members are for an image with a version 1 header of 16 octets whose 12 reserved octets are zero. Other images and all other types have a `body`.

## 7. Key material

The members of key material depend on the public-key algorithm. Material of an unknown algorithm has a `body`. Composite algorithms have a member for each of their parts, in the order of the octets. A member with a size has the type base64, and stands for exactly this number of octets. The number in parentheses after an algorithm is its code.

### 7.1 Public keys

| Algorithms | Members |
| --- | --- |
| RSA (1, 2, 3) | `n` (MPI), `e` (MPI) |
| Elgamal (16, 20) | `p` (MPI), `g` (MPI), `y` (MPI) |
| DSA (17) | `p` (MPI), `q` (MPI), `g` (MPI), `y` (MPI) |
| ECDH (18) | `curve` (curve), `point` (MPI), `kdf` |
| ECDSA (19), EdDSALegacy (22) | `curve` (curve), `point` (MPI) |
| X25519 (25) | `x25519` (32 octets) |
| X448 (26) | `x448` (56 octets) |
| Ed25519 (27) | `ed25519` (32 octets) |
| Ed448 (28) | `ed448` (57 octets) |
| ML-DSA-65+Ed25519 (30) | `ed25519` (32 octets), `mlDsa65` (1952 octets) |
| ML-DSA-87+Ed448 (31) | `ed448` (57 octets), `mlDsa87` (2592 octets) |
| SLH-DSA-SHAKE-128s (32), SLH-DSA-SHAKE-128f (33) | `slhDsa` (32 octets) |
| SLH-DSA-SHAKE-256s (34) | `slhDsa` (64 octets) |
| ML-KEM-768+X25519 (35) | `x25519` (32 octets), `mlKem768` (1184 octets) |
| ML-KEM-1024+X448 (36) | `x448` (56 octets), `mlKem1024` (1568 octets) |

`kdf` is an object with the `hash` (code) and the `cipher` (code) that ECDH uses to wrap a session key. It stands for the usual parameters: a count of 3, a reserved octet of 1, and the two codes. Material with other parameters has a `body`.

### 7.2 Secret keys

| Algorithms | Members |
| --- | --- |
| RSA (1, 2, 3) | `d` (MPI), `p` (MPI), `q` (MPI), `u` (MPI) |
| Elgamal (16, 20), DSA (17) | `x` (MPI) |
| ECDH (18), ECDSA (19), EdDSALegacy (22) | `secret` (MPI) |
| X25519 (25) | `x25519` (32 octets) |
| X448 (26) | `x448` (56 octets) |
| Ed25519 (27) | `ed25519` (32 octets) |
| Ed448 (28) | `ed448` (57 octets) |
| ML-DSA-65+Ed25519 (30) | `ed25519` (32 octets), `mlDsa65` (32 octets) |
| ML-DSA-87+Ed448 (31) | `ed448` (57 octets), `mlDsa87` (32 octets) |
| SLH-DSA-SHAKE-128s (32), SLH-DSA-SHAKE-128f (33) | `slhDsa` (64 octets) |
| SLH-DSA-SHAKE-256s (34) | `slhDsa` (128 octets) |
| ML-KEM-768+X25519 (35) | `x25519` (32 octets), `mlKem768` (64 octets) |
| ML-KEM-1024+X448 (36) | `x448` (56 octets), `mlKem1024` (64 octets) |

The members of the algorithms 25 to 36 have the same names as in a public key, but they contain the secret key or its seed.

### 7.3 Signatures

| Algorithms | Members |
| --- | --- |
| RSA (1, 2, 3) | `s` (MPI) |
| Elgamal (16, 20), DSA (17), ECDSA (19), EdDSALegacy (22) | `r` (MPI), `s` (MPI) |
| Ed25519 (27) | `ed25519` (64 octets) |
| Ed448 (28) | `ed448` (114 octets) |
| ML-DSA-65+Ed25519 (30) | `ed25519` (64 octets), `mlDsa65` (3309 octets) |
| ML-DSA-87+Ed448 (31) | `ed448` (114 octets), `mlDsa87` (4627 octets) |
| SLH-DSA-SHAKE-128s (32) | `slhDsa` (7856 octets) |
| SLH-DSA-SHAKE-128f (33) | `slhDsa` (17088 octets) |
| SLH-DSA-SHAKE-256s (34) | `slhDsa` (29792 octets) |

### 7.4 Encrypted session keys

| Algorithms | Members |
| --- | --- |
| RSA (1, 2, 3) | `c` (MPI) |
| Elgamal (16, 20) | `c1` (MPI), `c2` (MPI) |
| ECDH (18) | `ephemeral` (MPI), `wrappedKey` (base64) |
| X25519 (25) | `ephemeral` (32 octets), `cipher` (code), `wrappedKey` (base64) |
| X448 (26) | `ephemeral` (56 octets), `cipher` (code), `wrappedKey` (base64) |
| ML-KEM-768+X25519 (35) | `ephemeral` (32 octets), `mlKem768` (1088 octets), `cipher` (code), `wrappedKey` (base64) |
| ML-KEM-1024+X448 (36) | `ephemeral` (56 octets), `mlKem1024` (1568 octets), `cipher` (code), `wrappedKey` (base64) |

These rules apply:

- `cipher` is present in packets of the versions 2 and 3, and absent in version 6. Its octet is not encrypted.
- `wrappedKey` follows a count of one octet. This count also covers the octet of `cipher`, so both together have at most 255 octets.
- `c1` is the value g^k mod p, and `c2` contains the session key.

## 8. Conformance

### 8.1 Encoders

- An encoder MUST accept any octets, and MUST only write `packets` that reproduce them. The simplest way to ensure this is to convert each object back, and to use a `body` if the result differs.
- An encoder MUST choose between members and `body` as section 4.2 says, and between `text` and `data` as section 3.1 says. It MUST write hex in lowercase, and MUST leave out members that have their default value or are empty: `lengthSize`, `critical` and `header`. Two encoders then give the same packets for the same octets.
- An encoder SHOULD write members in the order of the tables in this document. This makes documents easy to compare.

### 8.2 Decoders

A decoder either returns the exact octets of a document or rejects it. It MUST reject a document that breaks a rule of this document, and MUST NOT repair it or guess a value. In particular, it MUST reject these documents:

- The format version is not `1`.
- An object anywhere has two members with the same name.
- An object has a member that this document does not define for it, or a required member is missing.
- A value has the wrong type or size, or does not fit its field.

These differences are not errors:

- **Choices of the encoder.** A decoder MUST accept a `body`, either of `text` and `data`, uppercase hex and default values, also where an encoder has to choose another form.
- **Descriptions.** A decoder MUST ignore `name`, `names`, `armor`, `computed` and other members of a document, whatever they contain. Only the rule about two members with the same name applies to them as well.
- **Order.** A decoder MUST NOT depend on the order of members.
- **Numbers.** A decoder MAY accept a whole number that has a fraction or an exponent, such as `1.0`, because many JSON parsers do not show the difference.

If a decoder rejects a document after it has passed on the octets of earlier packets, its caller has to discard them.

### 8.3 Schema and invalid documents

Two files help to check a program. If one of them differs from this document, this document applies.

- [SCHEMA] is a schema for documents in CDDL ([RFC 8610]). It names the rules that it cannot express.
- [INVALID] is a list of documents that a decoder rejects, each with the reason.

## 9. Security considerations

- **Secrets.** The JSON form of a secret key contains the same secrets as the key, and `computed` can contain decrypted data and decrypted secret keys. Such a document needs the same protection as the original.
- **Trust.** Anyone can write a document in which a `name` contradicts its code, or `computed` contradicts the packets. A program MUST NOT base decisions on them unless it trusts their source. Otherwise, it has to compute fingerprints itself.
- **Signatures.** A signature covers octets, and never the JSON. A program that verifies a signature has to convert the packets to octets first.
- **Several forms.** Different documents can stand for the same octets. A program that compares or hashes OpenPGP data has to convert the documents to octets first.
- **Strict decoders.** JSON parsers differ in which value they keep if an object has the same name twice, and many of them do not report it. A decoder has to check this itself while it parses. If it accepts more than section 8.2 allows, it can give octets that a stricter program in front of it did not check.
- **Display.** Anyone can put any text into a packet. A program that shows it SHOULD escape control characters and characters that change the direction of text.
- **Resources.** Small compressed data can decompress to very large data, and it can contain itself. An encoder SHOULD limit how deeply and how much it decompresses, and a decoder SHOULD limit the depth and the size of the documents that it parses. Certificates from a keyserver become almost three times as long in JSON.
- **Privacy.** A document has all personal data of its packets, such as names, email addresses, file names, times and key IDs. `computed` can reveal more, such as decrypted content or the result of a password check.

## 10. IANA considerations

This document has no actions for IANA. The media type `application/json` applies to a single document. A file with several documents (section 2.2) is not a single JSON text.

## 11. References

### 11.1 Normative references

- [RFC 1034]: Domain Names - Concepts and Facilities, STD 13, November 1987
- [RFC 2119]: Key words for use in RFCs to Indicate Requirement Levels, BCP 14, March 1997
- [RFC 3339]: Date and Time on the Internet: Timestamps, July 2002
- [RFC 3629]: UTF-8, a transformation format of ISO 10646, STD 63, November 2003
- [RFC 4648]: The Base16, Base32, and Base64 Data Encodings, October 2006
- [RFC 7493]: The I-JSON Message Format, March 2015
- [RFC 8174]: Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words, BCP 14, May 2017
- [RFC 8259]: The JavaScript Object Notation (JSON) Data Interchange Format, STD 90, December 2017
- [RFC 9580]: OpenPGP, July 2024
- [RFC 9980]: Post-Quantum Cryptography in OpenPGP, June 2026
- [UNICODE]: The Unicode Standard, The Unicode Consortium
- [X.690]: Information technology - ASN.1 encoding rules: Specification of Basic Encoding Rules (BER), Canonical Encoding Rules (CER) and Distinguished Encoding Rules (DER), ITU-T Recommendation X.690

### 11.2 Informative references

- [EXAMPLES]: Examples, the file `examples.md` next to this document
- [GNUPG]: The GNU Privacy Guard, file `doc/DETAILS`, section "GNU extensions to the S2K algorithm"
- [GPGPDUMP]: gpgpdump, an OpenPGP packet visualizer
- [HKP]: OpenPGP HTTP Keyserver Protocol, draft-ietf-openpgp-hkp-02, November 2026, work in progress
- [HOCKEYPUCK]: Hockeypuck, an OpenPGP keyserver
- [IANA]: OpenPGP registries, Internet Assigned Numbers Authority
- [INVALID]: Invalid documents, the file `invalid-documents.md` next to this document
- [LibrePGP]: LibrePGP Message Format, draft-koch-librepgp-06, September 2026, work in progress
- [RFC 2440]: OpenPGP Message Format, November 1998
- [RFC 4880]: OpenPGP Message Format, November 2007
- [RFC 8610]: Concise Data Definition Language (CDDL), June 2019
- [RNP]: RNP, an OpenPGP library and command line program
- [SCHEMA]: Schema for documents, the file `schema.cddl` next to this document

[EXAMPLES]: https://github.com/rpgp/cli/blob/main/pgp-json/examples.md
[GNUPG]: https://gnupg.org/
[GPGPDUMP]: https://github.com/goark/gpgpdump
[HKP]: https://datatracker.ietf.org/doc/draft-ietf-openpgp-hkp/
[HOCKEYPUCK]: https://github.com/hockeypuck/hockeypuck
[IANA]: https://www.iana.org/assignments/openpgp/
[INVALID]: https://github.com/rpgp/cli/blob/main/pgp-json/invalid-documents.md
[LibrePGP]: https://datatracker.ietf.org/doc/draft-koch-librepgp/
[RFC 1034]: https://www.rfc-editor.org/rfc/rfc1034
[RFC 2119]: https://www.rfc-editor.org/rfc/rfc2119
[RFC 2440]: https://www.rfc-editor.org/rfc/rfc2440
[RFC 3339]: https://www.rfc-editor.org/rfc/rfc3339
[RFC 3629]: https://www.rfc-editor.org/rfc/rfc3629
[RFC 4648]: https://www.rfc-editor.org/rfc/rfc4648
[RFC 4880]: https://www.rfc-editor.org/rfc/rfc4880
[RFC 7493]: https://www.rfc-editor.org/rfc/rfc7493
[RFC 8174]: https://www.rfc-editor.org/rfc/rfc8174
[RFC 8259]: https://www.rfc-editor.org/rfc/rfc8259
[RFC 8610]: https://www.rfc-editor.org/rfc/rfc8610
[RFC 9580]: https://www.rfc-editor.org/rfc/rfc9580
[RFC 9980]: https://www.rfc-editor.org/rfc/rfc9980
[RNP]: https://github.com/rnpgp/rnp
[SCHEMA]: https://github.com/rpgp/cli/blob/main/pgp-json/schema.cddl
[UNICODE]: https://www.unicode.org/versions/latest/
[X.690]: https://www.itu.int/rec/T-REC-X.690
