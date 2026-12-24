# OpenPGP in JSON

Status: draft. Until `pgp-json` 1.0 is released, the format can change without a new format version.

## Abstract

This document defines a JSON format for OpenPGP data. Every sequence of octets has a JSON form, and this form converts back to the same octets. The format shows the fields of each packet with their meaning. Optional parts describe the ASCII armor around the packets, the certificates that the packets form, and their status.

An encoder converts OpenPGP data to this format, and a decoder converts it back.

## 1. Introduction

OpenPGP data is a sequence of binary packets ([RFC 9580]). A program that wants to read one field needs a parser for the whole binary format. Tools print packets as text for people, but each tool has a layout of its own, and the text cannot be converted back to packets.

This document defines a JSON format for this data. It has parts for packets, for the ASCII armor around them, and for certificates and their status. Each part works on its own, and a program combines the parts that it needs.

The format has four goals:

- **Lossless.** Every sequence of octets has a JSON form, and converting it back gives the same octets. This includes damaged packets and packets of unknown types.
- **Readable.** Values have their meaning, such as `"2019-01-22T11:56:25Z"`, and codes have names.
- **Predictable.** The same octets give the same packets in JSON, whichever program writes them. Only names, computed values and omitted members can differ.
- **Composable.** An object has the same form wherever it appears, also inside other formats.

The format is a representation of octets. It does not define how to verify a signature, how to decrypt data, or which packets form a correct message. A program needs no cryptography to convert in either direction.

### 1.1 Parts

| Part | Section | What it holds |
| --- | --- | --- |
| `packets` | 4 to 7 | Packets with all their octets |
| `computed` | 4.4 | What a program finds out about a packet, such as its fingerprint, its position or its decrypted contents |
| `armor` | 2.1 | The ASCII armor around the packets |
| `certificates` | 8 | Keys with their user IDs, subkeys, signatures and status |

Two rules make it possible to combine them freely:

- **Only `packets` holds the octets.** The other parts describe them, and a decoder ignores these parts.
- **Every part is optional.** A document needs only `packets` or `certificates`. Section 9 shows which parts fit which use.

### 1.2 Conventions and terms

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 ([RFC 2119], [RFC 8174]) when, and only when, they appear in all capitals, as shown here.

This document uses these terms:

- A **block** is one sequence of octets with OpenPGP data: the decoded contents of one armored block, or a whole file without armor.
- A **document** is the JSON object of section 2.
- An **encoder** converts a block to one or more documents, from OpenPGP to JSON.
- A **decoder** converts a document to octets, from JSON to OpenPGP.
- A **consumer** is any other program that uses a document, for example to show it or to search it.
- A **member** is a name and its value in a JSON object.
- A **field** is a part of a packet that [RFC 9580] defines.

All numbers in this document are decimal, unless they start with `0x`. Lengths and sizes are numbers of octets.

These documents define the packets and their fields:

| Part | Defined in |
| --- | --- |
| Packets, headers, ASCII armor, and the registries of all codes ([IANA]) | [RFC 9580] |
| Version 3 of keys, signatures and Public Key Encrypted Session Key packets | [RFC 9580] |
| Version 2 of these packets | Section 5.5.2 of [RFC 4880] for keys. This document gives every version 2 packet the layout of version 3 |
| Algorithms 30 to 36 | [RFC 9980] |
| Signatures of the algorithms 16 and 20 | This document (section 7.3). [RFC 2440] allows signatures with the algorithm 20, but does not define their fields. The algorithm 16 is only for encryption |
| Modification Detection Code packet (19) | Section 5.14 of [RFC 4880] |
| S2K type 101 | [GNUPG] |
| Keygrip | [KEYGRIP] |

[RFC 9580] obsoletes [RFC 4880]. This document needs [RFC 4880] and [RFC 2440] only for the parts in this table.

Version 5 of keys, signatures and Symmetric Key Encrypted Session Key packets, the packet type 20, and the subpackets 34, 37 and 38 are from [LibrePGP]. That document is a draft and can still change. These parts therefore have no members here, and always have a `body` (section 4.2).

### 1.3 Existing formats

There are other JSON formats for OpenPGP data:

| Format | What it holds |
| --- | --- |
| [RNP] with `--list-packets --json` | The fields of each packet, and optionally the values of the MPIs and the raw packets |
| [GPGPDUMP] with `--json` | A tree of items for each packet, with names, values and notes for people |
| [HOCKEYPUCK] | The certificates of a keyserver, with the octets of each packet |
| Section 7.1.1 of [HKP] | The certificates that a search on a keyserver finds |

This format covers the packets, fields and certificates of these formats, but its names and its structure are new. The main difference is that the members of a packet are enough to get its octets back. None of the formats above defines this.

## 2. Document

A document is a JSON object ([RFC 8259]). It MUST follow the restrictions of I-JSON ([RFC 7493]): the encoding is UTF-8, no object has two members with the same name, and no string has a surrogate without its pair or a noncharacter.

A document has these members:

| Member | Type | Present | Value |
| --- | --- | --- | --- |
| `formatVersion` | number | always | `1` (section 2.4) |
| `packets` | array | unless the document has only `certificates` | The packets (section 4), in the order of their octets |
| `armor` | object | optional | The ASCII armor around the block (section 2.1) |
| `checkedAt` | time | if the document has a `status` | The time for which each `status` in the document holds (section 8.5) |
| `certificates` | array | optional | The certificates (section 8) |

These rules apply:

- A document MUST have `packets`, `certificates`, or both.
- The octets of a document are the octets of the entries of `packets`, one after another. An empty array stands for no octets.
- A document without `packets` describes certificates. It has no octets, and a decoder rejects it (section 10.2).

This is a document with a single User ID packet, for the octets `cd05416c696365`:

```json
{
  "formatVersion": 1,
  "packets": [{ "type": { "code": 13, "name": "User ID" }, "userId": "Alice" }]
}
```

### 2.1 Armor

`armor` describes the ASCII armor around a block (section 6 of [RFC 9580]). It is an object with these members:

| Member | Type | Present | Meaning |
| --- | --- | --- | --- |
| `type` | text | always | The words between `-----BEGIN PGP ` and `-----` in the first line, such as `PUBLIC KEY BLOCK` |
| `headers` | array of texts | if there are any | The armor headers, one entry for each line |
| `checksum` | base64 | if there is one | The checksum in the armor, 3 octets |
| `text` or `data` | text or base64 | for the type `SIGNED MESSAGE` | The text of a cleartext signed message (section 3.1) |

These rules apply:

- **Headers.** The armor headers are the lines between the first line and the empty line. Each entry is one line without its line ending and without white space at its end. An encoder replaces octets that are not valid UTF-8 with the character U+FFFD.
- **Checksum.** An encoder gives the checksum as it is in the armor, even if it is wrong.
- **Cleartext.** The text of a cleartext signed message is without dash escapes, and without the line ending before the signature. Its other line endings are those of the file.

`armor` describes the armor, but it does not keep all of it. The length of the lines, white space, and text outside of the armor are lost. This document does not define how to create armor from a document.

The packets do not depend on the armor. A decoder MUST ignore `armor`, and MUST NOT reject a document because of it. The only exception is an object with two members of the same name (section 10.2).

### 2.2 Several documents

A file can give several documents. An encoder puts them one after another, with a line feed (U+000A) after each. The result is a document sequence. A program that reads it needs a JSON parser that can stop after one value.

An encoder starts a new document in these cases:

- **Armored blocks.** Each armored block has a document of its own, in the order of the blocks. A cleartext signed message gives two documents. The first has an `armor` with the type `SIGNED MESSAGE` and the text, and its `packets` is an empty array. The second has the signature.
- **Parts of a block.** An encoder MAY start a new document before any packet of a block. If a block has many certificates, it SHOULD start one before each Public Key (6) or Secret Key (5) packet.

These rules apply to the documents of one block:

- The octets of the block are those of all its documents together, in their order.
- Only the last document has `armor`. In a file with armor, this member therefore marks the end of each block.
- Only the last document can end with `raw` octets (section 4.3) or with a packet of indeterminate length (section 4.1).
- An encoder MUST NOT divide a certificate between documents if it writes `certificates`. It then starts a new document only before a Public Key (6) or Secret Key (5) packet.
- `certificates` describes the packets of its own document, and a number in `packet` (section 8.1) counts them.

### 2.3 Other members

A program MAY add members of its own in these places:

- a document
- `armor`
- `computed` (section 4.4)
- every object that section 8 defines: a certificate, a key, a user ID, a user attribute, a signature, a `status` and a `revocation`

The name of such a member MUST have the form of a domain name ([RFC 1034]), a colon, and a local name, such as `example.org:score`. The domain name SHOULD belong to the author of the member. The names in this document have no colon, so a member of this kind cannot collide with a member of a later revision.

A decoder or consumer MUST ignore members that it does not know in these places. In all other objects, a decoder MUST reject them (section 10.2), because they could stand for octets.

### 2.4 Versions and extensions

`formatVersion` names the rules of this document. Its value is `1`. A decoder MUST reject a document with another value.

The format changes in these ways:

- **New descriptions.** A later revision of this document can add members in the places of section 2.3. They do not change the octets, so the format version stays the same.
- **New members for octets.** A later revision can define members for an object that has a `body` under this revision, for example for a new algorithm or a new packet type. The format version stays the same. A decoder that implements this revision rejects the object because it does not recognize the new members.
- **Other changes.** Any change that gives an existing member another meaning, or that makes a decoder produce other octets for a document of this revision, needs a new format version.

An encoder that wants every decoder of format version 1 to accept a document uses `body` for objects that this revision cannot represent with members.

New codes need no change. A code that this document does not mention is a number like any other, and only its `name` is missing (section 3).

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

- **Numbers.** A number stands for a field of a fixed size, and its range is that of the field. A field of one octet has the range 0 to 255. The largest fields have four octets and the range 0 to 4294967295. This limits a single length field, but not the data. A packet with partial body lengths or an indeterminate length can be longer (section 4.1), and a number that stands for no field, such as an `offset` (section 4.4), has no such limit. An encoder MUST write a number without a minus sign, a fraction or an exponent. A decoder MUST reject a number that is negative, that is not whole, or that is too large for its field. A decoder MAY reject a whole number that has a fraction or an exponent, such as `1.0`, because many JSON parsers do not show the difference.
- **Booleans.** `true` stands for the octet 1 and `false` for the octet 0, unless the table of the member gives other octets. A field with any other octet has no boolean (section 4.2).
- **Base64.** This is the type for all binary data except identifiers. The string has the standard alphabet with `+` and `/`, padding with `=`, and no line breaks. A decoder MUST reject other characters, missing padding, and unused bits that are not zero. The same octets therefore always have the same form. Zero octets give the empty string. I-JSON recommends the variant base64url, but this format uses the same alphabet as ASCII armor.
- **Identifiers.** Fingerprints, key IDs and similar identifiers have the type hex, because people compare them with what other programs show. An encoder MUST use lowercase digits. A decoder MUST accept both cases, and MUST reject a string with an odd number of digits.
- **Text.** Octets are text if they are valid UTF-8 ([RFC 3629]) and have none of these characters: U+0000, the noncharacters U+FDD0 to U+FDEF, and the last two code points of each plane, from U+FFFE and U+FFFF up to U+10FFFE and U+10FFFF ([UNICODE]). I-JSON does not allow noncharacters, and some databases do not accept U+0000. The string has exactly the characters that the octets encode, and an encoder MUST NOT normalize it. JSON escapes such as `\n` are allowed, because they stand for the same characters. A decoder MUST reject a string with one of the characters above. An object with a text that breaks this rule has a `body` (section 4.2).
- **Times.** A time stands for a field of four octets with the seconds since 1970-01-01T00:00:00Z. Its form is exactly `YYYY-MM-DDThh:mm:ssZ`, with the capital letters `T` and `Z`, without a fraction of a second and without another time zone. The range is `1970-01-01T00:00:00Z` to `2106-02-07T06:28:15Z`. A decoder MUST reject every other string, including a date that does not exist and the second 60.
- **MPIs.** The string has the octets of the number in base64, with the most significant octet first. The first octet MUST NOT be zero, and the number zero is `""`. The bit count follows from the value. A number can have at most 65535 bits.
- **Codes.** `code` is a number from 0 to 255, unless a table gives a smaller range. Its meaning comes from the registry of the field ([IANA]).
- **Flags.** `octets` has all octets of the field, including zero octets at its end. Bit 0 is the least significant bit of the first octet, and bit 8 is the least significant bit of the second octet.
- **Curves.** `oid` is the object identifier of the curve in dotted decimal form, such as `1.3.132.0.34`. It has at least two numbers. A number has no leading zero and is below 18446744073709551616. The first number is 0, 1 or 2, and the second number is below 40 unless the first is 2. The field has the octets of the identifier in their shortest form ([X.690]), after one octet with their count (section 9.2 of [RFC 9580]). Any other field has no curve (section 4.2).
- **Names.** `name` and `names` are for people. A decoder MUST ignore them, and a consumer MUST NOT use them in the place of a code. This document does not define them, so programs can use different ones. The examples have the names that `pgp-json` uses, which are those of the registries or short forms of them. An encoder SHOULD leave out the name of a code that it does not know. `names` has one entry for each bit that is set, in the order of the bits. A flag without a name is `bit` and its position, such as `bit 12`.

No member is ever `null`.

Octet counts are not in the JSON, because a decoder can compute them. This applies to every count that [RFC 9580] defines inside a packet, such as the bit count of an MPI, the length of a file name, and the length of a subpacket area. A decoder MUST reject a value that is too long for its count, such as a file name of more than 255 octets.

### 3.1 Text or data

Some content can be text or anything else, such as the content of a Literal Data packet. It is in one of two members:

- `text`, if the octets are text without control characters. Tabs, line feeds and carriage returns are allowed. The control characters are U+0000 to U+001F and U+007F to U+009F.
- `data`, in base64, in all other cases.

An encoder MUST choose the member by this rule. A decoder MUST accept either one, also if the encoder had to choose the other. It MUST reject an object that has both or neither.

## 4. Packets

A packet is an object with these members:

| Member | Value | Present |
| --- | --- | --- |
| `type` | The packet type ID, as a code from 0 to 63 | Always, except with `raw` |
| `header` | The form of the header (section 4.1) | If it is not the default |
| The members of the type | Section 5 | If they can represent the packet |
| `body` | The body of the packet, in base64 (section 4.2) | If the members of the type cannot |
| `raw` | Octets that are not a complete packet (section 4.3) | For such octets, with no other member except `computed` |
| `omitted` | Members that the encoder left out (section 4.5) | If there are any |
| `computed` | Values that a decoder ignores (section 4.4) | Optional |

The octets of a packet are its header and its body. The body is everything after the header. In a packet with partial body lengths, it is the contents of all parts together.

The members show what the octets say, but not that the packet is correct. A packet can have members and still break the rules of [RFC 9580]. Examples are partial body lengths on a packet type that does not allow them, a salt or a fingerprint of the wrong length, and Argon2 parameters outside of their range. A program that uses a packet has to check these rules itself.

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

- **Indeterminate length.** A `lengthSize` of 0 is an indeterminate length. Such a packet extends to the end of the block, so it MUST be the last entry of `packets`.
- **Partial body lengths.** Each entry of `partialBodyLengths` is a power of two from 1 to 1073741824. The entries are in the order of the parts, and together they MUST NOT be longer than the body. The last part holds what the others leave, and `lengthSize` is the size of its length. Only the OpenPGP format has `partialBodyLengths`.
- **Defaults.** An encoder MUST leave out `lengthSize` if it is the default, and MUST leave out `header` if it would be empty.

A decoder MUST reject a header that is not possible. Examples are a `lengthSize` that the length cannot have, and the Legacy format with a packet type above 15.

### 4.2 Body

Three kinds of objects have either their own members or a `body` with the type base64:

| Object | What `body` contains |
| --- | --- |
| A packet | Everything after the packet header |
| A subpacket (section 6) | Everything after the subpacket type |
| Key material (section 7) | All octets of the material |

An encoder MUST use the members if they reproduce the original octets and `body` otherwise. The only exception is an embedded signature that is nested more than 16 levels deep (section 6.1). The members cannot reproduce the original octets in these cases:

- The packet type, the subpacket type, the version or the algorithm has no members in this document.
- A field is cut off, or octets follow the last field.
- A count in the packet does not agree with what it counts.
- A field has a value that its member cannot have. Examples are a text that is not valid UTF-8, a boolean octet of 2, and a chunk size above the range.
- A field is not in its shortest or usual form. Examples are an MPI whose bit count is not exact, and an object identifier with needless octets.
- A field with a fixed value has another value, such as the reserved octets of an image header.

An encoder MUST use `body` for the smallest object that needs it. A signature with a damaged MPI, for example, has a `body` in its key material, and its other members stay readable. All other objects, such as `protection`, `s2k` and `kdf`, have no `body`. If one of them cannot represent its octets, the closest object of the three kinds around it has the `body`.

An object MUST NOT have both a `body` and members of its own. The members `type`, `header`, `critical`, `lengthSize` and `computed` can be next to a `body`.

A decoder MUST accept a `body` in each of these objects, also where members are possible. An encoder that follows an older revision of this document uses `body` where a later revision has members (section 2.4).

### 4.3 Raw octets

Some octets are not a complete packet: the first octet is below 0x80, a header is cut off, or fewer octets follow than the header promises. An encoder MUST put everything from there to the end of the block into one entry with only `raw`, and optionally `computed`. `raw` has the type base64.

An entry with `raw` MUST be the last entry of `packets`, and a decoder MUST reject it in any other place.

### 4.4 Computed values

A packet or a subpacket can have `computed`, an object with values that are not needed to get the octets back. A decoder MUST ignore it, whatever it contains (section 10.2). All members are optional:

| Member | Type | Value |
| --- | --- | --- |
| `fingerprint` | hex | The fingerprint of a key |
| `keyId` | hex | The key ID of a key |
| `keygrip` | hex | The keygrip that GnuPG uses for a key ([KEYGRIP]) |
| `packets` | array of packets | The packets inside compressed data, or inside encrypted data that the encoder can decrypt |
| `secretKey` | key material | A secret key that the encoder can decrypt, with the members of section 7.2 |
| `warnings` | array of texts | Notes for people, such as why a packet has a `body`, that a program rejects the packet, or that a password is wrong |
| `signer` | hex | The fingerprint of the key that made a signature |
| `status` | object | Whether a signature is valid (section 8.5) |
| `octets` | base64 | All octets of the packet or subpacket, including its header |
| `offset` | number | Where the packet starts, as a number of octets from the start of the block, or of the decompressed or decrypted data |
| `length` | number | How many octets the packet takes, including its header |

An encoder computes the fingerprint and the key ID of a key as the version of the key defines (section 5.5.4 of [RFC 9580]).

### 4.5 Omitted members

An encoder MAY leave out members, for example the content of a large message, or a private user ID. The object then has the member `omitted`. This is an object with the name of each member that is left out, and these values:

| Member | Type | Meaning |
| --- | --- | --- |
| `length` | number | How many octets were left out |
| `sha256` | hex | The SHA-256 hash ([FIPS 180-4]) of these octets, 32 octets |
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

- **Objects.** These objects can have `omitted`: a packet, a subpacket, key material, `recipient`, `protection`, `s2k`, `kdf`, and the `signature` of an embedded signature. In all other objects, such as a code or a curve, no member can be left out. An encoder leaves out the whole object there.
- **Names.** Each name in `omitted` is that of a member that the object would otherwise have. This includes `body` and `raw`. If the content can be `text` or `data`, the name is `data`. The members `type`, `header`, `critical`, `lengthSize` and `computed` MUST NOT be left out.
- **No duplicates.** An object MUST NOT have a member that is also in `omitted`. If `data` is in `omitted`, the object has neither `text` nor `data`.
- **Length and hash.** `length` and `sha256` are only for members of the types base64, hex, text and MPI. They describe the octets that the string of the member stands for. For a text, these are its octets in UTF-8.
- **Raw octets.** If `raw` is left out, the entry has only `omitted`, and optionally `computed`.
- **Private values.** If a value is left out because it is private, the encoder MUST NOT give its `length` or `sha256`. Anyone could check a guess with them.

A decoder MUST reject a document with `omitted` unless it can obtain the missing octets from another source. How it obtains them is outside the scope of this specification. The decoder MUST then check the octets against `length` and `sha256`, if these are present, and MUST reject the document if they differ.

## 5. Packet types

Packet types that are not in this section always have a `body`. These are the Symmetrically Encrypted Data (9), Marker (10), Trust (12) and Padding (21) packets, the former Modification Detection Code packet (19), and all reserved, private and unknown types.

These rules apply to all tables of this section:

- The number in parentheses is the packet type ID.
- Members are required, unless the table says otherwise.
- The members stand for the fields of the packet in the layout of its version. A packet of a version that is not in the table has a `body`.
- The size of each `iv` is in section 5.13.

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

In the versions 2 and 3, the first field after the version is the number of hashed octets. It is always 5 and has no member. A packet with another number has a `body`.

The octets of each subpacket array MUST fit the count of its area. This is 65535 octets in version 4, and 4294967295 octets in version 6.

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
| `expiresAfterDays` | number | 2, 3 | How many days the key is valid, from 0 to 65535, where 0 means that it does not expire |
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

- **Version 6.** A version 6 packet with encryption has a count of one octet after the usage octet, and a count of one octet before the S2K specifier. [RFC 9580] does not allow the usage 255 in this version, so a packet with it has a `body`.
- **Whole packet.** Three cases need a `body` for the whole packet. Before version 6, nothing in the packet says where a public key of an unknown algorithm ends. With an unknown cipher or AEAD algorithm, the size of the IV can be unknown (section 5.13). An S2K specifier of an unknown type has no known size.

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

The field of `chunkSize` is one octet c from 0 to 16, and the member is `2^(c + 6)`. A packet with a larger octet has a `body`.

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

- **Octet count.** The field is one octet c, and `octetCount` is `(16 + (c mod 16)) * 2^((c div 16) + 6)`, where `div` is the division without a remainder. The values are from 1024 to 65011712, and each of them has exactly one octet. A decoder MUST reject a number that no octet stands for.
- **Memory.** The field is one octet m from 0 to 31, and `memoryKiB` is `2^m`. A specifier with a larger octet does not fit.
- **Type 101.** This type is an extension of GnuPG for secret keys that are stored elsewhere ([GNUPG]). After the hash algorithm, it has the three octets `GNU` and the mode. In mode 2, a count of one octet and the serial number follow. A specifier with other octets does not fit.

### 5.13 Sizes of initialization vectors

The size of an `iv` depends on the AEAD algorithm if the object has an `aead`, and on the cipher in all other cases:

| Algorithm | Codes | Size of `iv` |
| --- | --- | --- |
| AEAD algorithm EAX | 1 | 16 |
| AEAD algorithm OCB | 2 | 15 |
| AEAD algorithm GCM | 3 | 12 |
| Ciphers with a block of 8 octets | 1 to 4 | 8 |
| Ciphers with a block of 16 octets | 7 to 13 | 16 |

The size for any other code is not known, and a packet that needs it has a `body`. A decoder MUST reject an `iv` of another size, and an `iv` next to a code that is not in this table.

## 6. Subpackets

A subpacket is an object with these members:

| Member | Type | Present | Meaning |
| --- | --- | --- | --- |
| `type` | code | always | The subpacket type: 0 to 127 in a signature, and 0 to 255 in a user attribute |
| `critical` | boolean | in a signature, if it is `true` | Whether the critical bit is set |
| `lengthSize` | number | if it is not the default | How many octets the length takes: 1, 2 or 5 |
| Members of the type, or `body` | | always | Sections 6.1, 6.2 and 4.2 |
| `omitted` | object | if members are left out | Section 4.5 |
| `computed` | object | optional | Section 4.4 |

These rules apply:

- **Type.** In a signature, the highest bit of the type octet is the critical bit, and the other seven bits are the type (section 5.2.3.7 of [RFC 9580]). In a user attribute, all eight bits are the type (section 5.12 of [RFC 9580]), and a subpacket has no `critical`.
- **Length.** The length of a subpacket counts the type octet and everything after it. A `lengthSize` of 1 is possible for the lengths 1 to 191, 2 for 192 to 16319, and 5 for all lengths up to 4294967295. The default is the smallest of them. This differs from packet headers, where two octets reach only up to 8383.
- **Defaults.** An encoder MUST leave out `lengthSize` if it is the default, and `critical` if it is `false`. A decoder MUST accept them with these values.
- **Area.** The subpackets MUST fill their area exactly. If they do not, or if a subpacket has the length 0, the object around the area has a `body`. This object is the packet, or the subpacket of an embedded signature.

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
- **Notation Data.** The name and the value have at most 65535 octets each.
- **Embedded Signature.** The object in `signature` has no `type`, no `header`, no `body` and no `computed`. If its octets are not a signature that section 5.2 can represent, the subpacket has a `body`. An embedded signature can contain other embedded signatures. The one in a Signature packet is level 1, and every subpacket for a level above 16 has a `body`.

### 6.2 User attribute subpackets

| Code | Subpacket | Members |
| --- | --- | --- |
| 1 | Image | `format` (code), `data` (base64) |

The members are for an image with a version 1 header of 16 octets whose 12 reserved octets are zero. Other images and all other types have a `body`.

## 7. Key material

The members of key material depend on the public-key algorithm. Material of an unknown algorithm has a `body`, and so does material with octets after its last field.

The algorithms 30 to 36 are from [RFC 9980], and this document defines the signatures of the algorithms 16 and 20. All others are from [RFC 9580]. Composite algorithms have a member for each of their parts, in the order of the octets. A member with a size has the type base64, and stands for exactly this number of octets. The number in parentheses after an algorithm is its code.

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

## 8. Certificates

`certificates` shows keys together with their user IDs, subkeys and signatures. It describes certificates and does not replace their packets. A document can have both parts, or only `certificates` if the consumer does not need the octets.

An encoder builds the array from the packets in their order:

- Each Public Key (6) or Secret Key (5) packet starts a certificate.
- Each Public Subkey (14), Secret Subkey (7), User ID (13) and User Attribute (17) packet adds an entry to the current certificate.
- A Signature packet (2) belongs to the closest key, user ID or user attribute before it.
- Packets of other types, and packets before the first certificate, do not appear here.
- If an encoder cannot compute the fingerprint of a key, it leaves out the key and the packets that belong to it. For a primary key, this is the whole certificate.

All arrays are in the order of the packets.

### 8.1 Certificate

| Member | Type | Present | Meaning |
| --- | --- | --- | --- |
| `primaryKey` | object | always | The primary key (section 8.2) |
| `userIds` | array | optional | The user IDs (section 8.3) |
| `userAttributes` | array | optional | The user attributes (section 8.3) |
| `subkeys` | array | optional | The subkeys (section 8.2) |

An encoder MAY leave out each array. A missing array says nothing about the certificate. An empty array says that the encoder found no such packets, except for subkeys whose fingerprint it cannot compute (section 8).

The objects of the sections 8.2 to 8.4 have the following members in common. All of them are optional. An encoder SHOULD write `packet` as the first member of an object, and the others as the last:

| Member | Type | Meaning |
| --- | --- | --- |
| `packet` | number | The position of the packet in the `packets` of the same document, where the first one is 0. It is absent in a document without `packets` |
| `status` | object | Whether the object is valid (section 8.5) |
| `signatures` | array | Only for a key, a user ID or a user attribute: the signatures that belong to it (section 8.4) |

### 8.2 Keys

| Member | Type | Present | Meaning |
| --- | --- | --- | --- |
| `version` | number | always | The key version |
| `fingerprint` | hex | always | The fingerprint |
| `keyId` | hex | optional | The key ID |
| `keygrip` | hex | optional | The keygrip that GnuPG uses ([KEYGRIP]) |
| `created` | time | optional | When the key was made |
| `algorithm` | code | optional | The public-key algorithm |
| `bitLength` | number | optional | The size of an RSA, DSA or Elgamal key in bits. This is the bit count of `n` or `p` |
| `curve` | curve | optional | The curve of an ECDH, ECDSA or EdDSALegacy key |
| `keyFlags` | flags | optional | What the key can be used for, from the Key Flags subpacket of a self-signature |

### 8.3 User IDs and user attributes

| Member | Type | Present | Meaning |
| --- | --- | --- | --- |
| `userId` or `body` | text or base64 | for a user ID | The user ID, with `body` if it is not text |
| `created` | time | optional | When the first signature of the primary key over it was made |
| `primary` | boolean | optional | Whether it is the primary one |
| `confidence` | number | optional | How sure a keyserver is that it belongs to the key: 0 to 255, where 120 and more is complete confidence ([HKP]) |

### 8.4 Signatures

| Member | Type | Present | Meaning |
| --- | --- | --- | --- |
| `signatureType` | code | optional | The signature type |
| `created` | time | optional | When the signature was made, as the signature says |
| `fingerprint` | hex | optional | The fingerprint of the key that made it, as the signature says |
| `keyId` | hex | optional | The key ID of the key that made it, as the signature says |

### 8.5 Status

A `status` says whether a key, a user ID, a user attribute or a signature is valid at the time in `checkedAt`. A document with a `status` MUST have `checkedAt`.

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
| `invalid` | A signature that it needs is missing or wrong, or the encoder does not accept it |
| `unknown` | The encoder cannot tell, for example because it does not have the key that made a signature |

Format version 1 has no other states.

The state of the primary key also applies to its user IDs, user attributes and subkeys. Each of them has its own state or that of the primary key, whichever is worse. The order from best to worst is `valid`, `unknown`, `expired`, `revoked`, `invalid`. If the primary key is `unknown`, for example, a user ID that is valid itself is `unknown`, and an expired one is `expired`.

A `revocation` has these members:

| Member | Type | Present | Meaning |
| --- | --- | --- | --- |
| `time` | time | always | When the revocation was made |
| `hard` | boolean | always | Whether it also applies to the time before it, such as for a compromised key |
| `reason` | code | if there is one | The reason for revocation |
| `text` | text | if there is one, and if it is text | The explanation |

The members `status`, `keyFlags`, `primary` and the `created` of a user ID depend on signatures. An encoder MUST verify these signatures before it writes such a member, and MUST leave the member out if it does not verify signatures. The octets of a packet show what a signature claims, in any case.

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

### 9.2 Objects in other formats

Other formats can contain a packet, a subpacket, key material, a certificate or a status without the document around it. The rules for the object stay the same. The other format has to say which `formatVersion` applies and, for a status, which time.

For example, a database can store every packet on its own, and a profile for new certificates can list the subpackets that each of them gets.

### 9.3 Storage

A program that stores OpenPGP data in this format SHOULD also store the original octets, for example in `octets`. It can then create the JSON again, and does not have to convert it to verify a signature.

### 9.4 Streaming

A program can read and write a document one packet at a time, because no packet depends on a later one. It needs enough memory for the largest packet. These rules keep the memory small:

- **Large content.** The program keeps the content of a large packet outside the JSON, for example in a file of its own, and describes it in `omitted` with `length` and `sha256`. An encoder can then pass on the content as it arrives, and write the packet afterwards. A decoder knows the length before it copies the content.
- **Many certificates.** The program uses one document for each certificate (section 2.2). It then never needs `certificates` for more than one of them.

## 10. Conformance

### 10.1 Encoders

- An encoder MUST accept any octets.
- An encoder MUST only write `packets` that reproduce the original octets, except for members in `omitted`. The simplest way to ensure this is to convert each object back, and to use a `body` if the result differs.
- An encoder MUST choose between members and `body` as section 4.2 says, between `text` and `data` as section 3.1 says, and MUST leave out the defaults of the sections 4.1 and 6. Two encoders then give the same packets for the same octets.
- An encoder SHOULD write members in the order of the tables in this document. This makes documents easy to compare.
- An encoder SHOULD limit how deeply and how much it decompresses for `computed`.

### 10.2 Decoders

A decoder either returns the exact octets represented by `packets` or rejects the document. It MUST NOT repair a document or guess a value.

A decoder MUST reject a document in any of these cases:

- An object anywhere in the document has two members with the same name.
- The format version is unknown.
- The document has no `packets`.
- A required member is missing, or is in `omitted` and the decoder cannot obtain it from another source.
- An object has a member that this document does not define for it. This does not apply to the places in section 2.3.
- An object has both a `body` and members of its own, or neither.
- An `omitted` breaks the rules for objects and names in section 4.5.
- A value has the wrong type or size, or does not fit its field. Examples are a time after `"2106-02-07T06:28:15Z"`, and an `octetCount` that no count octet stands for.
- A length does not fit into its `lengthSize`, or a partial body length is not a power of two.
- A packet with `raw` or with an indeterminate length is not the last entry.

A decoder MUST accept every other document, within the limits of its resources. The only exception is a whole number that has a fraction or an exponent, such as `1.0`, which a decoder MAY reject (section 3). In particular, it MUST NOT reject a document because an encoder of this revision would have chosen another form, such as members where the document has a `body`.

A decoder MUST ignore `armor`, `checkedAt`, `certificates` and `computed`, whatever they contain. The only exception is the rule about members with the same name, which applies to them as well. A decoder MUST NOT depend on the order of members.

A decoder that rejects a document MUST report this. If it has already passed on the octets of earlier packets, its caller has to discard them.

### 10.3 Consumers

A consumer follows these rules:

- It MUST ignore members that it does not know in the places of section 2.3.
- It MUST NOT use a `name` in the place of its `code`.
- It MUST treat a `status` as a statement for the time in `checkedAt` only.
- It MUST NOT assume that a missing optional member has a value. A certificate without `userIds`, for example, can have user IDs.

### 10.4 Schema and invalid documents

Two files help to check a program. If one of them differs from this document, this document applies.

- [SCHEMA] is a schema for documents in CDDL ([RFC 8610]). It names the rules that it cannot express.
- [INVALID] is a list of documents that a decoder rejects, each with the reason.

## 11. Security considerations

- **Secrets.** The JSON form of a secret key contains the same secrets as the key. `computed` can also contain decrypted data and decrypted secret keys. Such a document needs the same protection as the original.
- **Trust.** Anyone can write a document with wrong values. A name can contradict its code, and `computed` and `certificates` can contradict the packets. A program MUST NOT base decisions on them unless it trusts their source. Otherwise it has to compute fingerprints and verify signatures itself. No signature covers the armor headers.
- **Signatures.** A signature covers octets, and never the JSON. A program that verifies a signature has to convert the packets to octets first. The octets in `octets` are not protected either, and a program that uses them has to check that they are those of the packet.
- **Several forms.** Different documents can stand for the same octets. They can differ in names, in white space, in the order of members, in the case of hex digits, and in the use of `body`. A program that compares or hashes OpenPGP data MUST convert the documents to octets first.
- **Duplicate names.** JSON parsers differ in which value they keep if an object has the same name twice. Two programs could then read different packets from the same document. A decoder therefore MUST reject such a document (section 10.2). Many JSON parsers do not report duplicate names, so a decoder has to check this itself while it parses.
- **Lenient decoders.** The rules of section 10.2 ensure that all decoders give the same octets for a document. A decoder that accepts more, such as base64 without padding, can give octets that a stricter program in front of it did not check.
- **Time.** A status is only right for the time in `checkedAt`. A key can expire or be revoked later.
- **Display.** Text comes from the packets, and anyone can put anything there. A program that shows it SHOULD escape control characters and characters that change the direction of text.
- **Resources.** Small compressed data can decompress to very large data, and it can contain itself. An encoder SHOULD limit how much it decompresses. Embedded signatures can be nested deeply, and the JSON is then nested as deeply. A program SHOULD limit the depth and the size of the documents that it parses. A document is much larger than its octets. Base64 alone adds a third, and names and structure add more. Certificates from a keyserver, for example, become almost three times as long.
- **Content from elsewhere.** A hash in `omitted` only protects the content if the document itself is protected. An attacker who can change both can replace the content.

### 11.1 Privacy considerations

- **Personal data.** A document has all personal data of its packets. This includes names and email addresses in user IDs, file names, times, and the key IDs and fingerprints of signers and recipients. Armor headers can name the software and its version.
- **Computed values.** `computed` can reveal more than the packets do, such as decrypted content, the keys that could decrypt it, and the result of a password check. An encoder SHOULD only add these values if the recipient of the document is allowed to see them.
- **Omitted values.** Leaving out a value does not make a document anonymous. The same value can also be in `computed`, `certificates`, `armor` or `octets`, and an encoder that hides a value MUST leave it out there as well. Key IDs, fingerprints and signatures can also identify a person. An `id` shows which hidden values are equal.
- **Hashes.** A hash of a short or predictable value reveals the value to anyone who can guess it. Section 4.5 therefore forbids `length` and `sha256` for private values.

## 12. Examples

The examples show complete documents. In the sections 12.1 to 12.7, converting the JSON gives the octets in the armor. The document in section 12.8 has no `packets`, and the one in section 12.9 needs its content from another source.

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
        { "type": { "code": 2, "name": "Signature Creation Time" }, "time": "2016-06-22T16:38:19Z" },
        {
          "type": { "code": 28, "name": "Signer's User ID" },
          "text": "patrice.lumumba@example.net"
        }
      ],
      "unhashedSubpackets": [
        { "type": { "code": 16, "name": "Issuer Key ID" }, "keyId": "139563682a020d0a" }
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

The encoder has verified its signatures, so the document also has `certificates` with a status.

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
          "type": { "code": 2, "name": "Signature Creation Time" },
          "critical": true,
          "time": "2022-11-30T16:08:03Z"
        },
        {
          "type": { "code": 11, "name": "Preferred Symmetric Ciphers for v1 SEIPD" },
          "ciphers": [{ "code": 9, "name": "AES-256" }, { "code": 7, "name": "AES-128" }]
        },
        {
          "type": { "code": 21, "name": "Preferred Hash Algorithms" },
          "hashes": [
            { "code": 10, "name": "SHA2-512" },
            { "code": 14, "name": "SHA3-512" },
            { "code": 8, "name": "SHA2-256" },
            { "code": 12, "name": "SHA3-256" }
          ]
        },
        {
          "type": { "code": 22, "name": "Preferred Compression Algorithms" },
          "compressions": [{ "code": 0, "name": "uncompressed" }]
        },
        {
          "type": { "code": 27, "name": "Key Flags" },
          "critical": true,
          "flags": { "octets": "Aw==", "names": ["certify", "sign"] }
        },
        {
          "type": { "code": 30, "name": "Features" },
          "flags": { "octets": "CQ==", "names": ["v1 SEIPD", "v2 SEIPD"] }
        },
        {
          "type": { "code": 33, "name": "Issuer Fingerprint" },
          "version": 6,
          "fingerprint": "cb186c4f0609a697e4d52dfa6c722b0c1f1e27c18a56708f6525ec27bad9acc9"
        },
        {
          "type": { "code": 39, "name": "Preferred AEAD Ciphersuites" },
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
          "type": { "code": 2, "name": "Signature Creation Time" },
          "critical": true,
          "time": "2022-11-30T16:08:03Z"
        },
        {
          "type": { "code": 27, "name": "Key Flags" },
          "critical": true,
          "flags": { "octets": "DA==", "names": ["encrypt communications", "encrypt storage"] }
        },
        {
          "type": { "code": 33, "name": "Issuer Fingerprint" },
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

The decompressed packets are in `computed`, and a decoder ignores them.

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

The encoder also gives the position of each packet.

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
  "packets": [],
  "armor": { "type": "SIGNED MESSAGE", "text": "hello world\n" }
}
{
  "formatVersion": 1,
  "packets": [
    {
      "type": { "code": 2, "name": "Signature" },
      "version": 6,
      "signatureType": { "code": 1, "name": "text document" },
      "algorithm": { "code": 27, "name": "Ed25519" },
      "hash": { "code": 10, "name": "SHA2-512" },
      "hashedSubpackets": [
        {
          "type": { "code": 2, "name": "Signature Creation Time" },
          "critical": true,
          "time": "2024-09-05T14:40:58Z"
        },
        {
          "type": { "code": 33, "name": "Issuer Fingerprint" },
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
  ],
  "armor": { "type": "SIGNATURE" }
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

This is the message from section 12.1, without its content.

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
        { "type": { "code": 2, "name": "Signature Creation Time" }, "time": "2016-06-22T16:38:19Z" },
        {
          "type": { "code": 28, "name": "Signer's User ID" },
          "text": "patrice.lumumba@example.net"
        }
      ],
      "unhashedSubpackets": [
        { "type": { "code": 16, "name": "Issuer Key ID" }, "keyId": "139563682a020d0a" }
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

## 13. IANA considerations

This document has no actions for IANA.

The codes in a document are those of the OpenPGP registries ([IANA]). A document gives each code as a number, so a new entry in a registry needs no change to this document.

This document does not register a media type. A single document is a JSON text, and the media type `application/json` applies to it. A document sequence (section 2.2) is not a single JSON text.

## 14. References

### 14.1 Normative references

- [FIPS 180-4]: Secure Hash Standard (SHS), National Institute of Standards and Technology, August 2015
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

### 14.2 Informative references

- [GNUPG]: The GNU Privacy Guard, file `doc/DETAILS`, section "GNU extensions to the S2K algorithm"
- [GPGPDUMP]: gpgpdump, an OpenPGP packet visualizer
- [HKP]: OpenPGP HTTP Keyserver Protocol, draft-ietf-openpgp-hkp-02, November 2026, work in progress
- [HOCKEYPUCK]: Hockeypuck, an OpenPGP keyserver
- [IANA]: OpenPGP registries, Internet Assigned Numbers Authority
- [INVALID]: Invalid documents, the file `invalid-documents.md` next to this document
- [KEYGRIP]: The Libgcrypt Reference Manual, function `gcry_pk_get_keygrip`
- [LibrePGP]: LibrePGP Message Format, draft-koch-librepgp-06, September 2026, work in progress
- [RFC 2440]: OpenPGP Message Format, November 1998
- [RFC 4880]: OpenPGP Message Format, November 2007
- [RFC 8610]: Concise Data Definition Language (CDDL), June 2019
- [RNP]: RNP, an OpenPGP library and command line program
- [SCHEMA]: Schema for documents, the file `schema.cddl` next to this document

[FIPS 180-4]: https://doi.org/10.6028/NIST.FIPS.180-4
[GNUPG]: https://gnupg.org/
[GPGPDUMP]: https://github.com/goark/gpgpdump
[HKP]: https://datatracker.ietf.org/doc/draft-ietf-openpgp-hkp/
[HOCKEYPUCK]: https://github.com/hockeypuck/hockeypuck
[IANA]: https://www.iana.org/assignments/openpgp/
[INVALID]: https://github.com/rpgp/cli/blob/main/pgp-json/invalid-documents.md
[KEYGRIP]: https://gnupg.org/documentation/manuals/gcrypt/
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
