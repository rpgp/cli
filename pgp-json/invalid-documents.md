# Invalid documents

A decoder rejects each of these documents, by the rules of [SPEC.md](SPEC.md).

| Number | Document | Why it is invalid |
| --- | --- | --- |
| 1 | `{ "formatVersion": 2, "packets": [] }` | The format version is unknown |
| 2 | `{ "formatVersion": 1 }` | There are no `packets` |
| 3 | `{ "formatVersion": 1, "packets": [{ "type": { "code": 13 }, "userId": "Alice", "note": "x" }] }` | `note` is not a member of this packet |
| 4 | `{ "formatVersion": 1, "packets": [{ "type": { "code": 13 } }] }` | The packet has neither its members nor a `body` |
| 5 | `{ "formatVersion": 1, "packets": [{ "type": { "code": 13 }, "userId": "Alice", "body": "QWxpY2U=" }] }` | The packet has both its members and a `body` |
| 6 | `{ "formatVersion": 1, "packets": [{ "type": { "code": 13, "label": "User ID" }, "userId": "Alice" }] }` | `label` is not a member of a code |
| 7 | `{ "formatVersion": 1, "packets": [{ "userId": "Alice" }] }` | The packet has no `type` |
| 8 | `{ "formatVersion": 1, "packets": [{ "type": { "code": 64 }, "body": "" }] }` | The packet type is above 63 |
| 9 | `{ "formatVersion": 1, "packets": [{ "type": { "code": 10 }, "userId": "PGP" }] }` | The packet type 10 has no members |
| 10 | `{ "formatVersion": 1, "packets": [{ "type": { "code": 13 }, "userId": "a\u0000" }] }` | The text has the character U+0000 |
| 11 | `{ "formatVersion": 1, "packets": [{ "type": { "code": 13 }, "userId": null }] }` | The member is `null` |
| 12 | `{ "formatVersion": 1, "packets": [{ "type": { "code": 13 }, "body": "QWxpY2U" }] }` | The base64 has no padding |
| 13 | `{ "formatVersion": 1, "packets": [{ "type": { "code": 13 }, "body": "QWxpY2V=" }] }` | The unused bits of the base64 are not zero |
| 14 | `{ "formatVersion": 1, "packets": [{ "type": { "code": 13 }, "body": "QWxp_2U=" }] }` | The base64 has a character of base64url |
| 15 | `{ "formatVersion": 1, "packets": [{ "type": { "code": 13 }, "body": "QWxp\nY2U=" }] }` | The base64 has a line break |
| 16 | `{ "formatVersion": 1, "packets": [{ "type": { "code": 13 }, "userId": "Alice", "header": { "format": "old" } }] }` | The format is unknown |
| 17 | `{ "formatVersion": 1, "packets": [{ "type": { "code": 13 }, "userId": "Alice", "header": { "lengthSize": 2 } }] }` | The length 5 cannot take two octets |
| 18 | `{ "formatVersion": 1, "packets": [{ "type": { "code": 13 }, "userId": "Alice", "header": { "lengthSize": 3 } }] }` | No length takes 3 octets |
| 19 | `{ "formatVersion": 1, "packets": [{ "type": { "code": 13 }, "userId": "Alice", "header": { "format": "legacy", "partialBodyLengths": [1] } }] }` | The Legacy format has no partial body lengths |
| 20 | `{ "formatVersion": 1, "packets": [{ "type": { "code": 13 }, "userId": "Alice", "header": { "partialBodyLengths": [3] } }] }` | A partial body length is not a power of two |
| 21 | `{ "formatVersion": 1, "packets": [{ "type": { "code": 13 }, "userId": "Alice", "header": { "partialBodyLengths": [8] } }] }` | The partial body lengths are together longer than the body |
| 22 | `{ "formatVersion": 1, "packets": [{ "type": { "code": 20 }, "header": { "format": "legacy" }, "body": "" }] }` | The Legacy format has no packet type 20 |
| 23 | `{ "formatVersion": 1, "packets": [{ "type": { "code": 13 }, "userId": "Alice", "header": { "format": "legacy", "lengthSize": 0 } }, { "type": { "code": 13 }, "userId": "Alice" }] }` | A packet of indeterminate length is not the last |
| 24 | `{ "formatVersion": 1, "packets": [{ "raw": "AA==" }, { "type": { "code": 13 }, "userId": "Alice" }] }` | An entry with `raw` is not the last |
| 25 | `{ "formatVersion": 1, "packets": [{ "type": { "code": 13 }, "omitted": { "userId": {} } }] }` | A member is left out, and nothing else provides it |
| 26 | `{ "formatVersion": 1, "packets": [{ "type": { "code": 4 }, "version": 3, "signatureType": { "code": 0 }, "hash": { "code": 8 }, "algorithm": { "code": 27 }, "keyId": "f231550c4f47e38", "last": true }] }` | The hex string has an odd number of digits |
| 27 | `{ "formatVersion": 1, "packets": [{ "type": { "code": 4 }, "version": 3, "signatureType": { "code": 0 }, "hash": { "code": 8 }, "algorithm": { "code": 27 }, "keyId": "f231550c4f47e3", "last": true }] }` | The key ID has 7 octets |
| 28 | `{ "formatVersion": 1, "packets": [{ "type": { "code": 4 }, "version": 3, "signatureType": { "code": 0 }, "hash": { "code": 8 }, "algorithm": { "code": 27 }, "keyId": "f231550c4f47e38e", "last": 1 }] }` | The member is not a boolean |
| 29 | `{ "formatVersion": 1, "packets": [{ "type": { "code": 4 }, "version": 4, "signatureType": { "code": 0 }, "hash": { "code": 8 }, "algorithm": { "code": 27 }, "keyId": "f231550c4f47e38e", "last": true }] }` | Version 4 of this packet has no members |
| 30 | `{ "formatVersion": 1, "packets": [{ "type": { "code": 4 }, "version": 3.5, "signatureType": { "code": 0 }, "hash": { "code": 8 }, "algorithm": { "code": 27 }, "keyId": "f231550c4f47e38e", "last": true }] }` | The number is not whole |
| 31 | `{ "formatVersion": 1, "packets": [{ "type": { "code": 4 }, "version": -3, "signatureType": { "code": 0 }, "hash": { "code": 8 }, "algorithm": { "code": 27 }, "keyId": "f231550c4f47e38e", "last": true }] }` | The number is negative |
| 32 | `{ "formatVersion": 1, "packets": [{ "type": { "code": 4 }, "version": 3, "signatureType": { "code": 0 }, "hash": { "code": 256 }, "algorithm": { "code": 27 }, "keyId": "f231550c4f47e38e", "last": true }] }` | The code is above 255 |
| 33 | `{ "formatVersion": 1, "packets": [{ "type": { "code": 11 }, "format": { "code": 98 }, "fileName": "", "date": "1969-12-31T23:59:59Z", "data": "" }] }` | The time is before 1970 |
| 34 | `{ "formatVersion": 1, "packets": [{ "type": { "code": 11 }, "format": { "code": 98 }, "fileName": "", "date": "2106-02-07T06:28:16Z", "data": "" }] }` | The time is after the range |
| 35 | `{ "formatVersion": 1, "packets": [{ "type": { "code": 11 }, "format": { "code": 98 }, "fileName": "", "date": "2019-01-22T11:56:25.5Z", "data": "" }] }` | The time has a fraction of a second |
| 36 | `{ "formatVersion": 1, "packets": [{ "type": { "code": 11 }, "format": { "code": 98 }, "fileName": "", "date": "2019-01-22t11:56:25z", "data": "" }] }` | The time has lowercase letters |
| 37 | `{ "formatVersion": 1, "packets": [{ "type": { "code": 11 }, "format": { "code": 98 }, "fileName": "", "date": "2019-02-30T00:00:00Z", "data": "" }] }` | The date does not exist |
| 38 | `{ "formatVersion": 1, "packets": [{ "type": { "code": 11 }, "format": { "code": 98 }, "fileName": "", "date": "2019-01-22T11:56:25Z", "data": "", "text": "" }] }` | The packet has both `text` and `data` |
| 39 | `{ "formatVersion": 1, "packets": [{ "type": { "code": 11 }, "format": { "code": 98 }, "fileName": "", "date": "2019-01-22T11:56:25Z" }] }` | The packet has neither `text` nor `data` |
| 40 | `{ "formatVersion": 1, "packets": [{ "type": { "code": 6 }, "version": 4, "created": "2019-01-22T11:56:25Z", "algorithm": { "code": 1 }, "publicKey": { "n": "AME=", "e": "AQAB" } }] }` | An MPI starts with a zero octet |
| 41 | `{ "formatVersion": 1, "packets": [{ "type": { "code": 6 }, "version": 4, "created": "2019-01-22T11:56:25Z", "algorithm": { "code": 1 }, "publicKey": { "n": "wQ==" } }] }` | The key material has no `e` |
| 42 | `{ "formatVersion": 1, "packets": [{ "type": { "code": 6 }, "version": 6, "created": "2019-01-22T11:56:25Z", "algorithm": { "code": 27 }, "publicKey": { "ed25519": "AAAA" } }] }` | The member needs 32 octets |
| 43 | `{ "formatVersion": 1, "packets": [{ "type": { "code": 6 }, "version": 6, "created": "2019-01-22T11:56:25Z", "algorithm": { "code": 27 }, "publicKey": { "n": "wQ==", "e": "AQAB" } }] }` | These are not the members of the algorithm 27 |
| 44 | `{ "formatVersion": 1, "packets": [{ "type": { "code": 6 }, "version": 4, "created": "2019-01-22T11:56:25Z", "algorithm": { "code": 19 }, "publicKey": { "curve": { "oid": "1.2.840.10045.3.1.07" }, "point": "BA==" } }] }` | A number of the object identifier has a leading zero |
| 45 | `{ "formatVersion": 1, "packets": [{ "type": { "code": 2 }, "version": 4, "signatureType": { "code": 0 }, "algorithm": { "code": 27 }, "hash": { "code": 8 }, "hashedSubpackets": [{ "type": { "code": 128 }, "keyId": "f231550c4f47e38e" }], "unhashedSubpackets": [], "digestPrefix": "AAA=", "signature": { "body": "" } }] }` | The subpacket type is above 127 |
| 46 | `{ "formatVersion": 1, "packets": [{ "type": { "code": 2 }, "version": 4, "signatureType": { "code": 0 }, "algorithm": { "code": 27 }, "hash": { "code": 8 }, "hashedSubpackets": [{ "type": { "code": 16 }, "keyId": "f231550c4f47e38e", "critical": "yes" }], "unhashedSubpackets": [], "digestPrefix": "AAA=", "signature": { "body": "" } }] }` | `critical` is not a boolean |
| 47 | `{ "formatVersion": 1, "packets": [{ "type": { "code": 2 }, "version": 4, "signatureType": { "code": 0 }, "algorithm": { "code": 27 }, "hash": { "code": 8 }, "hashedSubpackets": [{ "type": { "code": 16 }, "keyId": "f231550c4f47e38e", "lengthSize": 2 }], "unhashedSubpackets": [], "digestPrefix": "AAA=", "signature": { "body": "" } }] }` | The length 9 cannot take two octets |
| 48 | `{ "formatVersion": 1, "packets": [{ "type": { "code": 2 }, "version": 4, "signatureType": { "code": 0 }, "algorithm": { "code": 27 }, "hash": { "code": 8 }, "hashedSubpackets": [{ "type": { "code": 16 }, "keyId": "f231550c4f47e38e", "note": "x" }], "unhashedSubpackets": [], "digestPrefix": "AAA=", "signature": { "body": "" } }] }` | `note` is not a member of this subpacket |
| 49 | `{ "formatVersion": 1, "packets": [{ "type": { "code": 3 }, "version": 4, "cipher": { "code": 9 }, "s2k": { "type": { "code": 3 }, "hash": { "code": 8 }, "salt": "AAAAAAAAAAA=", "octetCount": 65537 }, "encryptedSessionKey": "" }] }` | No count octet stands for 65537 |
| 50 | `{ "formatVersion": 1, "packets": [{ "type": { "code": 3 }, "version": 6, "cipher": { "code": 9 }, "aead": { "code": 2 }, "s2k": { "type": { "code": 0 }, "hash": { "code": 8 } }, "iv": "AAAA", "encryptedSessionKey": "", "tag": "AAAAAAAAAAAAAAAAAAAAAA==" }] }` | The IV of the AEAD algorithm 2 needs 15 octets |
| 51 | `{ "formatVersion": 1, "packets": [{ "type": { "code": 3 }, "version": 6, "cipher": { "code": 9 }, "aead": { "code": 9 }, "s2k": { "type": { "code": 0 }, "hash": { "code": 8 } }, "iv": "AAAAAAAAAAAAAAAAAAAA", "encryptedSessionKey": "", "tag": "AAAAAAAAAAAAAAAAAAAAAA==" }] }` | The size of the IV is not known for the AEAD algorithm 9 |
| 52 | `{ "formatVersion": 1, "packets": [{ "type": { "code": 13 }, "userId": "Alice", "userId": "Bob" }] }` | The packet has two members with the name `userId` |
| 53 | `{ "formatVersion": 1, "packets": [{ "type": { "code": 13, "code": 2 }, "body": "" }] }` | The code has two members with the name `code` |
| 54 | `{ "formatVersion": 1, "packets": [], "armor": { "type": "MESSAGE", "type": "SIGNATURE" } }` | Two members have the same name in a part that a decoder ignores |
| 55 | `{ "formatVersion": 1, "packets": [{ "type": { "code": 17 }, "subpackets": [{ "type": { "code": 1 }, "critical": true, "body": "" }] }] }` | A subpacket of a user attribute has no `critical` |
| 56 | `{ "formatVersion": 1, "packets": [{ "type": { "code": 5 }, "version": 6, "created": "2019-01-22T11:56:25Z", "algorithm": { "code": 27 }, "publicKey": { "body": "" }, "protection": { "usage": { "code": 255 }, "cipher": { "code": 9 }, "s2k": { "type": { "code": 0 }, "hash": { "code": 8 } }, "iv": "AAAAAAAAAAAAAAAAAAAAAA==" }, "encryptedSecretKey": "" }] }` | Version 6 does not allow the usage 255 |
| 57 | `{ "formatVersion": 1, "packets": [{ "type": { "code": 13 }, "userId": "Alice", "omitted": { "userId": {} } }] }` | The member is in the object and in `omitted` |
| 58 | `{ "formatVersion": 1, "packets": [{ "type": { "code": 13, "omitted": { "name": {} } }, "userId": "Alice" }] }` | A code cannot have `omitted` |
| 59 | `{ "formatVersion": 1, "packets": [{ "type": { "code": 6 }, "version": 5, "created": "2019-01-22T11:56:25Z", "algorithm": { "code": 27 }, "publicKey": { "body": "" } }] }` | Version 5 of this packet has no members |
