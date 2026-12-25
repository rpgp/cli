# Examples

These are complete documents of the format that [SPEC.md](SPEC.md) defines, with the data that they are from. Converting the JSON gives the octets in the armor. Only the examples 1 and 6 give other packet headers.

## 1. Signed message

Two packets of this message have headers in the Legacy format. The JSON does not show this, and converting it gives headers in the OpenPGP format.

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

## 2. Certificate

This is the version 6 certificate from appendix A.3 of [RFC 9580](https://www.rfc-editor.org/rfc/rfc9580).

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
  ]
}
```

## 3. Message encrypted with a password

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

## 4. Locked secret key

This is the first packet of the locked key from appendix A.5 of [RFC 9580](https://www.rfc-editor.org/rfc/rfc9580).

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

## 5. Compressed data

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

## 6. Unusual and damaged packets

This document has, in this order:

1. A Marker packet, which has no members of its own.
2. A User ID packet whose length takes five octets, although one is enough. Converting the JSON gives a length of one octet.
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

## 7. Cleartext signed message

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
