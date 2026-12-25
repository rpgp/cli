# pgp-dump

Shows what is inside OpenPGP data: keys, signatures and messages, armored or not.

## Install

```console
$ cargo install pgp-dump
```

## Print a dump

```console
$ pgp-dump key.asc
Armor  PUBLIC KEY BLOCK  433 bytes
├─ Header    Version: GnuPG v2.1.0-ecc (GNU/Linux)
└─ Checksum  84cce9, correct

Public Key  v4, ECDSA NIST P-256, 502D1A5365D1C0CAA69945390BA52DF0BAA59D9C  2+82 bytes, legacy
├─ Created  2010-09-17 20:33:49 UTC
├─ Curve    NIST P-256  1.2.840.10045.3.1.7
└─ Point    515 bits  040bc7a7baebd5f08c74c77b71ee44e7bb0b5a18317b996da5393e33acc52932c6d2f60f4d1efe35a0b9fb… 65 bytes

User ID  "ec_dsa_dh_256 <openpgp@brainhub.org>"  2+36 bytes, legacy
...
```

The first line of a packet sums it up. The fields below add what the summary leaves out.

| Option | Effect |
| --- | --- |
| `--hex`, `-x` | Shows the bytes of every field next to it |
| `--full`, `-f` | Shows every field, with long values in full |
| `--mpis`, `-m` | Shows the parts of multiprecision integers (MPIs), and all of their digits |
| `--offsets` | Shows where packets start |
| `--session-key`, `-k` | Decrypts the message, and shows the packets inside |
| `--password`, `-p` | Asks for the password of a message or a secret key, and decrypts it |

GnuPG prints the session key of a message with `gpg --show-session-key --decrypt`.

## Print JSON

```console
$ pgp-dump --json key.asc
```

The JSON holds every byte of the packet bodies, so programs can convert it back.
[`pgp-json`](../pgp-json) defines the format, and does both conversions. A file with several
certificates gives one document for each of them, which tools such as `jq` read one after another.
`--offsets`, `--session-key` and `--password` work as they do for a dump.

## Browse interactively

```console
$ pgp-dump --interactive key.asc
```

The arrow keys move through the packets and open them. Press `x` to show the bytes, with those of
the selected field highlighted, or start with `--hex`. Press `m` to show the parts of MPIs, or start
with `--mpis`. Press `?` for a list of all keys.

## Compare files with Git

Git can show the changes in OpenPGP files as a diff of their dumps. Set the command once:

```console
$ git config --global diff.openpgp.textconv "pgp-dump --full"
```

Then name the files in every repository that has some:

```console
$ printf '*.pgp diff=openpgp\n*.cert diff=openpgp\n' >> .gitattributes
```

This affects `git diff`, `git show` and `git log -p`. With `--full`, a change in the middle of a long
value is visible.

## Damaged data

A dump covers every byte of the input. Bytes that belong to no field are shown as "Unparsed", and a
packet that rPGP refuses is still dissected, together with the reason for the refusal.

## In the browser

[`pgp-dump-web`](../pgp-dump-web) shows the same dump on a web page, at <https://rpgp.github.io/cli/>.

## License

This project is licensed under either of

 * Apache License, Version 2.0, ([LICENSE-APACHE](LICENSE-APACHE) or
   http://www.apache.org/licenses/LICENSE-2.0)
 * MIT license ([LICENSE-MIT](LICENSE-MIT) or
   http://opensource.org/licenses/MIT)

at your option.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in this project by you, as defined in the Apache-2.0 license,
shall be dual licensed as above, without any additional terms or conditions.
