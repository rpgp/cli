# pgp-dump-web

[`pgp-dump`](../pgp-dump) as a web page, at <https://rpgp.github.io/cli/>. It runs in the browser, and
never uploads the data.

## Build

The page needs [Trunk](https://trunkrs.dev) and the `wasm32-unknown-unknown` target.

```console
$ rustup target add wasm32-unknown-unknown
$ trunk serve
$ trunk build --release
```

`trunk serve` starts a local server for development. `trunk build --release` writes the page to
`dist`. Any static web server can host that directory, under any path.

Every push to `main` deploys the page to GitHub Pages.

## Specifications

The page shows the sections of [RFC 9580](rfc/rfc9580.txt), [RFC 9980](rfc/rfc9980.txt) and the
[JSON format](../pgp-json/SPEC.md) that are about the selected part. `src/sections.rs` says which ones.

## License

The files in `rfc` are unmodified copies from the [RFC Editor](https://www.rfc-editor.org). Their
copyright notices apply to them. Everything else in this project is licensed under either of

 * Apache License, Version 2.0, ([LICENSE-APACHE](../LICENSE-APACHE) or
   http://www.apache.org/licenses/LICENSE-2.0)
 * MIT license ([LICENSE-MIT](../LICENSE-MIT) or
   http://opensource.org/licenses/MIT)

at your option.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in this project by you, as defined in the Apache-2.0 license,
shall be dual licensed as above, without any additional terms or conditions.
