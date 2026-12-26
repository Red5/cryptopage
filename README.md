# Local Key Forge

A single-page tool that generates key pairs and self-signed certificates entirely in your browser.
Nothing is uploaded: the built page carries a Content-Security-Policy with `connect-src 'none'`
and a hash-pinned script, and key generation runs in a local Web Worker.

## Use

Use it online at <https://red5.github.io/cryptopage/>, or build it yourself:

    npm install
    npm run build        # -> dist/index.html (self-contained, ~130 KB; open it directly or serve it)
    npm start            # optional local server on :8080

## Algorithms

| Family | Parameters | SSH | Certificate |
|---|---|---|---|
| Ed25519, Ed448 | – | Ed25519 | yes |
| ECDSA | P-256/384/521 | yes | yes |
| RSA | 2048/3072/4096 | yes | yes |
| ML-DSA (FIPS 204) | 44/65/87 | – | yes |
| SLH-DSA (FIPS 205) | 12 SHA-2/SHAKE sets | – | yes |
| ML-KEM (FIPS 203) | 512/768/1024 | – | – (KEM can't sign) |

Outputs: PKCS#8 / SPKI PEM, traditional RSA/SEC1 PEM, JWK, OpenSSH private/public, X.509 PEM, and a zip of everything.

Classical RSA/ECDSA use the browser's Web Crypto. Ed25519/Ed448 and the post-quantum schemes use
[@noble](https://github.com/paulmillr/noble-post-quantum) pure-JS (audited, constant-time-oriented).
WASM was evaluated and judged unnecessary: the slowest option (SLH-DSA "s" sets) takes ~2 s, off the UI thread.

## Verify

    npm test   # writes every algorithm's output to test/out, then check with:
    openssl pkey -in test/out/mldsa-65.key.pem -noout
    openssl verify -CAfile test/out/mldsa-65.crt.pem test/out/mldsa-65.crt.pem
    ssh-keygen -y -f test/out/id_ed25519

PQ encodings follow RFC 9881 (ML-DSA, seed form) / RFC 9909 (SLH-DSA) / ML-KEM LAMPS drafts; OpenSSL 3.5+ reads them.
OpenSSH and browsers do not accept PQ signature keys yet.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.
