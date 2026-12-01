# X-Wing-JS

[X-Wing](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/) hybrid post-quantum key encapsulation for browsers, Bun, Deno and Node.js, compiled to WebAssembly from the RustCrypto [`x-wing`](https://crates.io/crates/x-wing) crate.

X-Wing combines X25519 with ML-KEM-768 ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)). The shared secret stays safe as long as either of them holds, so data protected today stays protected even if X25519 is broken by a quantum computer later.

```bash
npm i @rabbit-company/x-wing
```

## Usage

```js
import XWing from "@rabbit-company/x-wing";

const recipient = await XWing.generateKeyPair();

const { ciphertext, sharedSecret } = await XWing.encapsulate(recipient.publicKey);
const received = await XWing.decapsulate(ciphertext, recipient.secretKey);
```

| Value         | Size        |
| ------------- | ----------- |
| Secret key    | 32 bytes    |
| Public key    | 1,216 bytes |
| Ciphertext    | 1,120 bytes |
| Shared secret | 32 bytes    |

- Every `encapsulate` call uses fresh randomness from the platform's cryptographic random generator.
- A changed ciphertext does not make `decapsulate` fail. Like ML-KEM, X-Wing returns an unrelated secret instead. Use the shared secret as the key of an authenticated cipher, such as XChaCha20-Poly1305, so tampering is detected there.
- Ciphertexts whose X25519 part gives an all-zero shared value are refused.
- Secret keys and randomness are wiped from WebAssembly memory after every call. The WebAssembly module is embedded and loads on first use.
- Tested against the official X-Wing test vectors.

## Building

```bash
bun run build-rust   # test the Rust code, compile it to WebAssembly and embed it
bun run build        # bundle the module
bun test
```

`build-rust` needs the `wasm32-unknown-unknown` Rust target.
