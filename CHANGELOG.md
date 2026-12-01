# Changelog

## 1.0.0

- First release: X-Wing key generation, encapsulation and decapsulation (X25519 + ML-KEM-768), built from RustCrypto `x-wing` 0.1 and compiled to WebAssembly.
- Ciphertexts with an all-zero X25519 share are refused.
- Secret keys and randomness are wiped from WebAssembly memory after every call.
- Tested against the official X-Wing test vectors.
