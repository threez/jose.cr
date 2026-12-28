# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.4.0] - 2026-12-28

This release refuses tokens and keys that earlier versions accepted. See
*Changed* before upgrading.

### Security

- `A128CBC-HS256`, `A192CBC-HS384` and `A256CBC-HS512` ciphertexts could be forged
  without knowing the key: the length of the IV was not checked, so ciphertext blocks
  could be moved into it without invalidating the tag. Decryption then dropped the
  first blocks and returned the rest as authentic. **Upgrade if you decrypt tokens
  with these algorithms.**
- Empty HMAC keys (e.g. from an unset environment variable) are refused; everybody
  could sign tokens for them. Other HMAC keys must be as long as the hash, see below.
- The `alg` and `use` members of a `JWK` are enforced. A key reserved for `PS256` or
  `RSA-OAEP-256` was used with `RS256` or `RSA1_5` if the token said so.
- `JWK.from_pem` no longer prompts for a passphrase on the terminal, or reads one from
  stdin, when a key is encrypted. This could block a server.
- Ed25519 signatures are created and verified by OpenSSL instead of variable-time big
  integer arithmetic.
- `JWK#inspect`, `#to_s` and `pp` no longer print key material.
- Tokens have a single valid spelling: base64url with padding, line breaks, the
  standard alphabet or stray trailing bits is rejected. Before, a denylist of tokens
  could be bypassed by altering the signature segment.
- An oversized `encrypted_key` is refused before spending CPU time on unwrapping it.
- RSA moduli padded with zeros no longer pass the 2048 bit minimum.

### Changed

- `HS256`, `HS384` and `HS512` require keys of at least 32, 48 and 64 bytes (RFC 7518
  §3.2) and raise `ArgumentError` otherwise. If you cannot change a shorter secret, set
  `JOSE::JWS.allow_short_hmac_keys = true`.
- `JWT.verify_strict` rejects tokens with an `aud` claim when no `aud:` is given (RFC
  7519 §4.1.3). Pass the audience, or `validate_aud: false` to accept any.
- `JWT.verify_strict` returns `false` for malformed tokens and claims of the wrong type
  instead of raising. Only an unusable key raises.
- Symmetric keys must have exactly the size their JWE algorithm names. `A128KW` with a
  32-byte key silently used AES-256, which no other implementation can read. Such
  tokens written by earlier versions cannot be decrypted any more.
- `dir` without an explicit `enc` picks the algorithm that fits the key, so 48 and 64
  byte keys work without options.
- `JWK#private?` returns `true` and `#public?` `false` for symmetric (`oct`) keys.
- `b64: false` without a matching `crit` is not valid (RFC 7797 §6).
- An unknown `zip`, or one outside the protected header, is refused.
- Encrypting with a password requires a `p2c` between 1000 and `JWE.max_p2c`;
  decrypting requires a salt of at least 8 bytes.
- Malformed tokens and all decryption failures raise the new `JOSE::Error`, a subclass
  of `ArgumentError`, instead of a mix of exception types.

### Added

- `algs:` for `JWS.verify`, `.verify_detached`, `.verify_json` and `JWK#verify`, and
  `algs:` / `encs:` for `JWE.block_decrypt`, `.json_decrypt`, `JWK#block_decrypt` and
  `JWT.decrypt` restrict the accepted algorithms (RFC 8725 §3.1).
- `required:`, `leeway:` and `validate_aud:` for `JWT.verify_strict`.
- `password:` for `JWK.from_pem`, and PEM support for Ed25519 keys.
- `JWK#permits?` and `Base64Url.decode_lenient`.

### Fixed

- `SignedBinary#to_s` returns the compact token, so `"Bearer #{signed}"` works.
- A malformed entry no longer makes the rest unusable in `JWKS.from_map`, lookups by
  `kid`, `JWS.verify_json` and `JWE.json_decrypt`.
- EC coordinates longer than the curve allows are rejected.
- `JWE.json_encrypt` omits `encrypted_key` when it is empty (RFC 7516 §7.2.1).
- Errors reported by OpenSSL while encrypting with AES-GCM or configuring RSA-PSS are
  no longer ignored.

### Deprecated

- `JWK#ed25519_verify_key` and `#ed25519_signing_key`, which the library no longer uses.

## [1.3.6] - 2026-12-27

### Security

- `EdDSA` signatures were never actually checked: `JWS.verify`, `JWT.verify` and
  `JWT.verify_strict` reported *valid* for any well-formed 64-byte signature, so
  tokens could be forged. **Upgrade if you verify with Ed25519 (`OKP`) keys.**
- Tokens with a `crit` header naming an extension this library does not implement
  are now rejected (RFC 7515 §4.1.11, RFC 7516 §4.1.13) instead of being accepted
  with the extension ignored. Only `b64` (JWS) is understood.
- AES-GCM decryption (`A*GCM` and `A*GCMKW`) now requires the full 16-byte tag and
  a 12-byte IV. A tag truncated to one byte was accepted before, so a modified
  ciphertext could be forged in about 256 attempts.
- `JWKS#to_public` leaves out symmetric (`oct`) keys. It used to copy them
  including the secret `k`, so publishing the result as `jwks.json` (as the README
  shows) leaked the key. **Rotate any `oct` key published that way.**
- `JWK#to_public` also removes `oth` (additional primes of multi-prime RSA keys).
- `RSA1_5` decryption no longer reveals whether the PKCS#1 v1.5 padding was valid
  (RFC 7516 §11.5): a bad `encrypted_key` now fails the same way as a bad tag.
- `JWE.block_decrypt` limits the work an untrusted token can demand: the PBES2
  iteration count to `JWE.max_p2c` (1,000,000; `p2c` = 2^31-1 used to run for many
  minutes) and `zip: DEF` payloads to `JWE.max_inflated_size` (10 MiB). Raise these
  class properties if you legitimately exceed them.

### Fixed

- Signing with a P-384 or P-521 key without an explicit `alg` picked `ES256`,
  wrote outside the signature buffer and returned a corrupt signature. The
  algorithm now follows the curve, and an `ES*` algorithm that does not match the
  key's curve is refused (RFC 7518 §3.4).
- `JWS.verify` returns `false` instead of raising `KeyError`/`ArgumentError` when
  the token's `alg` does not fit the key type.
- `JWT.verify_strict` checks the algorithm allowlist before touching the key and
  returns `false` for `alg: none` and other unsupported algorithms, as documented,
  instead of raising. Claims are only evaluated once the signature is valid.
- `exp`, `nbf` and `iat` with a fractional part (allowed by RFC 7519 §2) no longer
  raise `TypeCastError`.
- `JWE.json_decrypt` tries the remaining recipients when an `RSA1_5` entry was meant
  for somebody else.
- `ECDH-ES` with `A192CBC-HS384` or `A256CBC-HS512` raised `IndexError`; the Concat
  KDF now runs as many rounds as the key needs.
- `apu` / `apv` headers are part of the `ECDH-ES` key derivation (RFC 7518 §4.6.2).
  They were ignored, so tokens using them could not be exchanged with other
  implementations. Tokens written with `apu`/`apv` by earlier versions of this
  library cannot be decrypted any more.
- `JWE.block_encrypt` and `JWE.json_encrypt` no longer drop a `kid` given in
  `header_overrides`.
- `zip: DEF` was announced in the header but not applied when encrypting with a
  password, and ignored when decrypting.
- RSA private keys without the optional CRT members (`p`, `q`, `dp`, `dq`, `qi`)
  raised `KeyError` on use.
- An EC key was leaked for every invalid point, e.g. a bogus `epk` in a JWE.
- `JWS.sign_detached` with `b64: false` accepts payloads containing `.`; only
  attached compact payloads are restricted (RFC 7797 §5.2).
- Failed verifications and decryptions, and `JWK.from_pem`, left errors in OpenSSL's
  per-thread queue, which made the end of an unrelated TLS connection raise
  `OpenSSL::SSL::Error`.
- Every `ES*` verification leaked the DER-encoded signature.
- `PS256`/`PS384`/`PS512` with OpenSSL before 3.0: the control command for the salt
  length was wrong, so the salt did not have the digest's size (RFC 7518 §3.5).

## [1.3.3] - 2026-10-11

### Changed

- Pinned the `ameba` development dependency to `~> 1.7.0` instead of floating
  on its `master` branch, for reproducible lint runs.
- Restructured CI into a `lint` job (format check, ameba, compile check) and
  a `test` job (specs on Linux and macOS) that depends on it.
