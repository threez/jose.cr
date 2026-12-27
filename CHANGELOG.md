# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]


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

## [1.3.3] - 2026-10-11

### Changed

- Pinned the `ameba` development dependency to `~> 1.7.0` instead of floating
  on its `master` branch, for reproducible lint runs.
- Restructured CI into a `lint` job (format check, ameba, compile check) and
  a `test` job (specs on Linux and macOS) that depends on it.
