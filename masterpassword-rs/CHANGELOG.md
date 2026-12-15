# Changelog

All notable changes to this project will be documented in this file.

## [0.3.0] - 2026-12-15
- **Fix (breaking for usages `i`/`r`):** the master key was salted with the
  key-purpose scope string (`...login` / `.answer`) instead of the
  authentication scope, so login names (`i`) and recovery answers (`r`)
  differed from every official client. The master key now always uses the
  authentication scope, exactly like the reference `mpw_master_key_v3`;
  only the site-data HMAC is purpose-scoped.
- Added the official upstream V3 test vectors from `mpw_tests.xml`
  (all 15 cases, covering all three usages, multi-byte inputs and the
  counter ceiling) as table-driven tests.
- Corrected the attribution of the `ZedaFaxcZaso9*` vector: it is an
  independently cross-checked pin, not a vector from the upstream suite.
- Secret hygiene: `PasswordBuilder` keeps the master password in a secret
  wrapper with redacted `Debug` output, and the derived master key and site
  key use the same wrappers. With the new default-on `zeroize` feature they
  are wiped on drop; disabling the feature keeps the redaction but drops the
  memory-wiping dependency.

## [0.2.0] - 2026-10-28
- **Breaking:** length/counter prefixes are now written as raw big-endian bytes,
  matching the reference implementations. Previously `String::from_utf8_lossy`
  corrupted any byte ≥ 0x80, so passwords for counters ≥ 128 and for
  names/contexts of ≥ 128 UTF-8 bytes did not match official Master Password
  clients.
- **Breaking:** `generate_password` rejects empty master password, user or
  site name, and a counter below 1, per the algorithm specification.
- `PasswordBuilder` now defaults to counter 1, usage `a`, template `x`
  (previously counter 0, which is invalid).
- Added `is_valid_usage` / `is_valid_template` helpers for request validation.
- scrypt errors are propagated instead of silently ignored.
- Added reference test vectors pinned against an independent implementation,
  including the official self-test vector (`ZedaFaxcZaso9*`).

## [0.1.0] - 2026-03-29
- Initial release of **masterpassword‑rs**.
- Implemented deterministic Master Password algorithm.
- Added `PasswordBuilder` ergonomic API.
- Refactored static data into `templates.rs`.
- Added extensive test suite (13 tests).
- Removed debug logging of secret material.
- Added README with usage example and security notes.
