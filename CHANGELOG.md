<!-- SPDX-License-Identifier: Apache-2.0 -->

# Changelog

## [0.3.0] - Unreleased

Package version `0.3.0` implements HDP protocol version `0.2` as described in
[draft-helixar-hdp-agentic-delegation-04](https://datatracker.ietf.org/doc/draft-helixar-hdp-agentic-delegation/04/); they are separate numbers because `0.3.0` tracks the software package release and `0.2` identifies token and verification behavior.

### Added

- Composite signatures with `ML-DSA-65-Ed25519` and `ML-DSA-87-ES384`.
- A trusted-key model and `legacy`, `transition`, and `strict` verification policies.
- Error codes `ALGORITHM_VERSION_MISMATCH`, `KEY_ALGORITHM_MISMATCH`, and `ALGORITHM_NOT_ACCEPTED`.
- `sha384:` content references and message-content transport with `application/hdp-token+json`.
- `hdp` CLI support for protocol version `0.2`.
- Python core support through `hdp_core`.
- Composite-signature test vectors for cross-language verification.
- Documentation for protocol version `0.2` and migration guidance.

### Changed

- Step 0 now rejects a root or hop signature that is not canonical unpadded base64url, for both protocol versions (draft -04 Section 5).
- A token naming an unregistered algorithm now fails at step 2 whatever its signature length; previously a non-86-character signature failed at step 0.
- Successful verification results include `algorithmClass`.
- Issuance of `0.2` is opt-in; the default remains Ed25519 and protocol version `0.1`.
- Framework adapters and `hdp-physical` are unchanged in this release, as described in [the migration guide](docs/pq-migration.md).

### Rollback

Not published. Nothing in this entry is on npm or PyPI; reverting this release means not publishing it.
