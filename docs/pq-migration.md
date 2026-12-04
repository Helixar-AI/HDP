<!-- SPDX-License-Identifier: Apache-2.0 -->

# HDP 0.2 migration guide

This guide describes how to select, issue, verify, rotate, and transport HDP 0.2 records with the reference implementation.

## Version and rollout

An HDP 0.1 token remains as defined in draft -03 and uses Ed25519. HDP 0.2 uses one of the registered composite algorithms in the table below. The value of signature.alg MUST be registered for the token's hdp version. Ed25519 is registered only for 0.1, and the composite algorithms are registered only for 0.2. Standalone ML-DSA is not registered.

Issuance remains opt-in for 0.2. The TypeScript SDK defaults to Ed25519 and 0.1. An issuer selects a composite algorithm explicitly when generating its key and issuing a 0.2 token. The Python core likewise requires the selected algorithm when generating a composite key and signing a root.

The framework adapters and hdp-physical remain limited to 0.1 and reject 0.2 until their follow-up work lands. Use the core SDK, the CLI for key generation and verification, or the Python core for 0.2 operations.

## Choose an algorithm

Select Ed25519 only for 0.1. For 0.2, select a composite profile and keep that algorithm associated with its key and kid.

| alg | Version and class | RFC 10073 profile, label, and classical part | Public key, bytes / base64url characters | Signature, bytes / base64url characters |
|---|---|---|---:|---:|
| Ed25519 | 0.1, classical | Pure Ed25519 | 32 / 43 | 64 / 86 |
| ML-DSA-65-Ed25519 | 0.2, composite | id-MLDSA65-Ed25519-SHA512; COMPSIG-MLDSA65-Ed25519-SHA512; SHA-512 pre-hash; pure Ed25519 | 1,984 / 2,646 | 3,373 / 4,498 |
| ML-DSA-87-ES384 | 0.2, composite | id-MLDSA87-ECDSA-P384-SHA512; COMPSIG-MLDSA87-ECDSA-P384-SHA512; SHA-512 pre-hash; ECDSA P-384 with SHA-384 | 2,689 / 3,586 | 4,635 to 4,731 / 6,180 to 6,308 |

For either composite profile, the public key is the ML-DSA public key followed by the classical public key. The private key is the 32-byte ML-DSA seed followed by the classical private key. For ML-DSA-65-Ed25519, the classical private key is a 32-byte Ed25519 seed. For ML-DSA-87-ES384, it is a DER ECPrivateKey with namedCurve and without publicKey. The signature is the ML-DSA signature followed by the classical signature. ML-DSA-87-ES384 uses an uncompressed SEC1 ECDSA public point and a DER Ecdsa-Sig-Value signature with low-S.

Public key, private key, and signature values in HDP JSON use unpadded base64url.

## Generate a fresh composite key

A composite key pair MUST be freshly generated. Its classical component MUST NOT be an existing 0.1 key and MUST NOT be used outside that composite. The same key bytes MUST NOT be registered under two algorithms.

The CLI writes an HDP key file containing alg, kid, pub, and priv. The private key value is secret material. Store it securely and keep the key file out of source control.

~~~sh
hdp keygen --alg ML-DSA-65-Ed25519 --kid alice-composite-v2 --out alice-composite-v2.json
~~~

The CLI has keygen, verify, and inspect commands. It has no sign command. Signing is available in the SDK and Python core. The Python core exports generate_key_pair, sign_root, sign_hop, and verify_token.

This example uses the Python core to create and verify an HDP 0.2 root token. The header and scope fields shown are a minimal example for this API.

~~~python
from uuid import uuid4

from hdp_core import TrustedKey, generate_key_pair, sign_root, verify_token

alg = "ML-DSA-65-Ed25519"
kid = "alice-composite-v2"
private_key, public_key = generate_key_pair(alg)
issued_at = 1_800_000_000_000

unsigned_token = {
    "hdp": "0.2",
    "header": {
        "token_id": str(uuid4()),
        "issued_at": issued_at,
        "expires_at": issued_at + 3_600_000,
        "session_id": "session-2026-01",
        "version": "0.2",
    },
    "principal": {"id": "user-42", "id_type": "opaque"},
    "scope": {
        "intent": "Prepare a report",
        "data_classification": "internal",
        "network_egress": False,
        "persistence": False,
    },
    "chain": [],
}

token = {
    **unsigned_token,
    "signature": sign_root(unsigned_token, private_key, kid=kid, alg=alg),
}
result = verify_token(token, TrustedKey(alg=alg, public_key=public_key, kid=kid))
assert result.valid
~~~

For a root signature, M is the RFC 8785 serialization of the unsigned token with an empty chain; the signature field is excluded. For 0.1, sign root M and each hop's Section 4.2 payload with pure Ed25519, not Ed25519ph and not Ed25519 with a context. For 0.2, form M' from the root or hop payload as Prefix || Label || len(ctx) || ctx || PH(M), using the RFC 10073 profile selected by alg. Prefix is the ASCII string CompositeAlgorithmSignatures2025. The root context is hdp/0.2/root, and the hop context is hdp/0.2/hop. ctx is an ASCII HDP context string of at most 255 bytes, with len(ctx) encoded as one byte. The profile Label is also the ML-DSA context parameter. Sign with pure ML-DSA, not HashML-DSA. Production signers SHOULD use hedged randomness. The classical part is pure Ed25519 for ML-DSA-65-Ed25519, or ECDSA P-384 with SHA-384 for ML-DSA-87-ES384. The issuer signs every hop with the root key; hops carry no alg, and hop_signature uses signature.alg. A verifier MUST verify both components.

For 0.1 and the Ed25519 component of ML-DSA-65-Ed25519, verification uses strict RFC 8032 encoding checks: canonical S, canonical A and R, and A not small order. ZIP-215 relaxed validation does not apply. ML-DSA-87-ES384 signers MUST produce low-S signatures; verifiers MUST reject high-S, non-minimal DER, and trailing DER data.

## Rotate Ed25519 to a composite key

1. Generate a fresh composite key pair. The issuer MUST use a new kid. The composite's classical component MUST NOT be an existing Ed25519 key.
2. The issuer MUST make the fresh composite public key and its registered alg available to verifiers before issuing 0.2 tokens under the new kid.
3. The issuer MUST issue 0.2 tokens with the selected composite alg and new kid.
4. Retire the old Ed25519 key. The issuer MUST remove its entry from the live hdp-keys.json endpoint. Retain its public key, registered algorithm, retired status, and compromise history for audit verification. The legacy policy remains available for historical verification.

Under the transition policy, a retired Ed25519 key does not accept 0.1 tokens. A composite key uses its own kid and is registered with its composite alg. A kid MUST identify one algorithm and one key.

## Verify tokens

The verifier takes the algorithm from its trusted key, never from signature.alg in the token. A trusted key includes its public key, registered algorithm, active or retired status, and optionally a kid. If the trusted key has a kid, it MUST match signature.kid. Verification is offline and uses the trusted key with local policy.

The verification procedure has these ordered steps:

| Step | Check |
|---:|---|
| 0 | Validate input structure and signature encodings, lengths, ranges, and unpadded base64url form. |
| 1 | Require hdp to be 0.1 or 0.2, require header.version to equal hdp, and require signature.alg to be registered for that version. |
| 2 | Reject an unregistered or unimplemented algorithm, require a trusted key that matches alg, kid, and key length, apply local policy, then verify the root signature. |
| 3 | Check hop sequence, parent_hop references, and non-decreasing timestamps. |
| 4 | Verify every hop signature with the token's registered algorithm and the root trusted key. |
| 5 | Enforce scope.max_hops when it is defined. |

At Step 2, check for an unregistered alg first, then an unimplemented alg, then trusted-key presence and match, then policy, and finally the signature. The default verification policy is transition. Transition preserves verification of 0.1 tokens while the issuer's Ed25519 key is active, and rejects them after the key is retired or when no such key is trusted. Retirement state belongs in verifier trust configuration because token fields such as issued_at are signed by the same classical key and cannot identify the key era.

| Policy | Accepts |
|---|---|
| legacy | Any registered algorithm with an active or retired key. |
| transition | Composite algorithms with an active or retired key; 0.1 Ed25519 only with an active key. |
| strict | Composite algorithms only, with an active or retired key. |

The strict policy resists an adversary who can forge the classical component for every issuer, assuming the ML-DSA component remains secure for that adversary.

| Failure | Step | Error code |
|---|---:|---|
| Malformed input, or a registered algorithm's root or hop signature has invalid encoding, length, or range | 0 | SCHEMA_INVALID |
| Unsupported hdp value | 1 | UNSUPPORTED_VERSION |
| header.version differs from hdp | 1 | VERSION_MISMATCH |
| Registered algorithm is not registered for the token version | 1 | ALGORITHM_VERSION_MISMATCH |
| Unregistered algorithm | 2 | SIGNATURE_INVALID |
| Registered algorithm is not implemented | 2 | ALGORITHM_NOT_ACCEPTED |
| Trusted key is unavailable | 2 | KEY_ALGORITHM_MISMATCH |
| Token algorithm, key identifier, or key length does not match the trusted key | 2 | KEY_ALGORITHM_MISMATCH |
| Policy rejects the algorithm class or key status | 2 | ALGORITHM_NOT_ACCEPTED |
| Root signature verification fails | 2 | SIGNATURE_INVALID |
| Hop sequence, parent, or timestamp structure fails | 3 | CHAIN_INTEGRITY |
| Hop signature verification fails | 4 | SIGNATURE_INVALID |
| scope.max_hops is exceeded | 5 | MAX_HOPS_EXCEEDED |

The CLI commands and exit codes are:

~~~sh
hdp inspect token.json
hdp inspect --pub alice-composite-v2.json --alg ML-DSA-65-Ed25519 token.json
hdp verify --pub alice-composite-v2.json --alg ML-DSA-65-Ed25519 --status active --policy transition token.json
~~~

| Command result | Exit code |
|---|---:|
| keygen writes a key file | 0 |
| verify succeeds under the selected policy | 0 |
| inspect accepts the token structure; with a key, it prints results for all three policies, even if a policy result is invalid | 0 |
| verify rejects the token, including a policy rejection; inspect finds invalid token structure | 1 |
| Usage error, unsupported option, unreadable input, or key output error | 2 |

For keygen, --alg and --out are required. --kid is optional and generated when omitted. The default output format is hdp. The jwk format supports Ed25519 only. The verify command takes the trusted algorithm through --alg; its default key status is active and its default policy is transition. The inspect command accepts --pub and --alg together to print verification results for all three policies.

## Large-token transport

The following figures are the measured UTF-8 byte length of the RFC 8785 JSON serialization and the byte length of its unpadded base64url encoding, which is the HDP-Token field value. The figures are from tests/vectors/pq/sizes.json.

| alg | Hops | JSON bytes | HDP-Token field value bytes |
|---|---:|---:|---:|
| Ed25519 | 0 | 691 | 922 |
| Ed25519 | 1 | 955 | 1,274 |
| Ed25519 | 3 | 1,485 | 1,980 |
| Ed25519 | 10 | 3,341 | 4,455 |
| ML-DSA-65-Ed25519 | 0 | 5,113 | 6,818 |
| ML-DSA-65-Ed25519 | 1 | 9,789 | 13,052 |
| ML-DSA-65-Ed25519 | 3 | 19,143 | 25,524 |
| ML-DSA-65-Ed25519 | 10 | 51,883 | 69,178 |
| ML-DSA-87-ES384 | 0 | 6,793 to 6,921 | 9,058 to 9,228 |
| ML-DSA-87-ES384 | 1 | 13,151 to 13,407 | 17,535 to 17,876 |
| ML-DSA-87-ES384 | 3 | 25,869 to 26,381 | 34,492 to 35,175 |
| ML-DSA-87-ES384 | 10 | 70,383 to 71,791 | 93,844 to 95,722 |

The 8,192-byte limit applies to the HDP-Token field value. This transport rule applies to HTTP requests and responses. A sender MAY use HDP-Token when its field value is at most 8,192 bytes. For a larger token, the sender MUST either carry the complete token as the message content with Content-Type: application/hdp-token+json, or store it and send an HDP-Token-Ref.

The ML-DSA-87-ES384 size ranges are computed from its signature length range; no signature was generated for that profile. In these measurements, every 0.2 token with one or more hops exceeds the field value limit, and ML-DSA-87-ES384 also exceeds it with no hops.

Message content carrying a token MUST contain only that token as one UTF-8 JSON object. It is not base64url-encoded, and RFC 8785 canonicalization is not required for that content. A message that has its own content and a token over the limit MUST use HDP-Token-Ref. Content transport does not need a token store. Reference transport needs a store that retains the complete token and resolves the reference before integrity verification. If no store is available, a message with its own content is sent without the token.

A recipient MUST NOT reject a message because its HDP-Token field value exceeds 8,192 bytes. The over-limit value is an audit finding and is recorded as one.

An HDP-Token-Ref can contain token_id or a content-addressed reference. Content-addressed forms use sha256: or sha384: followed by the unpadded base64url digest of the complete token's RFC 8785 serialization. A sha256: digest is 32 bytes, and a sha384: digest is 48 bytes. The digest MUST use canonical unpadded base64url; malformed encodings or a digest mismatch MUST be rejected. Verifiers MUST support both digest forms. Senders SHOULD use sha384: for ML-DSA-87-ES384. A recipient resolving a content-addressed reference validates the resolved token representation, serializes the complete token including signatures with RFC 8785, and checks the named digest. For a token_id reference, the resolved token's header.token_id MUST identify the same UUID. A reference store MUST be secured, use TLS for resolution, and be write-once per reference.

## Records kept as evidence

A deployment that keeps HDP records as evidence SHOULD issue 0.2 composite tokens now and MUST do so at or after 31 December 2030 00:00:00 UTC. A stricter regime may require an earlier date. At or after that date, a retaining deployment MUST reject a 0.1 record for evidence retention when its signed issued_at is at or after the date. By that date, it MUST mark the issuer's Ed25519 trusted key retired. For a token presented at or after that date, the deployment applies transition policy. When re-verifying a record held before that date, it uses legacy policy. These evidence rules are separate from integrity verification, which remains time-independent.

Records kept for audit SHOULD receive existence-time evidence from a mechanism outside HDP as soon as practicable after creation. The evidence depends on the issuer key being authentic when anchored. Before relying on a composite record as evidence with post-quantum properties, a retaining verifier MUST obtain its public key and algorithm through a trust path that does not rely solely on classical signatures.

The optional Long-Term Evidence Profile adds a separate evidence-acceptance result. It does not change Section 5 integrity verification or its offline property. A deployment using the profile MUST retain verification material for offline assessment, and every assessed record MUST have a receipt wrapper. The wrapper records whether the record was received from another party and, when it was, the receipt time and source identity; otherwise both fields are null. For records created or received after the profile begins, a record-covering anchor MUST bind the wrapper and the complete record. It also binds the issuer key's registered algorithm, binding and authentication path, status and compromise history, plus the timestamp authority's authentication path, status, and accepted-algorithm list. A supplementary wrapper-binding anchor covers a record already held at profile claim time. For an already-held record received from another party, the wrapper's receipt time is the time of the earliest valid record-covering anchor, not the profile claim time. The supplementary anchor does not set the record's effective existence time or count as a post-quantum record anchor.

For records created or received after profile claim time, the profile requires an initial anchor within 24 hours of issuance or receipt and before relying on the record as evidence. A deployment SHOULD use post-quantum anchoring now and MUST do so at or after T, 31 December 2030 00:00:00 UTC. At or after T, each version 0.1 signature, its key binding, and each classical anchor in its renewal chain MUST be covered by a post-quantum anchor. A version 0.1 record issued before T requires a post-quantum anchor no later than T plus 24 hours, except that a version 0.1 record already held at profile claim time MUST be back-anchored within 90 days of the claim and no later than T. A version 0.1 record received from another party MUST NOT be accepted when its receipt time is at or after T. A version 0.2 record already held at profile claim time without a post-quantum record anchor MUST be anchored within 90 days of the claim. Anchor signatures use a separate local accepted-algorithm list archived with the anchor trust material. Deployments MUST renew evidence periodically under local policy, retaining the previous evidence, record, trust state, and validation material. Two independent algorithm families SHOULD be used for post-quantum anchoring.
