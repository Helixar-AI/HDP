<!-- SPDX-License-Identifier: Apache-2.0 -->

# hdp-core-py

`hdp-core-py` provides Python signing and verification for HDP protocol versions `0.1` and `0.2`. The protocol is described in the [HDP Internet-Draft, draft-helixar-hdp-agentic-delegation-04](https://datatracker.ietf.org/doc/draft-helixar-hdp-agentic-delegation/04/).

## Install

```sh
python -m pip install hdp-core-py
```

## Quick start

This example creates and signs one root record for each version, adds a signed hop, then verifies each record under the `transition` and `strict` policies. It generates fresh keys for both algorithms.

```python
from time import time_ns
from uuid import uuid4

from hdp_core import TrustedKey, generate_key_pair, sign_hop, sign_root, verify_token


def sign_and_verify(alg: str, version: str) -> None:
    private_key, public_key = generate_key_pair(alg)
    kid = f"demo-{version}-{alg.lower()}"
    issued_at = time_ns() // 1_000_000
    unsigned_token = {
        "hdp": version,
        "header": {
            "token_id": str(uuid4()),
            "issued_at": issued_at,
            "expires_at": issued_at + 3_600_000,
            "session_id": "session-demo",
            "version": version,
        },
        "principal": {"id": "user-42", "id_type": "opaque"},
        "scope": {
            "intent": "Prepare a report",
            "data_classification": "internal",
            "network_egress": False,
            "persistence": False,
            "max_hops": 1,
        },
        "chain": [],
    }
    token = {
        **unsigned_token,
        "signature": sign_root(unsigned_token, private_key, kid=kid, alg=alg),
    }

    unsigned_hop = {
        "seq": 1,
        "agent_id": "researcher",
        "agent_type": "assistant",
        "timestamp": issued_at + 1_000,
        "action_summary": "Prepare an outline.",
        "parent_hop": 0,
    }
    token["chain"] = [{
        **unsigned_hop,
        "hop_signature": sign_hop(
            [unsigned_hop], token["signature"]["value"], private_key, alg=alg
        ),
    }]

    trusted_key = TrustedKey(alg=alg, public_key=public_key, status="active", kid=kid)
    transition = verify_token(token, trusted_key, policy="transition")
    strict = verify_token(token, trusted_key, policy="strict")
    assert transition.valid, transition

    if alg == "Ed25519":
        assert not strict.valid
        assert strict.error_code == "ALGORITHM_NOT_ACCEPTED"
        strict_result = f"rejected ({strict.error_code})"
    else:
        assert strict.valid, strict
        strict_result = "valid"

    print(f"{alg} (HDP {version}): transition valid, strict {strict_result}")


sign_and_verify("Ed25519", "0.1")
sign_and_verify("ML-DSA-65-Ed25519", "0.2")
```

Expected output:

```text
Ed25519 (HDP 0.1): transition valid, strict rejected (ALGORITHM_NOT_ACCEPTED)
ML-DSA-65-Ed25519 (HDP 0.2): transition valid, strict valid
```

The example verifies the root and hop signatures with the same trusted key. The key's `alg` and optional `kid` must match the token signature.

## Algorithms

| Algorithm | HDP version | Class |
|---|---|---|
| `Ed25519` | `0.1` | Classical |
| `ML-DSA-65-Ed25519` | `0.2` | Composite |
| `ML-DSA-87-ES384` | `0.2` | Composite |

`generate_key_pair(alg)` returns `(private_key, public_key)` as bytes. Composite keys contain the ML-DSA material and their registered classical component. `sign_root(...)` returns the `{kid, alg, value}` object stored as `token["signature"]`; `sign_hop(...)` returns the unpadded base64url string stored as `hop_signature`.

## Verification policies

Pass a `TrustedKey` and a policy name to `verify_token(token, trusted_key, policy=...)`.

| Policy | Accepted records |
|---|---|
| `legacy` | Any registered algorithm with an active or retired key. |
| `transition` | Composite algorithms with an active or retired key, and `Ed25519` 0.1 records with an active key. This is the default. |
| `strict` | Composite algorithms with an active or retired key. |

`verify_token` returns a `VerificationResult` with `valid`, `failed_step`, `error_code`, and `algorithm_class` fields. A policy rejection returns `valid=False` and `error_code="ALGORITHM_NOT_ACCEPTED"`.

## Record scope

HDP records delegation provenance. Verification reports record integrity; it does not authorize an operation or decide whether access is allowed. Applications make those decisions separately.

## Related links

- [TypeScript core package](https://www.npmjs.com/package/@helixar_ai/hdp)
- [HDP 0.2 migration guide](https://github.com/Helixar-AI/HDP/blob/main/docs/pq-migration.md)
- [HDP repository](https://github.com/Helixar-AI/HDP)
- [Issue tracker](https://github.com/Helixar-AI/HDP/issues)
