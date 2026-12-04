# SPDX-License-Identifier: Apache-2.0
import base64

import jcs
from cryptography.hazmat.primitives.asymmetric import ed25519

from .algorithms import ALGORITHMS
from .composite import composite_sign


def _canonical_bytes(value: object) -> bytes:
    canonical = jcs.canonicalize(value)
    return canonical if isinstance(canonical, bytes) else canonical.encode("utf-8")


def _b64url(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _sign(alg: str, private_key: bytes, payload: bytes, context: str) -> bytes:
    info = ALGORITHMS.get(alg)
    if info is None or not info.implemented:
        raise ValueError(f"{alg} is not implemented")
    if alg == "Ed25519":
        key = ed25519.Ed25519PrivateKey.from_private_bytes(private_key)
        return key.sign(payload)
    return composite_sign(alg, private_key, payload, context)


def sign_root(unsigned_token: dict, private_key: bytes, kid: str, alg: str = "Ed25519") -> dict:
    info = ALGORITHMS.get(alg)
    if info is None or not info.implemented:
        raise ValueError(f"{alg} is not implemented")
    if unsigned_token.get("hdp") not in info.versions:
        raise ValueError(f"{alg} is not registered for token version {unsigned_token.get('hdp')}")
    if unsigned_token.get("chain") != []:
        raise ValueError("root signing requires an empty issuance-time chain")
    payload = {
        "hdp": unsigned_token["hdp"],
        "header": unsigned_token["header"],
        "principal": unsigned_token["principal"],
        "scope": unsigned_token["scope"],
        "chain": [],
    }
    signature = _sign(alg, private_key, _canonical_bytes(payload), "hdp/0.2/root")
    return {"kid": kid, "alg": alg, "value": _b64url(signature)}


def sign_hop(
    cumulative_chain: list[dict],
    root_sig_value: str,
    private_key: bytes,
    alg: str = "Ed25519",
) -> str:
    if alg not in ALGORITHMS:
        raise ValueError(f"{alg} is not implemented")
    payload = [root_sig_value, *cumulative_chain]
    signature = _sign(alg, private_key, _canonical_bytes(payload), "hdp/0.2/hop")
    return _b64url(signature)
