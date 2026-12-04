# SPDX-License-Identifier: Apache-2.0
import base64
import json
from pathlib import Path

from hdp_core import ALGORITHMS, TrustedKey, generate_key_pair, sign_hop, sign_root, verify_token


def _b64url(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _unsigned_token(alg: str, kid: str) -> dict:
    version = "0.1" if alg == "Ed25519" else "0.2"
    return {
        "hdp": version,
        "header": {
            "token_id": "550e8400-e29b-41d4-a716-446655440015",
            "issued_at": 1796385600000,
            "expires_at": 1796472000000,
            "session_id": "sess-python-interop",
            "version": version,
        },
        "principal": {"id": "python-issuer", "id_type": "opaque"},
        "scope": {
            "intent": "Test Python signing interoperability.",
            "data_classification": "internal",
            "network_egress": False,
            "persistence": False,
            "max_hops": 2,
        },
        "chain": [],
    }


def write_py_signed(path: Path) -> dict:
    tokens = []
    for alg, info in ALGORITHMS.items():
        kid = f"python-{alg.lower()}-key"
        private_key, public_key = generate_key_pair(alg)
        token = _unsigned_token(alg, kid)
        root_signature = sign_root(token, private_key, kid, alg)
        token["signature"] = root_signature
        unsigned_hop = {
            "seq": 1,
            "agent_id": "python-interop-agent",
            "agent_type": "sub-agent",
            "timestamp": 1796385660000,
            "action_summary": "Verify a Python signed HDP hop.",
            "parent_hop": 0,
        }
        hop_signature = sign_hop([unsigned_hop], root_signature["value"], private_key, alg)
        token["chain"] = [{**unsigned_hop, "hop_signature": hop_signature}]
        trusted = TrustedKey(alg, public_key, "active", kid)
        result = verify_token(token, trusted)
        assert result.valid is True
        assert result.algorithm_class == info.algorithm_class
        tokens.append({
            "id": alg,
            "token": token,
            "key": {
                "alg": alg,
                "publicKey": _b64url(public_key),
                "status": "active",
                "kid": kid,
            },
            "policy": "transition",
            "algorithmClass": info.algorithm_class,
        })

    document = {
        "license": "SPDX-License-Identifier: Apache-2.0",
        "generator": {"language": "Python", "cryptography": "51.0.0"},
        "tokens": tokens,
    }
    path.write_text(json.dumps(document, indent=2) + "\n")
    return document


def test_write_py_signed(tmp_path: Path) -> None:
    output = tmp_path / "py-signed.json"
    document = write_py_signed(output)
    assert output.is_file()
    assert len(document["tokens"]) == len(ALGORITHMS)
    assert json.loads(output.read_text()) == document
