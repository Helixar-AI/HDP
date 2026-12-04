# SPDX-License-Identifier: Apache-2.0
import json
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mldsa

from hdp_core.composite import composite_verify


PACKAGE_ROOT = Path(__file__).resolve().parents[1]
VECTOR_ROOT = (PACKAGE_ROOT / "../../tests/vectors/pq").resolve()


def _from_b64url(value: str) -> bytes:
    import base64

    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _from_hex(value: str) -> bytes:
    return bytes.fromhex(value)


def _normalize_es384(signature: bytes) -> bytes:
    from cryptography.hazmat.primitives.asymmetric.utils import (
        decode_dss_signature,
        encode_dss_signature,
    )

    mldsa_signature = signature[:4627]
    r, s = decode_dss_signature(signature[4627:])
    order = int("ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973", 16)
    if s > order // 2:
        s = order - s
    return mldsa_signature + encode_dss_signature(r, s)


def test_rfc10073_kat() -> None:
    kat = json.loads((VECTOR_ROOT / "composite-kat.json").read_text())
    message = kat["source"]["message"].encode("ascii")
    context = kat["source"]["context"]

    for vector in kat["vectors"]:
        public_key = _from_b64url(vector["publicKey"])
        assert composite_verify(vector["alg"], public_key, message, "", _from_b64url(vector["s"])) is True
        assert composite_verify(
            vector["alg"], public_key, message, context, _from_b64url(vector["sWithContext"])
        ) is True

    es384 = next(vector for vector in kat["vectors"] if vector["alg"] == "ML-DSA-87-ES384")
    public_key = _from_b64url(es384["publicKey"])
    for context_value, value in (("", es384["s"]), (context, es384["sWithContext"])):
        raw_signature = _from_b64url(value)
        assert composite_verify(
            es384["alg"], public_key, message, context_value, raw_signature, require_low_s=True
        ) is False
        assert composite_verify(
            es384["alg"], public_key, message, context_value, _normalize_es384(raw_signature), require_low_s=True
        ) is True


def test_fips204_sigver_subset() -> None:
    vectors = json.loads((VECTOR_ROOT / "fips204-sigver.json").read_text())
    key_classes = {
        "ML-DSA-65": mldsa.MLDSA65PublicKey,
        "ML-DSA-87": mldsa.MLDSA87PublicKey,
    }
    assert len(vectors["tests"]) == 30
    for test in vectors["tests"]:
        public_key = key_classes[test["parameterSet"]].from_public_bytes(_from_hex(test["pk"]))
        try:
            public_key.verify(
                _from_hex(test["signature"]),
                _from_hex(test["message"]),
                _from_hex(test["context"]),
            )
            valid = True
        except InvalidSignature:
            valid = False
        assert valid is test["testPassed"], f"group {test['tgId']}, case {test['tcId']}"
