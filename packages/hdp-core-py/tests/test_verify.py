# SPDX-License-Identifier: Apache-2.0
import base64
import json
from dataclasses import asdict
from pathlib import Path

import pytest

from hdp_core import TrustedKey, verify_token


PACKAGE_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = PACKAGE_ROOT.parents[1]
VECTOR_ROOT = (PACKAGE_ROOT / "../../tests/vectors/pq").resolve()


def _b64url(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _result_fields(result: object) -> dict[str, object]:
    value = asdict(result)
    return {
        "valid": value["valid"],
        "failedStep": value["failed_step"],
        "errorCode": value["error_code"],
        "algorithmClass": value["algorithm_class"],
    }


def test_schema_copy_matches_repository_source() -> None:
    source = json.loads((REPO_ROOT / "src/schema/token.schema.json").read_text())
    package_schema = json.loads((PACKAGE_ROOT / "src/hdp_core/token.schema.json").read_text())
    assert package_schema.pop("$comment") == "SPDX-License-Identifier: Apache-2.0"
    assert package_schema == source


def test_draft04_example_verifies_under_transition_and_strict() -> None:
    bundle = json.loads((VECTOR_ROOT / "draft-04-example.json").read_text())
    key = TrustedKey(
        alg=bundle["trusted_key"]["alg"],
        public_key=_b64url(bundle["trusted_key"]["public_key"]),
        kid=bundle["trusted_key"]["kid"],
    )
    for policy in ("transition", "strict"):
        result = verify_token(bundle["token"], key, policy)
        assert _result_fields(result) == {
            "valid": True,
            "failedStep": None,
            "errorCode": None,
            "algorithmClass": "composite",
        }


def test_hdp02_vectors_match_every_expect_field() -> None:
    vectors = json.loads((VECTOR_ROOT / "hdp-02-tokens.json").read_text())
    assert len(vectors["cases"]) == 28
    for case in vectors["cases"]:
        key_data = case.get("key")
        key = None if key_data is None else TrustedKey(
            alg=key_data["alg"],
            public_key=_b64url(key_data["publicKey"]),
            status=key_data["status"],
            kid=key_data.get("kid"),
        )
        result = verify_token(case["token"], key, case["policy"])
        actual = _result_fields(result)
        expected = {
            "valid": case["expect"]["valid"],
            "failedStep": case["expect"].get("failedStep"),
            "errorCode": case["expect"].get("errorCode"),
            "algorithmClass": case["expect"].get("algorithmClass"),
        }
        assert actual == expected, case["id"]


def test_unregistered_algorithm_nonstandard_signature_length_reaches_step_two() -> None:
    vectors = json.loads((VECTOR_ROOT / "hdp-02-tokens.json").read_text())
    case = next(item for item in vectors["cases"] if item["id"] == "neg-unregistered-algorithm-nonstandard-length")
    key_data = case["key"]
    key = TrustedKey(
        alg=key_data["alg"],
        public_key=_b64url(key_data["publicKey"]),
        status=key_data["status"],
        kid=key_data.get("kid"),
    )

    result = verify_token(case["token"], key, case["policy"])
    assert _result_fields(result) == {
        "valid": False,
        "failedStep": 2,
        "errorCode": "SIGNATURE_INVALID",
        "algorithmClass": None,
    }


@pytest.mark.parametrize("case_id", [
    "neg-ed25519-small-order-a",
    "neg-ed25519-noncanonical-s",
    "neg-ed25519-noncanonical-r",
    "neg-composite-ed25519-small-order-a",
    "neg-composite-ed25519-noncanonical-s",
    "neg-composite-ed25519-noncanonical-r",
])
def test_ed25519_edge_vectors_fail_at_step_two(case_id: str) -> None:
    vectors = json.loads((VECTOR_ROOT / "hdp-02-tokens.json").read_text())
    case = next(item for item in vectors["cases"] if item["id"] == case_id)
    key_data = case["key"]
    key = TrustedKey(
        alg=key_data["alg"],
        public_key=_b64url(key_data["publicKey"]),
        status=key_data["status"],
        kid=key_data.get("kid"),
    )
    result = verify_token(case["token"], key, case["policy"])
    assert _result_fields(result) == {
        "valid": False,
        "failedStep": 2,
        "errorCode": "SIGNATURE_INVALID",
        "algorithmClass": None,
    }


@pytest.mark.parametrize("id_type", ["x-custom\n", "x-a\rb"])
def test_schema_patterns_reject_line_ending_edge_strings(id_type: str) -> None:
    vectors = json.loads((VECTOR_ROOT / "hdp-02-tokens.json").read_text())
    token = next(item["token"] for item in vectors["cases"] if item["id"] == "pos-Ed25519-0")
    token["principal"]["id_type"] = id_type
    key_data = next(item["key"] for item in vectors["cases"] if item["id"] == "pos-Ed25519-0")
    key = TrustedKey(key_data["alg"], _b64url(key_data["publicKey"]), key_data["status"], key_data["kid"])
    result = verify_token(token, key)
    assert _result_fields(result) == {
        "valid": False,
        "failedStep": 0,
        "errorCode": "SCHEMA_INVALID",
        "algorithmClass": None,
    }


def test_schema_pattern_rejects_86_character_signature_followed_by_newline() -> None:
    vectors = json.loads((VECTOR_ROOT / "hdp-02-tokens.json").read_text())
    case = next(item for item in vectors["cases"] if item["id"] == "pos-Ed25519-0")
    token = case["token"]
    token["signature"]["value"] = "A" * 86 + "\n"
    key_data = case["key"]
    key = TrustedKey(key_data["alg"], _b64url(key_data["publicKey"]), key_data["status"], key_data["kid"])
    result = verify_token(token, key)
    assert _result_fields(result) == {
        "valid": False,
        "failedStep": 0,
        "errorCode": "SCHEMA_INVALID",
        "algorithmClass": None,
    }


@pytest.mark.parametrize("case_id", [
    "pos-Ed25519-1",
    "pos-ML-DSA-65-Ed25519-1",
    "pos-ML-DSA-87-ES384-1",
])
@pytest.mark.parametrize("field", ["root", "hop"])
def test_signature_base64url_must_be_unpadded_at_step_zero(case_id: str, field: str) -> None:
    vectors = json.loads((VECTOR_ROOT / "hdp-02-tokens.json").read_text())
    case = next(item for item in vectors["cases"] if item["id"] == case_id)
    token = json.loads(json.dumps(case["token"]))
    if field == "root":
        token["signature"]["value"] += "="
    else:
        token["chain"][0]["hop_signature"] += "="
    key_data = case["key"]
    key = TrustedKey(key_data["alg"], _b64url(key_data["publicKey"]), key_data["status"], key_data["kid"])
    result = verify_token(token, key, case["policy"])
    assert _result_fields(result) == {
        "valid": False,
        "failedStep": 0,
        "errorCode": "SCHEMA_INVALID",
        "algorithmClass": None,
    }
