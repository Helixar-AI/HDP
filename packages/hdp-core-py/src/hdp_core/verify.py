# SPDX-License-Identifier: Apache-2.0
import base64
import json
import re
from pathlib import Path
from typing import Any

import jcs
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519
from jsonschema import Draft202012Validator, FormatChecker, ValidationError, validators

from .algorithms import ALGORITHMS, TrustedKey, VerificationResult
from .composite import composite_verify, is_strict_ed25519_signature


with Path(__file__).with_name("token.schema.json").open(encoding="utf-8") as _schema_file:
    _TOKEN_SCHEMA = json.load(_schema_file)


def _translate_json_schema_pattern(pattern: str) -> str:
    parts: list[str] = []
    in_character_class = False
    escaped = False
    for character in pattern:
        if escaped:
            parts.append("\\" + character)
            escaped = False
        elif character == "\\":
            escaped = True
        elif character == "[":
            in_character_class = True
            parts.append(character)
        elif character == "]":
            in_character_class = False
            parts.append(character)
        elif character == "." and not in_character_class:
            parts.append(r"[^\n\r\u2028\u2029]")
        else:
            parts.append(character)
    if escaped:
        parts.append("\\")
    return "".join(parts)


def _fullmatch_pattern(validator: Any, pattern: str, instance: Any, schema: dict) -> Any:
    if isinstance(instance, str) and re.fullmatch(_translate_json_schema_pattern(pattern), instance) is None:
        yield ValidationError(f"{instance!r} does not full-match {pattern!r}")


_FullMatchValidator = validators.extend(Draft202012Validator, {"pattern": _fullmatch_pattern})
_TOKEN_VALIDATOR = _FullMatchValidator(_TOKEN_SCHEMA, format_checker=FormatChecker())


def _reject_constant(value: str) -> None:
    raise ValueError(f"invalid JSON constant: {value}")


def _has_only_unicode_scalars(value: Any) -> bool:
    if isinstance(value, str):
        return all(not 0xD800 <= ord(char) <= 0xDFFF for char in value)
    if isinstance(value, list):
        return all(_has_only_unicode_scalars(item) for item in value)
    if isinstance(value, dict):
        return all(
            isinstance(key, str)
            and _has_only_unicode_scalars(key)
            and _has_only_unicode_scalars(item)
            for key, item in value.items()
        )
    return True


def _decode_canonical_base64url(value: Any) -> bytes | None:
    if not isinstance(value, str) or re.fullmatch(r"[A-Za-z0-9_-]+", value) is None:
        return None
    try:
        decoded = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
    except (ValueError, UnicodeEncodeError):
        return None
    if base64.urlsafe_b64encode(decoded).rstrip(b"=").decode("ascii") != value:
        return None
    return decoded


def _valid_step_zero(token: Any) -> dict | None:
    if isinstance(token, str):
        try:
            token = json.loads(token, parse_constant=_reject_constant)
        except Exception:
            return None
    if not isinstance(token, dict):
        return None
    try:
        _TOKEN_VALIDATOR.validate(token)
        if token["header"]["expires_at"] <= token["header"]["issued_at"]:
            return None
        if not _has_only_unicode_scalars(token):
            return None
        jcs.canonicalize(token)
        alg = token["signature"]["alg"]
        signature_values = [token["signature"]["value"]]
        signature_values.extend(hop["hop_signature"] for hop in token["chain"])
        for value in signature_values:
            decoded = _decode_canonical_base64url(value)
            if decoded is None:
                return None
            info = ALGORITHMS.get(alg)
            if info is not None and not info.signature_min <= len(decoded) <= info.signature_max:
                return None
    except Exception:
        return None
    return token


def _failure(step: int, code: str) -> VerificationResult:
    return VerificationResult(False, step, code, None)


def _policy_accepts(policy: str, key: TrustedKey) -> bool:
    if policy not in ("legacy", "transition", "strict"):
        return False
    if key.status not in ("active", "retired"):
        return False
    algorithm_class = ALGORITHMS[key.alg].algorithm_class
    if policy == "legacy":
        return True
    if policy == "strict":
        return algorithm_class == "composite"
    return algorithm_class == "composite" or key.status == "active"


def _canonical_bytes(value: Any) -> bytes:
    canonical = jcs.canonicalize(value)
    return canonical if isinstance(canonical, bytes) else canonical.encode("utf-8")


def _verify_signature(alg: str, public_key: bytes, message: bytes, context: str, signature: bytes) -> bool:
    if alg == "Ed25519":
        if not is_strict_ed25519_signature(public_key, signature):
            return False
        try:
            ed25519.Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
            return True
        except (InvalidSignature, ValueError):
            return False
    return composite_verify(alg, public_key, message, context, signature, require_low_s=True)


def verify_token(
    token: dict | str,
    key: TrustedKey | None,
    policy: str = "transition",
) -> VerificationResult:
    prepared = _valid_step_zero(token)
    if prepared is None:
        return _failure(0, "SCHEMA_INVALID")

    version = prepared["hdp"]
    header_version = prepared["header"]["version"]
    if version not in ("0.1", "0.2"):
        return _failure(1, "UNSUPPORTED_VERSION")
    if header_version != version:
        return _failure(1, "VERSION_MISMATCH")

    signature = prepared["signature"]
    token_alg = signature["alg"]
    info = ALGORITHMS.get(token_alg)
    if info is not None and version not in info.versions:
        return _failure(1, "ALGORITHM_VERSION_MISMATCH")

    if info is None:
        return _failure(2, "SIGNATURE_INVALID")
    if not info.implemented:
        return _failure(2, "ALGORITHM_NOT_ACCEPTED")
    if key is None or not isinstance(key, TrustedKey):
        return _failure(2, "KEY_ALGORITHM_MISMATCH")
    if not isinstance(key.alg, str):
        return _failure(2, "KEY_ALGORITHM_MISMATCH")
    key_info = ALGORITHMS.get(key.alg)
    if key_info is None or key.alg != token_alg:
        return _failure(2, "KEY_ALGORITHM_MISMATCH")
    if not isinstance(key.public_key, bytes) or len(key.public_key) != key_info.public_key_length:
        return _failure(2, "KEY_ALGORITHM_MISMATCH")
    if key.kid is not None and signature["kid"] != key.kid:
        return _failure(2, "KEY_ALGORITHM_MISMATCH")
    if not _policy_accepts(policy, key):
        return _failure(2, "ALGORITHM_NOT_ACCEPTED")

    root_payload = {
        "hdp": version,
        "header": prepared["header"],
        "principal": prepared["principal"],
        "scope": prepared["scope"],
        "chain": [],
    }
    root_signature = _decode_canonical_base64url(signature["value"])
    if root_signature is None or not _verify_signature(
        key.alg, key.public_key, _canonical_bytes(root_payload), "hdp/0.2/root", root_signature
    ):
        return _failure(2, "SIGNATURE_INVALID")

    prior_sequences: set[int] = set()
    previous_timestamp: int | None = None
    for index, hop in enumerate(prepared["chain"]):
        expected_sequence = index + 1
        if hop["seq"] != expected_sequence:
            return _failure(3, "CHAIN_INTEGRITY")
        if hop["parent_hop"] != 0 and hop["parent_hop"] not in prior_sequences:
            return _failure(3, "CHAIN_INTEGRITY")
        if previous_timestamp is not None and hop["timestamp"] < previous_timestamp:
            return _failure(3, "CHAIN_INTEGRITY")
        prior_sequences.add(hop["seq"])
        previous_timestamp = hop["timestamp"]

    for index, hop in enumerate(prepared["chain"]):
        current_signature = _decode_canonical_base64url(hop["hop_signature"])
        if current_signature is None:
            return _failure(4, "SIGNATURE_INVALID")
        unsigned_current = {name: value for name, value in hop.items() if name != "hop_signature"}
        payload = [signature["value"], *prepared["chain"][:index], unsigned_current]
        if not _verify_signature(
            key.alg, key.public_key, _canonical_bytes(payload), "hdp/0.2/hop", current_signature
        ):
            return _failure(4, "SIGNATURE_INVALID")

    max_hops = prepared["scope"].get("max_hops")
    if max_hops is not None and len(prepared["chain"]) > max_hops:
        return _failure(5, "MAX_HOPS_EXCEEDED")

    return VerificationResult(True, None, None, key_info.algorithm_class)
