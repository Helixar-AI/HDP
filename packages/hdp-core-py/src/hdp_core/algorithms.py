# SPDX-License-Identifier: Apache-2.0
from dataclasses import dataclass


@dataclass(frozen=True)
class TrustedKey:
    alg: str
    public_key: bytes
    status: str = "active"
    kid: str | None = None


@dataclass(frozen=True)
class VerificationResult:
    valid: bool
    failed_step: int | None
    error_code: str | None
    algorithm_class: str | None


@dataclass(frozen=True)
class AlgorithmInfo:
    alg: str
    algorithm_class: str
    versions: tuple[str, ...]
    public_key_length: int
    signature_min: int
    signature_max: int
    label: str | None = None
    mldsa_public_key_length: int = 0
    mldsa_signature_length: int = 0
    implemented: bool = True


ALGORITHMS = {
    "Ed25519": AlgorithmInfo("Ed25519", "classical", ("0.1",), 32, 64, 64),
    "ML-DSA-65-Ed25519": AlgorithmInfo(
        "ML-DSA-65-Ed25519", "composite", ("0.2",), 1984, 3373, 3373,
        "COMPSIG-MLDSA65-Ed25519-SHA512", 1952, 3309,
    ),
    "ML-DSA-87-ES384": AlgorithmInfo(
        "ML-DSA-87-ES384", "composite", ("0.2",), 2689, 4635, 4731,
        "COMPSIG-MLDSA87-ECDSA-P384-SHA512", 2592, 4627,
    ),
}
