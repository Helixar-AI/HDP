# SPDX-License-Identifier: Apache-2.0
import os

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa

from .algorithms import ALGORITHMS


def _serialize_p384_private_key(private_value: int) -> bytes:
    return (
        bytes.fromhex("303e0201010430")
        + private_value.to_bytes(48, "big")
        + bytes.fromhex("a00706052b81040022")
    )


def generate_key_pair(alg: str = "Ed25519") -> tuple[bytes, bytes]:
    if alg not in ALGORITHMS:
        raise ValueError(f"{alg} is not implemented")
    if alg == "Ed25519":
        private_key = ed25519.Ed25519PrivateKey.generate()
        private_bytes = private_key.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )
        public_bytes = private_key.public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )
        return private_bytes, public_bytes

    mldsa_seed = os.urandom(32)
    if alg == "ML-DSA-65-Ed25519":
        mldsa_public = mldsa.MLDSA65PrivateKey.from_seed_bytes(mldsa_seed).public_key().public_bytes_raw()
        ed_private = ed25519.Ed25519PrivateKey.generate()
        ed_private_bytes = ed_private.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )
        ed_public_bytes = ed_private.public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )
        return mldsa_seed + ed_private_bytes, mldsa_public + ed_public_bytes

    mldsa_public = mldsa.MLDSA87PrivateKey.from_seed_bytes(mldsa_seed).public_key().public_bytes_raw()
    ec_private = ec.generate_private_key(ec.SECP384R1())
    ec_private_bytes = _serialize_p384_private_key(ec_private.private_numbers().private_value)
    ec_public_bytes = ec_private.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )
    return mldsa_seed + ec_private_bytes, mldsa_public + ec_public_bytes
