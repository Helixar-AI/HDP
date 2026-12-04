# SPDX-License-Identifier: Apache-2.0
from hashlib import sha512

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

from .algorithms import ALGORITHMS


_PREFIX = b"CompositeAlgorithmSignatures2025"
_ED25519_FIELD = 2**255 - 19
_ED25519_ORDER = 2**252 + 27742317777372353535851937790883648493
_ED25519_D = (-121665 * pow(121666, -1, _ED25519_FIELD)) % _ED25519_FIELD
_P384_ORDER = int(
    "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf"
    "581a0db248b0a77aecec196accc52973",
    16,
)
_ED25519_SMALL_ORDER_KEYS = {
    bytes.fromhex(value)
    for value in (
        "00" * 32,
        "80" + "00" * 31,
        "01" + "00" * 31,
        "ec" + "ff" * 30 + "7f",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    )
}


def make_message_representative(message: bytes, context: str, label: str) -> tuple[bytes, bytes]:
    context_bytes = context.encode("ascii")
    if len(context_bytes) > 255:
        raise ValueError("composite context exceeds 255 bytes")
    label_bytes = label.encode("ascii")
    representative = _PREFIX + label_bytes + bytes([len(context_bytes)]) + context_bytes + sha512(message).digest()
    return representative, label_bytes


def _is_canonical_ed25519_point(encoded: bytes) -> bool:
    if len(encoded) != 32:
        return False
    y = int.from_bytes(encoded, "little") & ((1 << 255) - 1)
    sign = encoded[31] >> 7
    if y >= _ED25519_FIELD:
        return False
    y_squared = y * y % _ED25519_FIELD
    denominator = (_ED25519_D * y_squared + 1) % _ED25519_FIELD
    if denominator == 0:
        return False
    x_squared = (y_squared - 1) * pow(denominator, -1, _ED25519_FIELD) % _ED25519_FIELD
    if x_squared == 0:
        return sign == 0
    if pow(x_squared, (_ED25519_FIELD - 1) // 2, _ED25519_FIELD) != 1:
        return False
    return True


def is_strict_ed25519_signature(public_key: bytes, signature: bytes) -> bool:
    if len(public_key) != 32 or len(signature) != 64:
        return False
    encoded_r, encoded_s = signature[:32], signature[32:]
    scalar_s = int.from_bytes(encoded_s, "little")
    return (
        scalar_s < _ED25519_ORDER
        and _is_canonical_ed25519_point(public_key)
        and public_key not in _ED25519_SMALL_ORDER_KEYS
        and _is_canonical_ed25519_point(encoded_r)
    )


def composite_sign(alg: str, private_key: bytes, message: bytes, context: str) -> bytes:
    info = ALGORITHMS.get(alg)
    if info is None or info.algorithm_class != "composite" or info.label is None:
        raise ValueError(f"{alg} is not a composite algorithm")
    representative, label_bytes = make_message_representative(message, context, info.label)
    if alg == "ML-DSA-65-Ed25519":
        if len(private_key) != 64:
            raise ValueError("invalid ML-DSA-65-Ed25519 private key length")
        mldsa_private = mldsa.MLDSA65PrivateKey.from_seed_bytes(private_key[:32])
        ed_private = ed25519.Ed25519PrivateKey.from_private_bytes(private_key[32:])
        return mldsa_private.sign(representative, label_bytes) + ed_private.sign(representative)
    if alg == "ML-DSA-87-ES384":
        if len(private_key) != 96:
            raise ValueError("invalid ML-DSA-87-ES384 private key length")
        mldsa_private = mldsa.MLDSA87PrivateKey.from_seed_bytes(private_key[:32])
        ec_private = _deserialize_p384_private_key(private_key[32:])
        mldsa_signature = mldsa_private.sign(representative, label_bytes)
        der_signature = ec_private.sign(representative, ec.ECDSA(hashes.SHA384()))
        r, s = decode_dss_signature(der_signature)
        if s > _P384_ORDER // 2:
            der_signature = encode_dss_signature(r, _P384_ORDER - s)
        return mldsa_signature + der_signature
    raise ValueError(f"{alg} is not implemented")


def _deserialize_p384_private_key(encoded: bytes) -> ec.EllipticCurvePrivateKey:
    if (
        len(encoded) != 64
        or encoded[:7] != bytes.fromhex("303e0201010430")
        or encoded[55:] != bytes.fromhex("a00706052b81040022")
    ):
        raise ValueError("invalid P-384 ECPrivateKey encoding")
    scalar = int.from_bytes(encoded[7:55], "big")
    return ec.derive_private_key(scalar, ec.SECP384R1())


def _verify_mldsa(alg: str, public_key: bytes, signature: bytes, message: bytes, context: bytes) -> bool:
    try:
        if alg == "ML-DSA-65-Ed25519":
            mldsa.MLDSA65PublicKey.from_public_bytes(public_key).verify(signature, message, context)
        else:
            mldsa.MLDSA87PublicKey.from_public_bytes(public_key).verify(signature, message, context)
        return True
    except (InvalidSignature, ValueError):
        return False


def composite_verify(
    alg: str,
    public_key: bytes,
    message: bytes,
    context: str,
    signature: bytes,
    require_low_s: bool = False,
) -> bool:
    try:
        info = ALGORITHMS.get(alg)
        if info is None or info.algorithm_class != "composite" or info.label is None:
            return False
        if len(public_key) != info.public_key_length:
            return False
        if not info.signature_min <= len(signature) <= info.signature_max:
            return False

        representative, label_bytes = make_message_representative(message, context, info.label)
        mldsa_public = public_key[: info.mldsa_public_key_length]
        mldsa_signature = signature[: info.mldsa_signature_length]
        mldsa_valid = _verify_mldsa(alg, mldsa_public, mldsa_signature, representative, label_bytes)

        if alg == "ML-DSA-65-Ed25519":
            ed_public = public_key[info.mldsa_public_key_length :]
            ed_signature = signature[info.mldsa_signature_length :]
            ed_valid = False
            if is_strict_ed25519_signature(ed_public, ed_signature):
                try:
                    ed25519.Ed25519PublicKey.from_public_bytes(ed_public).verify(ed_signature, representative)
                    ed_valid = True
                except (InvalidSignature, ValueError):
                    ed_valid = False
            return mldsa_valid and ed_valid

        ec_public_bytes = public_key[info.mldsa_public_key_length :]
        der_signature = signature[info.mldsa_signature_length :]
        ec_valid = False
        try:
            r, s = decode_dss_signature(der_signature)
            if encode_dss_signature(r, s) != der_signature:
                return False
            if not (1 <= r < _P384_ORDER and 1 <= s < _P384_ORDER):
                return False
            if require_low_s and s > _P384_ORDER // 2:
                return False
            ec_public = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), ec_public_bytes)
            ec_public.verify(der_signature, representative, ec.ECDSA(hashes.SHA384()))
            ec_valid = True
        except (InvalidSignature, ValueError):
            ec_valid = False
        return mldsa_valid and ec_valid
    except (UnicodeEncodeError, ValueError, TypeError):
        return False
