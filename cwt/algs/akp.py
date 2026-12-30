from typing import Any

import cryptography.exceptions

try:
    from cryptography.hazmat.primitives.asymmetric.mldsa import (
        MLDSA44PrivateKey,
        MLDSA44PublicKey,
        MLDSA65PrivateKey,
        MLDSA65PublicKey,
        MLDSA87PrivateKey,
        MLDSA87PublicKey,
    )

    _HAS_MLDSA = True
except ImportError:  # pragma: no cover - cryptography < 47.0.0 has no mldsa module
    _HAS_MLDSA = False

from ..const import COSE_ALGORITHMS_SIG_AKP, COSE_KEY_OPERATION_VALUES, COSE_KEY_TYPES
from ..exceptions import EncodeError, VerifyError
from .asymmetric import AsymmetricKey

_MLDSA_UNSUPPORTED = (
    "ML-DSA requires cryptography >= 48.0.0 with a backend that supports it (OpenSSL 3.5+, AWS-LC or BoringSSL)."
)

# Public key length (bytes) for each ML-DSA parameter set. priv(-2) is always the 32-byte seed.
_MLDSA_PUB_LEN: dict[int, int] = {
    COSE_ALGORITHMS_SIG_AKP["ML-DSA-44"]: 1312,
    COSE_ALGORITHMS_SIG_AKP["ML-DSA-65"]: 1952,
    COSE_ALGORITHMS_SIG_AKP["ML-DSA-87"]: 2592,
}
_MLDSA_SEED_LEN = 32


def _mldsa_param_sets() -> list[tuple[int, Any, Any]]:
    """Return (alg, private key class, public key class) for each ML-DSA parameter set."""
    if not _HAS_MLDSA:
        raise NotImplementedError(_MLDSA_UNSUPPORTED)
    return [
        (COSE_ALGORITHMS_SIG_AKP["ML-DSA-44"], MLDSA44PrivateKey, MLDSA44PublicKey),
        (COSE_ALGORITHMS_SIG_AKP["ML-DSA-65"], MLDSA65PrivateKey, MLDSA65PublicKey),
        (COSE_ALGORITHMS_SIG_AKP["ML-DSA-87"], MLDSA87PrivateKey, MLDSA87PublicKey),
    ]


class AKPKey(AsymmetricKey):
    """COSE Algorithm Key Pair (``kty = AKP(7)``) for ML-DSA (RFC 9964)."""

    _ACCEPTABLE_PUBLIC_KEY_OPS = [
        COSE_KEY_OPERATION_VALUES["verify"],
    ]

    _ACCEPTABLE_PRIVATE_KEY_OPS = [
        COSE_KEY_OPERATION_VALUES["sign"],
        COSE_KEY_OPERATION_VALUES["verify"],
    ]

    def __init__(self, params: dict[int, Any]):
        super().__init__(params)
        self._public_key: Any = None
        self._private_key: Any = None
        self._verify_key: Any = None
        self._pub: bytes | None = None
        self._priv: bytes | None = None

        # Validate kty.
        if params[1] != COSE_KEY_TYPES["AKP"]:
            raise ValueError("kty(1) should be AKP(7).")

        # Validate alg. AKP does not use crv(-1); alg(3) selects the parameter set.
        if self._alg is None:
            raise ValueError("alg(3) not found.")
        if self._alg not in COSE_ALGORITHMS_SIG_AKP.values():
            raise ValueError(f"Unsupported or unknown alg used with AKP: {self._alg}.")

        # RFC 9964 Section 3: pub(-1) is REQUIRED for public and private keys alike.
        # A private key given only as a seed is rejected rather than having pub derived,
        # which also matches how OKP requires x(-2) on private keys.
        if -1 not in params:
            raise ValueError("pub(-1) not found.")

        # Validate key_ops against RFC 9964 signing usage. The base class has already
        # rejected values outside 1..10, so anything that is not sign/verify is refused here.
        if self._key_ops:
            if set(self._key_ops) & {3, 4, 5, 6, 7, 8, 9, 10}:
                raise ValueError("Unknown or not permissible key_ops(4) for AKP.")
            if -2 not in params and self._key_ops != [COSE_KEY_OPERATION_VALUES["verify"]]:
                raise ValueError("Invalid key_ops for public key.")
        else:
            self._key_ops = [1, 2] if -2 in params else [2]

        if not isinstance(params[-1], bytes):
            raise ValueError("pub(-1) should be bytes(bstr).")
        if len(params[-1]) != _MLDSA_PUB_LEN[self._alg]:
            raise ValueError(f"Invalid length of pub(-1) for alg {self._alg}.")
        self._pub = params[-1]

        priv_cls, pub_cls = {alg: (priv, pub) for alg, priv, pub in _mldsa_param_sets()}[self._alg]

        if -2 not in params:
            try:
                self._public_key = pub_cls.from_public_bytes(self._pub)
            except cryptography.exceptions.UnsupportedAlgorithm as err:
                raise NotImplementedError(_MLDSA_UNSUPPORTED) from err
            except ValueError as err:
                raise ValueError("Invalid key parameter.") from err
            self._verify_key = self._public_key
            self._key = self._public_key
            return

        if not isinstance(params[-2], bytes):
            raise ValueError("priv(-2) should be bytes(bstr).")
        if len(params[-2]) != _MLDSA_SEED_LEN:
            raise ValueError("Invalid length of priv(-2).")
        self._priv = params[-2]
        try:
            self._private_key = priv_cls.from_seed_bytes(self._priv)
            # Derive the public key once; verify() reuses it instead of re-deriving per call.
            self._verify_key = self._private_key.public_key()
            derived_pub = self._verify_key.public_bytes_raw()
        except cryptography.exceptions.UnsupportedAlgorithm as err:
            raise NotImplementedError(_MLDSA_UNSUPPORTED) from err
        except ValueError as err:
            raise ValueError("Invalid key parameter.") from err

        if self._pub != derived_pub:
            raise ValueError("pub(-1) does not match priv(-2).")
        self._key = self._private_key

    @staticmethod
    def is_mldsa_key(k: Any) -> bool:
        if not _HAS_MLDSA:
            return False
        return any(isinstance(k, (priv, pub)) for _, priv, pub in _mldsa_param_sets())

    @staticmethod
    def to_cose_key(k: Any) -> dict[int, Any]:
        for alg, priv_cls, pub_cls in _mldsa_param_sets():
            if isinstance(k, pub_cls):
                return {1: COSE_KEY_TYPES["AKP"], 3: alg, -1: k.public_bytes_raw()}
            if isinstance(k, priv_cls):
                return {
                    1: COSE_KEY_TYPES["AKP"],
                    3: alg,
                    -1: k.public_key().public_bytes_raw(),
                    -2: k.private_bytes_raw(),
                }
        raise ValueError("Unsupported or unknown key for AKP.")

    @property
    def key(self) -> Any:
        return self._key

    @property
    def pub(self) -> bytes | None:
        return self._pub

    @property
    def priv(self) -> bytes | None:
        return self._priv

    def to_dict(self) -> dict[int, Any]:
        res = super().to_dict()
        if self._pub is not None:
            res[-1] = self._pub
        if self._priv is not None:
            res[-2] = self._priv
        return res

    def sign(self, msg: bytes) -> bytes:
        if self._public_key:
            raise ValueError("Public key cannot be used for signing.")
        try:
            return self._private_key.sign(msg)
        except Exception as err:
            raise EncodeError("Failed to sign.") from err

    def verify(self, msg: bytes, sig: bytes):
        try:
            self._verify_key.verify(sig, msg)
        except (cryptography.exceptions.InvalidSignature, ValueError) as err:
            raise VerifyError("Failed to verify.") from err
