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
except ImportError:  # pragma: no cover - requires cryptography >= 49.0.0
    _HAS_MLDSA = False

from ..const import COSE_ALGORITHMS_SIG_AKP, COSE_KEY_OPERATION_VALUES, COSE_KEY_TYPES
from ..exceptions import EncodeError, VerifyError
from .asymmetric import AsymmetricKey

_MLDSA_ALG_SPECS: dict[int, tuple[str, int, int]] = {
    -48: ("ML-DSA-44", 1312, 32),
    -49: ("ML-DSA-65", 1952, 32),
    -50: ("ML-DSA-87", 2592, 32),
}


def _mldsa_classes(alg: int) -> tuple[Any, Any]:
    if not _HAS_MLDSA:
        raise NotImplementedError("ML-DSA requires cryptography >= 49.0.0.")
    if alg == -48:
        return MLDSA44PrivateKey, MLDSA44PublicKey
    if alg == -49:
        return MLDSA65PrivateKey, MLDSA65PublicKey
    if alg == -50:
        return MLDSA87PrivateKey, MLDSA87PublicKey
    raise ValueError(f"Unsupported or unknown alg used with AKP: {alg}.")


class AKPKey(AsymmetricKey):
    """COSE Algorithm Key Pair (``kty = AKP(7)``) for ML-DSA (RFC 9864 / RFC 9964)."""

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

        # Check existence of key material (-1: pub, -2: priv).
        if -1 not in params and -2 not in params:
            raise ValueError("The body of the key not found.")

        # Validate key_ops against RFC 9864 / RFC 9964 signing usage.
        if self._key_ops:
            if set(self._key_ops) & {3, 4, 5, 6, 7, 8, 9, 10}:
                raise ValueError("Unknown or not permissible key_ops(4) for AKP.")
            if -2 in params:
                if not (set(self._key_ops) & {1, 2}):
                    raise ValueError("Invalid key_ops for signing key.")
            else:
                if 2 not in self._key_ops or len(self._key_ops) != 1:
                    raise ValueError("Invalid key_ops for public key.")
        else:
            self._key_ops = [1, 2] if -2 in params else [2]

        _, expected_pub_len, expected_priv_len = _MLDSA_ALG_SPECS[self._alg]
        priv_cls, pub_cls = _mldsa_classes(self._alg)

        if -1 in params:
            if not isinstance(params[-1], bytes):
                raise ValueError("pub(-1) should be bytes(bstr).")
            if len(params[-1]) != expected_pub_len:
                raise ValueError("Invalid key parameter.")
            self._pub = params[-1]

        if -2 not in params:
            if self._pub is None:
                raise ValueError("pub(-1) not found.")
            try:
                self._public_key = pub_cls.from_public_bytes(self._pub)
                self._key = self._public_key
            except ValueError as err:
                raise ValueError("Invalid key parameter.") from err
            return

        if not isinstance(params[-2], bytes):
            raise ValueError("priv(-2) should be bytes(bstr).")
        if len(params[-2]) != expected_priv_len:
            raise ValueError("Invalid key parameter.")
        self._priv = params[-2]
        try:
            self._private_key = priv_cls.from_seed_bytes(self._priv)
            derived_pub = self._private_key.public_key().public_bytes_raw()
        except ValueError as err:
            raise ValueError("Invalid key parameter.") from err

        if self._pub is not None and self._pub != derived_pub:
            raise ValueError("pub(-1) does not match priv(-2).")
        self._pub = derived_pub
        self._key = self._private_key

    @staticmethod
    def is_mldsa_key(k: Any) -> bool:
        if not _HAS_MLDSA:
            return False
        return isinstance(
            k,
            (
                MLDSA44PrivateKey,
                MLDSA44PublicKey,
                MLDSA65PrivateKey,
                MLDSA65PublicKey,
                MLDSA87PrivateKey,
                MLDSA87PublicKey,
            ),
        )

    @staticmethod
    def to_cose_key(k: Any) -> dict[int, Any]:
        if not _HAS_MLDSA:
            raise NotImplementedError("ML-DSA requires cryptography >= 49.0.0.")
        cose_key: dict[int, Any] = {1: COSE_KEY_TYPES["AKP"]}
        if isinstance(k, (MLDSA44PublicKey, MLDSA44PrivateKey)):
            cose_key[3] = COSE_ALGORITHMS_SIG_AKP["ML-DSA-44"]
            if isinstance(k, MLDSA44PublicKey):
                cose_key[-1] = k.public_bytes_raw()
            else:
                cose_key[-1] = k.public_key().public_bytes_raw()
                cose_key[-2] = k.private_bytes_raw()
        elif isinstance(k, (MLDSA65PublicKey, MLDSA65PrivateKey)):
            cose_key[3] = COSE_ALGORITHMS_SIG_AKP["ML-DSA-65"]
            if isinstance(k, MLDSA65PublicKey):
                cose_key[-1] = k.public_bytes_raw()
            else:
                cose_key[-1] = k.public_key().public_bytes_raw()
                cose_key[-2] = k.private_bytes_raw()
        elif isinstance(k, (MLDSA87PublicKey, MLDSA87PrivateKey)):
            cose_key[3] = COSE_ALGORITHMS_SIG_AKP["ML-DSA-87"]
            if isinstance(k, MLDSA87PublicKey):
                cose_key[-1] = k.public_bytes_raw()
            else:
                cose_key[-1] = k.public_key().public_bytes_raw()
                cose_key[-2] = k.private_bytes_raw()
        else:
            raise ValueError("Unsupported or unknown key for AKP.")
        return cose_key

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
            if self._private_key:
                self._private_key.public_key().verify(sig, msg)
            else:
                self._public_key.verify(sig, msg)
        except (cryptography.exceptions.InvalidSignature, ValueError) as err:
            raise VerifyError("Failed to verify.") from err
