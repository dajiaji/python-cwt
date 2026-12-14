import json
import warnings
from typing import Any, Self

from .const import CWT_CLAIM_NAMES, CWT_DEPRECATED_CLAIM_NAMES
from .cose_key import COSEKey


def _warn_deprecated_claim_name(name: str) -> None:
    warnings.warn(
        f'The claim name "{name}" is deprecated and will be removed in a future major version. '
        f'Use "{CWT_DEPRECATED_CLAIM_NAMES[name]}" instead.',
        DeprecationWarning,
        stacklevel=3,
    )


class Claims:
    """
    A class for handling CWT Claims like JWT claims.
    """

    def __init__(
        self,
        claims: dict[int, Any],
        claim_names: dict[str, int] = CWT_CLAIM_NAMES,
    ):
        if -260 in claims and not isinstance(claims[-260], dict):
            raise ValueError("hcert(-260) should be map.")
        if -259 in claims and not isinstance(claims[-259], bytes):
            raise ValueError("EUPHNonce(-259) should be bstr.")
        if -258 in claims and not isinstance(claims[-258], bytes):
            raise ValueError("EATMAROEPrefix(-258) should be bstr.")
        if -257 in claims and not isinstance(claims[-257], list):
            raise ValueError("EAT-FDO(-257) should be array.")
        if 1 in claims and not isinstance(claims[1], str):
            raise ValueError("iss(1) should be str.")
        if 2 in claims and not isinstance(claims[2], str):
            raise ValueError("sub(2) should be str.")
        if 3 in claims:
            if not isinstance(claims[3], str) and not isinstance(claims[3], list):
                raise ValueError("aud(3) should be str or list[str].")
            if isinstance(claims[3], list):
                for c in claims[3]:
                    if not isinstance(c, str):
                        raise ValueError("aud(3) should be str or list[str].")
        if 4 in claims and not (isinstance(claims[4], int) or isinstance(claims[4], float)):
            raise ValueError("exp(4) should be int or float.")
        if 5 in claims and not (isinstance(claims[5], int) or isinstance(claims[5], float)):
            raise ValueError("nbf(5) should be int or float.")
        if 6 in claims and not (isinstance(claims[6], int) or isinstance(claims[6], float)):
            raise ValueError("iat(6) should be int or float.")
        if 7 in claims and not isinstance(claims[7], bytes):
            raise ValueError("cti(7) should be bytes.")
        if 8 in claims:
            if not isinstance(claims[8], dict):
                raise ValueError("cnf(8) should be dict.")
            if 1 in claims[8]:
                if not isinstance(claims[8][1], dict):
                    raise ValueError("COSE_Key in cnf(8) should be dict.")
            elif 2 in claims[8]:
                if not isinstance(claims[8][2], list):
                    raise ValueError("Encrypted_COSE_Key in cnf(8) should be list.")
            elif 3 in claims[8]:
                if not isinstance(claims[8][3], bytes):
                    raise ValueError("kid in cnf(8) should be bytes.")
            else:
                raise ValueError("cnf(8) should include COSE_Key, Encrypted_COSE_Key, or kid.")
        self._claims = claims
        self._claim_names = claim_names
        return

    @classmethod
    def new(cls, claims: dict[int, Any], private_claim_names: dict[str, int] = {}) -> Self:
        """
        Creates a Claims object from a CBOR-like(dict[int, Any]) claim object.

        Args:
            claims (dict[str, Any]): A CBOR-like(dict[int, Any]) claim object.
            private_claim_names (dict[str, int]): A set of private claim definitions which
                consist of a readable claim name(str) and a claim key(int).
                The claim key should be less than -65536 but you  can use the
                numbers other than pre-registered numbers listed in
                `IANA Registry <https://www.iana.org/assignments/cose/cose.xhtml>`_.

        Returns:
            Claims: A CWT claims object.

        Raises:
            ValueError: Invalid arguments.
        """
        for v in private_claim_names.values():
            if v in CWT_CLAIM_NAMES.values():
                raise ValueError(
                    "The claim key should be other than the values listed in https://python-cwt.readthedocs.io/en/stable/claims.html."
                )
        claim_names = dict(CWT_CLAIM_NAMES, **private_claim_names)
        return cls(claims, claim_names)

    @classmethod
    def from_json(
        cls,
        claims: str | bytes | dict[str, Any],
        private_claim_names: dict[str, int] = {},
    ) -> Self:
        """
        Converts a JWT claims object into a CWT claims object which has numeric
        keys. If a key string in JSON data cannot be mapped to a numeric key,
        it will be skipped.

        Args:
            claims (str | bytes | dict[str, Any]): A JWT claims object
                to be converted.
            private_claim_names (dict[str, int]): A set of private claim definitions which
                consist of a readable claim name(str) and a claim key(int).
                The claim key should be less than -65536 but you  can use the
                numbers other than pre-registered numbers listed in
                `IANA Registry <https://www.iana.org/assignments/cose/cose.xhtml>`_.

        Returns:
            Claims: A CWT claims object.

        Raises:
            ValueError: Invalid arguments.
        """
        json_claims: dict[str, Any] = {}
        if isinstance(claims, str) or isinstance(claims, bytes):
            json_claims = json.loads(claims)
        else:
            json_claims = claims

        for k in json_claims:
            if not isinstance(k, int):
                break
            raise ValueError("It is already CBOR-like format.")

        # Convert JSON to CBOR (Convert the type of key from str to int).
        cbor_claims: dict[int, Any] = {}
        for k, v in json_claims.items():
            if k in CWT_DEPRECATED_CLAIM_NAMES:
                if k in private_claim_names:
                    # A private claim definition takes precedence over a deprecated alias.
                    cbor_claims[private_claim_names[k]] = v
                    continue
                if CWT_DEPRECATED_CLAIM_NAMES[k] in json_claims:
                    raise ValueError(
                        f'"{k}" is a deprecated alias of "{CWT_DEPRECATED_CLAIM_NAMES[k]}" and they should not be used together.'
                    )
                _warn_deprecated_claim_name(k)
            if k not in CWT_CLAIM_NAMES:
                if k in private_claim_names:
                    cbor_claims[private_claim_names[k]] = v
            elif k == "cnf":
                if not isinstance(v, dict):
                    raise ValueError("cnf value should be dict.")
                if "jwk" in v:
                    key = COSEKey.from_jwk(v["jwk"])
                    cbor_claims[CWT_CLAIM_NAMES[k]] = {1: key.to_dict()}
                elif "eck" in v:
                    cbor_claims[CWT_CLAIM_NAMES[k]] = {2: v["eck"]}
                elif "kid" in v:
                    cbor_claims[CWT_CLAIM_NAMES[k]] = {3: v["kid"].encode("utf-8")}
                else:
                    raise ValueError("Supported cnf value not found.")
            else:
                cbor_claims[CWT_CLAIM_NAMES[k]] = v

        # Convert test string should be bstr into bstr.
        # -259: EUPHNonce
        # -258: EATMAROEPrefix
        #    7: cti
        for i in [-259, -258, 7]:
            if i in cbor_claims and isinstance(cbor_claims[i], str):
                cbor_claims[i] = cbor_claims[i].encode("utf-8")
        return cls.new(cbor_claims, private_claim_names)

    @classmethod
    def validate(cls, claims: dict[int, Any]):
        """
        Validates a CWT claims object.

        Args:
            claims (dict[int, Any]): A CWT claims object to be validated.

        Raises:
            ValueError: Failed to verify.
        """
        cls(claims)
        return

    @property
    def iss(self) -> str | None:
        return self._claims.get(1, None)

    @property
    def sub(self) -> str | None:
        return self._claims.get(2, None)

    @property
    def aud(self) -> str | None:
        return self._claims.get(3, None)

    @property
    def exp(self) -> int | None:
        return self._claims.get(4, None)

    @property
    def nbf(self) -> int | None:
        return self._claims.get(5, None)

    @property
    def iat(self) -> int | None:
        return self._claims.get(6, None)

    @property
    def cti(self) -> str | None:
        if 7 not in self._claims:
            return None
        return self._claims[7].decode("utf-8")

    @property
    def hcert(self) -> dict | None:
        return self._claims.get(-260, None)

    @property
    def cnf(self) -> dict[int, Any] | list[Any] | str | None:
        if 8 not in self._claims:
            return None
        if 1 in self._claims[8]:
            key: dict[int, Any] = self._claims[8][1]
            return key
        if 2 in self._claims[8]:
            eck: list[Any] = self._claims[8][2]
            return eck
        kid: bytes = self._claims[8][3]
        return kid.decode("utf-8")

    def get(self, key: str | int) -> Any:
        """
        Gets a claim value with a claim key.

        Args:
            key (str | int): A claim key.
        Returns:
            Any: The value of the claim.
        """
        int_key = 0
        if isinstance(key, str):
            int_key = self._claim_names.get(key, 0)
            if key in CWT_DEPRECATED_CLAIM_NAMES and int_key == CWT_CLAIM_NAMES[key]:
                _warn_deprecated_claim_name(key)
        else:
            int_key = key
        return self._claims.get(int_key, None) if int_key != 0 else None

    def to_dict(self) -> dict[int, Any]:
        """
        Returns a raw claim object.

        Returns:
            Any: The value of the raw claim.
        """
        return self._claims
