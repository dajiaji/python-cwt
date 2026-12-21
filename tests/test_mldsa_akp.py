"""Tests for AKP (kty=7) and ML-DSA-44/65/87 (RFC 9964)."""

import json
import os
from typing import Any

import cbor2
import pytest
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

import cwt.algs.akp as akp
import cwt.cose_key as cose_key_module
from cwt import (
    COSE,
    CWT,
    Claims,
    COSEKey,
    EncodeError,
    Signer,
    VerifyError,
    decode,
    encode_and_sign,
)
from cwt.algs.akp import AKPKey
from cwt.enums import COSEAlgs, COSEHeaders, COSEKeyOps, COSEKeyParams, COSEKeyTypes

# The mldsa module first appeared in cryptography 47.0.0, and ML-DSA only works when the backend
# supports it (cryptography >= 48.0.0 with OpenSSL 3.5+, or builds using AWS-LC / BoringSSL).
# Skip this module instead of failing at collection on older or unsupported installations.
mldsa = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")
try:
    mldsa.MLDSA44PrivateKey.generate()
except UnsupportedAlgorithm:
    pytest.skip("The installed cryptography backend does not support ML-DSA.", allow_module_level=True)

_VECTORS_PATH = os.path.join(
    os.path.dirname(os.path.realpath(__file__)),
    "vectors",
    "rfc9964_mldsa.json",
)

with open(_VECTORS_PATH, encoding="utf-8") as _fh:
    _RFC9964_VECTORS: dict[str, list[dict[str, Any]]] = json.load(_fh)

# ML-DSA-44 key from RFC 9964 Appendix A.2, used by the parameter validation tests.
_PUB44 = bytes.fromhex(_RFC9964_VECTORS["cose"][0]["raw_public_key"])
_SEED44 = bytes.fromhex(_RFC9964_VECTORS["cose"][0]["priv"])

_NOT_SUPPORTED = r"ML-DSA requires cryptography >= 48\.0\.0"


def _failing_param_sets(exc: Exception) -> Any:
    """Build a stand-in for akp._mldsa_param_sets whose key classes raise ``exc``.

    This reproduces a cryptography build that ships the mldsa module but whose backend cannot
    load ML-DSA keys (for example cryptography 47.0.0 linked against OpenSSL < 3.5).
    """

    class _FailingKeyClass:
        @staticmethod
        def from_public_bytes(data: bytes) -> Any:
            raise exc

        @staticmethod
        def from_seed_bytes(data: bytes) -> Any:
            raise exc

    def _param_sets() -> list[tuple[int, Any, Any]]:
        return [(alg, _FailingKeyClass, _FailingKeyClass) for alg in (-48, -49, -50)]

    return _param_sets


class TestMLDSAAKP:
    """Tests covering RFC 9964 Appendix A.1/A.2 vectors, COSE, CWT, and validation."""

    @pytest.mark.parametrize("vec_idx, expected_alg", [(0, -48), (1, -49), (2, -50)])
    def test_rfc9964_cose_vectors(self, vec_idx: int, expected_alg: int) -> None:
        vec = _RFC9964_VECTORS["cose"][vec_idx]
        key_bytes = bytes.fromhex(vec["key"])
        sign1_bytes = bytes.fromhex(vec["sign1"])

        priv_key = COSEKey.from_bytes(key_bytes)
        assert isinstance(priv_key, AKPKey)
        assert priv_key.kty == COSEKeyTypes.AKP
        assert priv_key.alg == expected_alg
        assert COSEKeyOps.SIGN in priv_key.key_ops
        assert COSEKeyOps.VERIFY in priv_key.key_ops
        assert priv_key.pub == bytes.fromhex(vec["raw_public_key"])
        assert priv_key.priv == bytes.fromhex(vec["priv"])

        as_dict = priv_key.to_dict()
        assert as_dict[COSEKeyParams.KTY] == 7
        assert as_dict[COSEKeyParams.ALG] == expected_alg
        assert as_dict[COSEKeyParams.AKP_PUB] == priv_key.pub
        assert as_dict[COSEKeyParams.AKP_PRIV] == priv_key.priv

        pub_only = COSEKey.new(
            {
                COSEKeyParams.KTY: COSEKeyTypes.AKP,
                COSEKeyParams.KID: priv_key.kid,
                COSEKeyParams.ALG: expected_alg,
                COSEKeyParams.AKP_PUB: priv_key.pub,
            }
        )
        assert isinstance(pub_only, AKPKey)
        assert pub_only.key_ops == [COSEKeyOps.VERIFY]
        assert pub_only.priv is None
        assert COSEKeyParams.AKP_PRIV not in pub_only.to_dict()

        ctx = COSE.new(alg_auto_inclusion=True)
        # Verify the normative RFC 9964 Appendix A.2 COSE_Sign1 message with both keys.
        assert ctx.decode(sign1_bytes, priv_key) == b"hello post quantum signatures"
        assert ctx.decode(sign1_bytes, pub_only) == b"hello post quantum signatures"

        # Verify raw ToBeSigned + raw signature from Appendix A.2 directly via AKPKey.
        pub_only.verify(bytes.fromhex(vec["raw_to_be_signed"]), bytes.fromhex(vec["raw_signature"]))
        priv_key.verify(bytes.fromhex(vec["raw_to_be_signed"]), bytes.fromhex(vec["raw_signature"]))

        # Produce a fresh COSE_Sign1 message and verify with the public-only key.
        fresh_tag = ctx.encode_and_sign(
            b"hello post quantum signatures",
            priv_key,
            out="cbor2/CBORTag",
        )
        assert isinstance(fresh_tag, cbor2.CBORTag)
        assert fresh_tag.tag == 18
        assert ctx.decode(cbor2.dumps(fresh_tag), pub_only) == b"hello post quantum signatures"

    @pytest.mark.parametrize(
        "vec_idx, expected_alg",
        [(0, COSEAlgs.ML_DSA_44), (1, COSEAlgs.ML_DSA_65), (2, COSEAlgs.ML_DSA_87)],
    )
    def test_rfc9964_jwk_interop(self, vec_idx: int, expected_alg: COSEAlgs) -> None:
        vec = _RFC9964_VECTORS["jose"][vec_idx]
        jwk = vec["jwk"]

        full_key = COSEKey.from_jwk(jwk)
        assert isinstance(full_key, AKPKey)
        assert full_key.kty == COSEKeyTypes.AKP
        assert full_key.alg == expected_alg
        assert full_key.pub == bytes.fromhex(vec["raw_public_key"])

        # Public-only JWK (strip priv)
        pub_jwk = {k: v for k, v in jwk.items() if k != "priv"}
        pub_jwk["use"] = "sig"
        pub_key = COSEKey.from_jwk(pub_jwk)
        assert isinstance(pub_key, AKPKey)
        assert pub_key.key_ops == [COSEKeyOps.VERIFY]

        pub_key.verify(bytes.fromhex(vec["raw_to_be_signed"]), bytes.fromhex(vec["raw_signature"]))

        # Check Signer.from_jwk + multi-signer COSE_Sign (tag 98)
        signer = Signer.from_jwk(jwk)
        ctx = COSE.new()
        cose_sign = ctx.encode_and_sign(b"multi-signer payload", signers=[signer], out="cbor2/CBORTag")
        assert isinstance(cose_sign, cbor2.CBORTag)
        assert cose_sign.tag == 98
        assert ctx.decode(cbor2.dumps(cose_sign), pub_key) == b"multi-signer payload"

    @pytest.mark.parametrize(
        "update, msg",
        [
            ({"pub": 123}, "pub should be str."),
            ({"priv": 123}, "priv should be str."),
            ({"pub": None}, "pub should be str."),
        ],
    )
    def test_from_jwk_with_invalid_akp_params(self, update: dict[str, Any], msg: str) -> None:
        jwk = {**_RFC9964_VECTORS["jose"][0]["jwk"], **update}
        with pytest.raises(ValueError) as err:
            COSEKey.from_jwk(jwk)
            pytest.fail("COSEKey.from_jwk should fail.")
        assert msg in str(err.value)

    def test_from_jwk_without_pub(self) -> None:
        jwk = {k: v for k, v in _RFC9964_VECTORS["jose"][0]["jwk"].items() if k != "pub"}
        with pytest.raises(ValueError) as err:
            COSEKey.from_jwk(jwk)
            pytest.fail("COSEKey.from_jwk should fail.")
        assert "pub(-1) not found." in str(err.value)

    @pytest.mark.parametrize(
        "alg_enum, alg_name, priv_cls_name",
        [
            (COSEAlgs.ML_DSA_44, "ML-DSA-44", "MLDSA44PrivateKey"),
            (COSEAlgs.ML_DSA_65, "ML-DSA-65", "MLDSA65PrivateKey"),
            (COSEAlgs.ML_DSA_87, "ML-DSA-87", "MLDSA87PrivateKey"),
        ],
    )
    def test_cwt_and_pem_roundtrips(self, alg_enum: COSEAlgs, alg_name: str, priv_cls_name: str) -> None:
        raw_priv = getattr(mldsa, priv_cls_name).generate()
        pem_priv = raw_priv.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
        pem_pub = raw_priv.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)

        cose_priv = COSEKey.from_pem(pem_priv, alg=alg_name, kid=b"pem-kid")
        cose_pub = COSEKey.from_pem(pem_pub, kid=b"pem-kid")
        assert isinstance(cose_priv, AKPKey)
        assert isinstance(cose_pub, AKPKey)
        assert cose_priv.alg == alg_enum
        assert cose_pub.alg == alg_enum
        assert cose_pub.pub == cose_priv.pub

        # An integer alg hint is accepted as well as a name.
        cose_priv_int = COSEKey.from_pem(pem_priv, alg=int(alg_enum))
        assert cose_priv_int.alg == alg_enum

        # A COSE_Key carrying both pub(-1) and priv(-2) can be built directly.
        full = COSEKey.new(
            {
                COSEKeyParams.KTY: COSEKeyTypes.AKP,
                COSEKeyParams.KID: b"pem-kid",
                COSEKeyParams.ALG: alg_enum,
                COSEKeyParams.AKP_PUB: cose_priv.pub,
                COSEKeyParams.AKP_PRIV: cose_priv.priv,
            }
        )
        assert isinstance(full, AKPKey)
        assert full.key_ops == [COSEKeyOps.SIGN, COSEKeyOps.VERIFY]
        assert isinstance(full.key, getattr(mldsa, priv_cls_name))
        assert isinstance(cose_pub.key, getattr(mldsa, priv_cls_name.replace("Private", "Public")))

        # RFC 9964 Section 3: pub(-1) is REQUIRED, so a seed-only private key is rejected.
        with pytest.raises(ValueError, match=r"pub\(-1\) not found\."):
            COSEKey.new(
                {
                    COSEKeyParams.KTY: COSEKeyTypes.AKP,
                    COSEKeyParams.KID: b"pem-kid",
                    COSEKeyParams.ALG: alg_enum,
                    COSEKeyParams.AKP_PRIV: cose_priv.priv,
                }
            )

        claims = Claims.from_json({"iss": "https://issuer.example", "sub": "user-1"})
        token = encode_and_sign(claims, cose_priv)
        decoded = decode(token, cose_pub)
        assert isinstance(decoded, dict)
        assert decoded[1] == "https://issuer.example"
        assert decoded[2] == "user-1"

        cwt_ctx = CWT.new()
        assert cwt_ctx.decode(cwt_ctx.encode_and_sign(claims, full), cose_pub)[1] == "https://issuer.example"

    @pytest.mark.parametrize(
        "alg, msg",
        [
            ("ML-DSA-65", "Provided alg(-49) does not match key algorithm(-48)."),
            (-49, "Provided alg(-49) does not match key algorithm(-48)."),
            ("ES256", "Unsupported or unknown alg for AKP: ES256."),
            ("unknown", "Unsupported or unknown alg for AKP: unknown."),
            (-7, "Unsupported or unknown alg for AKP: -7."),
        ],
    )
    def test_from_pem_with_invalid_alg(self, alg: int | str, msg: str) -> None:
        raw44 = mldsa.MLDSA44PrivateKey.generate()
        pem44 = raw44.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        with pytest.raises(ValueError) as err:
            COSEKey.from_pem(pem44, alg=alg)
            pytest.fail("COSEKey.from_pem should fail.")
        assert msg in str(err.value)

    @pytest.mark.parametrize("encoding", ["private", "public"])
    def test_from_pem_with_unsupported_backend(self, monkeypatch: pytest.MonkeyPatch, encoding: str) -> None:
        # cryptography 47.0.0 ships the mldsa module, but its PEM loaders raise
        # UnsupportedAlgorithm("Unknown key type: ...") for ML-DSA keys.
        raw44 = mldsa.MLDSA44PrivateKey.generate()
        if encoding == "private":
            pem = raw44.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
            loader = "load_pem_private_key"
        else:
            pem = raw44.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
            loader = "load_pem_public_key"
        unsupported = UnsupportedAlgorithm("Unknown key type: 2.16.840.1.101.3.4.3.17")

        def _raise_unsupported(*args: Any, **kwargs: Any) -> Any:
            raise unsupported

        monkeypatch.setattr(cose_key_module, loader, _raise_unsupported)
        with pytest.raises(NotImplementedError, match="The installed cryptography cannot load this key") as err:
            COSEKey.from_pem(pem)
        assert err.value.__cause__ is unsupported

    def test_tamper_and_wrong_key_fail_closed(self) -> None:
        vec0 = _RFC9964_VECTORS["cose"][0]
        vec1 = _RFC9964_VECTORS["cose"][1]
        k0 = COSEKey.from_bytes(bytes.fromhex(vec0["key"]))
        k1 = COSEKey.from_bytes(bytes.fromhex(vec1["key"]))
        assert isinstance(k0, AKPKey)
        assert isinstance(k1, AKPKey)
        pub0 = COSEKey.new(
            {
                COSEKeyParams.KTY: COSEKeyTypes.AKP,
                COSEKeyParams.KID: k0.kid,
                COSEKeyParams.ALG: COSEAlgs.ML_DSA_44,
                COSEKeyParams.AKP_PUB: k0.pub,
            }
        )
        ctx = COSE.new(alg_auto_inclusion=True)
        signed = ctx.encode_and_sign(b"transfer 100", k0, protected={"alg": "ML-DSA-44"})
        assert isinstance(signed, bytes)

        # Tampered signature fails closed with VerifyError
        parsed = cbor2.loads(signed)
        tampered_sig = bytearray(parsed.value[3])
        tampered_sig[10] ^= 0xFF
        tampered_tag = cbor2.CBORTag(parsed.tag, [parsed.value[0], parsed.value[1], parsed.value[2], bytes(tampered_sig)])
        with pytest.raises(VerifyError):
            ctx.decode(cbor2.dumps(tampered_tag), pub0)

        # Tampered payload fails closed with VerifyError
        parsed_pay = cbor2.loads(signed)
        tampered_pay_tag = cbor2.CBORTag(
            parsed_pay.tag,
            [parsed_pay.value[0], parsed_pay.value[1], b"transfer 900", parsed_pay.value[3]],
        )
        with pytest.raises(VerifyError):
            ctx.decode(cbor2.dumps(tampered_pay_tag), pub0)

        # Wrong key cannot verify
        k1_no_kid = COSEKey.new(
            {
                COSEKeyParams.KTY: COSEKeyTypes.AKP,
                COSEKeyParams.ALG: k1.alg,
                COSEKeyParams.AKP_PUB: k1.pub,
            }
        )
        with pytest.raises(VerifyError):
            ctx.decode(signed, k1_no_kid)

        # A private key rejects a bad signature through the cached public key as well.
        with pytest.raises(VerifyError, match="Failed to verify."):
            k0.verify(b"transfer 100", b"\x00" * 2420)

        # Public key cannot sign
        with pytest.raises(ValueError, match="Public key cannot be used for signing"):
            pub0.sign(b"cannot sign")

        # COSE_Headers integer alg label works too
        s_int = ctx.encode_and_sign(b"int hdr", k0, protected={COSEHeaders.ALG: COSEAlgs.ML_DSA_44})
        assert ctx.decode(s_int, pub0) == b"int hdr"

    @pytest.mark.parametrize(
        "invalid, msg",
        [
            ({1: 7}, "alg(3) not found."),
            ({1: 7, -1: _PUB44}, "alg(3) not found."),
            ({1: 1, 3: -48, -1: _PUB44}, "kty(1) should be AKP(7)."),
            ({1: 7, 3: -999, -1: _PUB44}, "Unsupported or unknown alg used with AKP: -999."),
            ({1: 7, 3: -7, -1: _PUB44}, "Unsupported or unknown alg used with AKP: -7."),
            ({1: 7, 3: -48}, "pub(-1) not found."),
            ({1: 7, 3: -48, -2: _SEED44}, "pub(-1) not found."),
            ({1: 7, 3: -48, -1: "not-bytes"}, "pub(-1) should be bytes(bstr)."),
            ({1: 7, 3: -48, -1: b"short"}, "Invalid length of pub(-1) for alg -48."),
            ({1: 7, 3: -49, -1: _PUB44}, "Invalid length of pub(-1) for alg -49."),
            ({1: 7, 3: -50, -1: _PUB44}, "Invalid length of pub(-1) for alg -50."),
            ({1: 7, 3: -48, -1: _PUB44, -2: "not-bytes"}, "priv(-2) should be bytes(bstr)."),
            ({1: 7, 3: -48, -1: _PUB44, -2: b"short"}, "Invalid length of priv(-2)."),
            ({1: 7, 3: -48, -1: _PUB44, -2: b"\x01" * 32}, "pub(-1) does not match priv(-2)."),
            ({1: 7, 3: -48, -1: _PUB44, 4: 2}, "key_ops(4) should be list."),
            ({1: 7, 3: -48, -1: _PUB44, 4: [0]}, "key_ops(4) includes invalid value: 0."),
            ({1: 7, 3: -48, -1: _PUB44, 4: [1]}, "Invalid key_ops for public key."),
            ({1: 7, 3: -48, -1: _PUB44, 4: [1, 2]}, "Invalid key_ops for public key."),
        ],
    )
    def test_akp_key_constructor_with_invalid_args(self, invalid: dict[int, Any], msg: str) -> None:
        with pytest.raises(ValueError) as err:
            AKPKey(invalid)
            pytest.fail("AKPKey should fail.")
        assert msg in str(err.value)

    @pytest.mark.parametrize("with_priv", [False, True])
    @pytest.mark.parametrize(
        "key_op",
        [
            COSEKeyOps.ENCRYPT,
            COSEKeyOps.DECRYPT,
            COSEKeyOps.WRAP_KEY,
            COSEKeyOps.UNWRAP_KEY,
            COSEKeyOps.DERIVE_KEY,
            COSEKeyOps.DERIVE_BITS,
            COSEKeyOps.MAC_CREATE,
            COSEKeyOps.MAC_VERIFY,
        ],
    )
    def test_akp_key_constructor_with_each_impermissible_key_op(self, key_op: COSEKeyOps, with_priv: bool) -> None:
        params: dict[int, Any] = {
            COSEKeyParams.KTY: COSEKeyTypes.AKP,
            COSEKeyParams.ALG: COSEAlgs.ML_DSA_44,
            COSEKeyParams.AKP_PUB: _PUB44,
            COSEKeyParams.KEY_OPS: [key_op],
        }
        if with_priv:
            params[COSEKeyParams.AKP_PRIV] = _SEED44
        with pytest.raises(ValueError) as err:
            AKPKey(params)
            pytest.fail("AKPKey should fail.")
        assert "Unknown or not permissible key_ops(4) for AKP." in str(err.value)

    @pytest.mark.parametrize(
        "with_priv, key_ops, expected",
        [
            (False, None, [COSEKeyOps.VERIFY]),
            (False, [], [COSEKeyOps.VERIFY]),
            (False, [COSEKeyOps.VERIFY], [COSEKeyOps.VERIFY]),
            (True, None, [COSEKeyOps.SIGN, COSEKeyOps.VERIFY]),
            (True, [], [COSEKeyOps.SIGN, COSEKeyOps.VERIFY]),
            (True, [COSEKeyOps.SIGN], [COSEKeyOps.SIGN]),
            (True, [COSEKeyOps.VERIFY], [COSEKeyOps.VERIFY]),
            (True, [COSEKeyOps.SIGN, COSEKeyOps.VERIFY], [COSEKeyOps.SIGN, COSEKeyOps.VERIFY]),
        ],
    )
    def test_akp_key_constructor_with_permissible_key_ops(
        self, with_priv: bool, key_ops: list[int] | None, expected: list[int]
    ) -> None:
        params: dict[int, Any] = {
            COSEKeyParams.KTY: COSEKeyTypes.AKP,
            COSEKeyParams.ALG: COSEAlgs.ML_DSA_44,
            COSEKeyParams.AKP_PUB: _PUB44,
        }
        if with_priv:
            params[COSEKeyParams.AKP_PRIV] = _SEED44
        if key_ops is not None:
            params[COSEKeyParams.KEY_OPS] = key_ops
        assert AKPKey(params).key_ops == expected

    def test_akp_key_constructor_with_alg_name(self) -> None:
        k = AKPKey({1: 7, 3: "ML-DSA-44", -1: _PUB44})
        assert k.alg == COSEAlgs.ML_DSA_44

    def test_to_cose_key_with_non_mldsa_key(self) -> None:
        assert AKPKey.is_mldsa_key(object()) is False
        with pytest.raises(ValueError, match="Unsupported or unknown key for AKP."):
            AKPKey.to_cose_key(object())

    def test_sign_failure_raises_encode_error(self, monkeypatch: pytest.MonkeyPatch) -> None:
        k = AKPKey({1: 7, 3: -48, -1: _PUB44, -2: _SEED44})

        class _BrokenSigner:
            def sign(self, msg: bytes) -> bytes:
                raise RuntimeError("backend failure")

        monkeypatch.setattr(k, "_private_key", _BrokenSigner())
        with pytest.raises(EncodeError, match="Failed to sign."):
            k.sign(b"payload")

    def test_mldsa_module_unavailable(self, monkeypatch: pytest.MonkeyPatch) -> None:
        raw = mldsa.MLDSA44PrivateKey.generate()
        monkeypatch.setattr(akp, "_HAS_MLDSA", False)
        with pytest.raises(NotImplementedError, match=_NOT_SUPPORTED):
            COSEKey.new({1: 7, 3: -48, -1: _PUB44})
        with pytest.raises(NotImplementedError, match=_NOT_SUPPORTED):
            COSEKey.from_jwk(_RFC9964_VECTORS["jose"][0]["jwk"])
        assert AKPKey.is_mldsa_key(raw) is False
        with pytest.raises(NotImplementedError, match=_NOT_SUPPORTED):
            AKPKey.to_cose_key(raw)

    @pytest.mark.parametrize("with_priv", [False, True])
    def test_unsupported_backend_raises_not_implemented(self, monkeypatch: pytest.MonkeyPatch, with_priv: bool) -> None:
        unsupported = UnsupportedAlgorithm("ML-DSA-44 is not supported by this backend.")
        monkeypatch.setattr(akp, "_mldsa_param_sets", _failing_param_sets(unsupported))
        params: dict[int, Any] = {1: 7, 3: -48, -1: _PUB44}
        if with_priv:
            params[-2] = _SEED44
        with pytest.raises(NotImplementedError, match=_NOT_SUPPORTED) as err:
            COSEKey.new(params)
        assert err.value.__cause__ is unsupported

    @pytest.mark.parametrize("with_priv", [False, True])
    def test_backend_value_error_raises_invalid_key_parameter(self, monkeypatch: pytest.MonkeyPatch, with_priv: bool) -> None:
        monkeypatch.setattr(akp, "_mldsa_param_sets", _failing_param_sets(ValueError("rejected by backend")))
        params: dict[int, Any] = {1: 7, 3: -48, -1: _PUB44}
        if with_priv:
            params[-2] = _SEED44
        with pytest.raises(ValueError, match="Invalid key parameter."):
            COSEKey.new(params)
