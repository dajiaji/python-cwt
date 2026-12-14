"""Tests for AKP (kty=7) and ML-DSA-44/65/87 (RFC 9864 / RFC 9964)."""

import json
import os
from typing import Any

import cbor2
import pytest
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA44PrivateKey,
    MLDSA65PrivateKey,
    MLDSA87PrivateKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

from cwt import (
    COSE,
    CWT,
    Claims,
    COSEKey,
    Signer,
    VerifyError,
    decode,
    encode_and_sign,
)
from cwt.algs.akp import AKPKey
from cwt.enums import COSEAlgs, COSEHeaders, COSEKeyOps, COSEKeyParams, COSEKeyTypes

_VECTORS_PATH = os.path.join(
    os.path.dirname(os.path.realpath(__file__)),
    "vectors",
    "rfc9964_mldsa.json",
)

with open(_VECTORS_PATH, encoding="utf-8") as _fh:
    _RFC9964_VECTORS: dict[str, list[dict[str, Any]]] = json.load(_fh)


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

        ctx = COSE.new(alg_auto_inclusion=True)
        # Verify the normative RFC 9964 Appendix A.2 COSE_Sign1 message with both keys.
        assert ctx.decode(sign1_bytes, priv_key) == b"hello post quantum signatures"
        assert ctx.decode(sign1_bytes, pub_only) == b"hello post quantum signatures"

        # Verify raw ToBeSigned + raw signature from Appendix A.2 directly via AKPKey.
        pub_only.verify(bytes.fromhex(vec["raw_to_be_signed"]), bytes.fromhex(vec["raw_signature"]))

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
        "alg_enum, alg_name, priv_cls",
        [
            (COSEAlgs.ML_DSA_44, "ML-DSA-44", MLDSA44PrivateKey),
            (COSEAlgs.ML_DSA_65, "ML-DSA-65", MLDSA65PrivateKey),
            (COSEAlgs.ML_DSA_87, "ML-DSA-87", MLDSA87PrivateKey),
        ],
    )
    def test_cwt_and_pem_roundtrips(self, alg_enum: COSEAlgs, alg_name: str, priv_cls: Any) -> None:
        raw_priv = priv_cls.generate()
        pem_priv = raw_priv.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
        pem_pub = raw_priv.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)

        cose_priv = COSEKey.from_pem(pem_priv, alg=alg_name, kid=b"pem-kid")
        cose_pub = COSEKey.from_pem(pem_pub, kid=b"pem-kid")
        assert isinstance(cose_priv, AKPKey)
        assert isinstance(cose_pub, AKPKey)
        assert cose_priv.alg == alg_enum
        assert cose_pub.pub == cose_priv.pub

        # Seed-only AKP private key (without explicit -1 pub) should derive pub automatically.
        seed_only = COSEKey.new(
            {
                COSEKeyParams.KTY: COSEKeyTypes.AKP,
                COSEKeyParams.KID: b"pem-kid",
                COSEKeyParams.ALG: alg_enum,
                COSEKeyParams.AKP_PRIV: cose_priv.priv,
            }
        )
        assert isinstance(seed_only, AKPKey)
        assert seed_only.pub == cose_priv.pub

        claims = Claims.from_json({"iss": "https://issuer.example", "sub": "user-1"})
        token = encode_and_sign(claims, cose_priv)
        decoded = decode(token, cose_pub)
        assert isinstance(decoded, dict)
        assert decoded[1] == "https://issuer.example"
        assert decoded[2] == "user-1"

        cwt_ctx = CWT.new()
        assert cwt_ctx.decode(cwt_ctx.encode_and_sign(claims, seed_only), cose_pub)[1] == "https://issuer.example"

    def test_tamper_wrong_key_and_validation_fail_closed(self) -> None:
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

        # Public key cannot sign
        with pytest.raises(ValueError, match="Public key cannot be used for signing"):
            pub0.sign(b"cannot sign")

        # Parameter validation checks
        bad_params: list[dict[int, Any]] = [
            {1: 7},  # missing alg at COSEKey.new / AKPKey
            {1: 1, 3: -48, -1: k0.pub},  # mismatched kty for direct AKPKey call
            {1: 7, -1: k0.pub},  # missing alg
            {1: 7, 3: -999, -1: k0.pub},  # unsupported alg
            {1: 7, 3: -48},  # missing pub and priv
            {1: 7, 3: -48, -1: "not-bytes"},  # pub wrong type
            {1: 7, 3: -48, -1: b"short"},  # pub wrong length
            {1: 7, 3: -48, -1: k0.pub, -2: "not-bytes"},  # priv wrong type
            {1: 7, 3: -48, -1: k0.pub, -2: b"short"},  # priv wrong length
            {1: 7, 3: -48, -1: k0.pub, -2: b"\x01" * 32},  # pub/priv mismatch
            {1: 7, 3: -48, -1: k0.pub, 4: [COSEKeyOps.ENCRYPT]},  # non-sig key_op
            {1: 7, 3: -48, -1: k0.pub, -2: k0.priv, 4: [COSEKeyOps.ENCRYPT]},
            {1: 7, 3: -48, -1: k0.pub, 4: [COSEKeyOps.SIGN]},  # public key cannot sign
        ]
        for bp in bad_params:
            with pytest.raises(ValueError):
                AKPKey(bp)

        # PEM mismatched algorithm hint rejected
        raw44 = MLDSA44PrivateKey.generate()
        pem44 = raw44.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        with pytest.raises(ValueError, match="does not match"):
            COSEKey.from_pem(pem44, alg="ML-DSA-65")

        # COSE_Headers integer alg label works too
        s_int = ctx.encode_and_sign(b"int hdr", k0, protected={COSEHeaders.ALG: COSEAlgs.ML_DSA_44})
        assert ctx.decode(s_int, pub0) == b"int hdr"
