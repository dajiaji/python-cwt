# pylint: disable=R0201, R0904, W0621
# R0201: Method could be a function
# R0904: Too many public methods
# W0621: Redefined outer name

"""
Tests for Claims.
"""
import warnings

import pytest

from cwt import Claims
from cwt.enums import CWTClaims


class TestClaims:
    """
    Tests for Claims.
    """

    def test_claims_constructor(self):
        c = Claims({})
        assert isinstance(c, Claims)

    @pytest.mark.parametrize(
        "invalid, msg",
        [
            (
                {CWTClaims.CNF: "xxx"},
                "cnf(8) should be dict.",
            ),
            (
                {CWTClaims.CNF: {0: {}}},
                "cnf(8) should include COSE_Key, Encrypted_COSE_Key, or kid.",
            ),
            (
                {CWTClaims.CNF: {1: "xxx"}},
                "COSE_Key in cnf(8) should be dict.",
            ),
            (
                {CWTClaims.CNF: {2: "xxx"}},
                "Encrypted_COSE_Key in cnf(8) should be list.",
            ),
            (
                {CWTClaims.CNF: {3: "xxx"}},
                "kid in cnf(8) should be bytes.",
            ),
        ],
    )
    def test_claims_constructor_with_invalid_arg(self, invalid, msg):
        with pytest.raises(ValueError) as err:
            Claims(invalid)
            pytest.fail("Claims should fail.")
        assert msg in str(err.value)

    @pytest.mark.parametrize(
        "json, expected",
        [
            ({"iss": "coap://as.example.com"}, {CWTClaims.ISS: "coap://as.example.com"}),
            ({"sub": "erikw"}, {CWTClaims.SUB: "erikw"}),
            ({"aud": "coap://light.example.com"}, {CWTClaims.AUD: "coap://light.example.com"}),
            ({"exp": 1444064944}, {CWTClaims.EXP: 1444064944}),
            ({"nbf": 1443944944}, {CWTClaims.NBF: 1443944944}),
            ({"iat": 1443944944}, {CWTClaims.IAT: 1443944944}),
            ({"cti": "123"}, {CWTClaims.CTI: b"123"}),
            ({}, {}),
        ],
    )
    def test_claims_from_json(self, json, expected):
        claims = Claims.from_json(json).to_dict()
        for k, v in claims.items():
            assert v == expected[k]
            assert isinstance(v, type(expected[k]))
        assert len(claims) == len(expected)

    @pytest.mark.parametrize(
        "name, claim, key",
        [
            ("Nonce", CWTClaims.NONCE, 10),
            ("ueid", CWTClaims.UEID, 256),
            ("sueids", CWTClaims.SUEIDS, 257),
            ("oemid", CWTClaims.OEMID, 258),
            ("hwmodel", CWTClaims.HW_MODEL, 259),
            ("hwversion", CWTClaims.HW_VERSION, 260),
            ("uptime", CWTClaims.UPTIME, 261),
            ("oemboot", CWTClaims.OEM_BOOT, 262),
            ("dbgstat", CWTClaims.DBG_STAT, 263),
            ("location", CWTClaims.LOCATION, 264),
            ("eat_profile", CWTClaims.EAT_PROFILE, 265),
            ("submods", CWTClaims.SUBMODS, 266),
            ("bootcount", CWTClaims.BOOT_COUNT, 267),
            ("bootseed", CWTClaims.BOOT_SEED, 268),
            ("dloas", CWTClaims.DLOAS, 269),
            ("swname", CWTClaims.SW_NAME, 270),
            ("swversion", CWTClaims.SW_VERSION, 271),
            ("manifests", CWTClaims.MANIFESTS, 272),
            ("measurements", CWTClaims.MEASUREMENTS, 273),
            ("measres", CWTClaims.MEAS_RES, 274),
            ("intuse", CWTClaims.INT_USE, 275),
        ],
    )
    def test_claims_from_json_with_eat_claims(self, name, claim, key):
        assert claim == key
        claims = Claims.from_json({name: "foo"})
        assert claims.to_dict() == {key: "foo"}
        assert claims.get(name) == "foo"

    def test_claims_from_json_with_deprecated_nonce_alias(self):
        with pytest.warns(DeprecationWarning, match='"nonce" is deprecated.*Use "Nonce" instead') as record:
            claims = Claims.from_json({"nonce": "foo"})
        assert len(record) == 1
        assert record[0].filename == __file__
        assert claims.to_dict() == {CWTClaims.NONCE: "foo"}

    def test_claims_get_with_deprecated_nonce_alias(self):
        claims = Claims.new({CWTClaims.NONCE: b"foo"})
        with pytest.warns(DeprecationWarning, match='"nonce" is deprecated.*Use "Nonce" instead') as record:
            assert claims.get("nonce") == b"foo"
        assert len(record) == 1
        assert record[0].filename == __file__

    def test_claims_get_with_private_claim_named_nonce(self):
        claims = Claims.new({-70001: "foo"}, private_claim_names={"nonce": -70001})
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            assert claims.get("nonce") == "foo"

    def test_claims_from_json_with_private_claim_named_nonce(self):
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            claims = Claims.from_json({"nonce": "foo"}, private_claim_names={"nonce": -70001})
            assert claims.to_dict() == {-70001: "foo"}
            assert claims.get("nonce") == "foo"

    def test_claims_from_json_with_nonce_and_private_claim_named_nonce(self):
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            claims = Claims.from_json({"Nonce": "foo", "nonce": "bar"}, private_claim_names={"nonce": -70001})
            assert claims.to_dict() == {CWTClaims.NONCE: "foo", -70001: "bar"}

    @pytest.mark.parametrize(
        "json",
        [
            {"Nonce": "foo", "nonce": "bar"},
            {"nonce": "bar", "Nonce": "foo"},
            {"Nonce": "foo", "nonce": "foo"},
        ],
    )
    def test_claims_from_json_with_both_nonce_and_its_deprecated_alias(self, json):
        with pytest.raises(ValueError) as err:
            Claims.from_json(json)
        assert '"nonce" is a deprecated alias of "Nonce" and they should not be used together.' in str(err.value)

    def test_claims_with_nonce_does_not_warn(self):
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            claims = Claims.from_json({"Nonce": "foo"})
            assert claims.get("Nonce") == "foo"
            assert claims.get(CWTClaims.NONCE) == "foo"

    @pytest.mark.parametrize("name", ["seclevel", "secboot"])
    def test_claims_from_json_with_pre_rfc9711_eat_claim_names(self, name):
        claims = Claims.from_json(
            {
                "iss": "coap://as.example.com",
                name: "foo",
            }
        ).to_dict()
        assert claims == {CWTClaims.ISS: "coap://as.example.com"}

    @pytest.mark.parametrize(
        "json",
        [
            {
                "iss": "coap://as.example.com",
                "sub": "erikw",
                "aud": "coap://light.example.com",
                "cti": "123",
                "exp": 1444064944,
                "nbf": 1443944944,
                "iat": 1443944944,
                "cnf": {
                    "jwk": {
                        "kty": "OKP",
                        "use": "sig",
                        "crv": "Ed25519",
                        "kid": "01",
                        "x": "2E6dX83gqD_D0eAmqnaHe1TC1xuld6iAKXfw2OVATr0",
                        "alg": "EdDSA",
                    },
                },
            },
        ],
    )
    def test_claims_from_json_with_cnf(self, json):
        claims = Claims.from_json(json)
        assert claims.iss == "coap://as.example.com"
        assert claims.sub == "erikw"
        assert claims.aud == "coap://light.example.com"
        assert claims.cti == "123"
        assert claims.exp == 1444064944
        assert claims.nbf == 1443944944
        assert claims.iat == 1443944944
        assert isinstance(claims.cnf, dict)

    def test_claims_from_json_with_empty_object(self):
        claims = Claims.from_json({})
        assert claims.iss is None
        assert claims.sub is None
        assert claims.aud is None
        assert claims.cti is None
        assert claims.exp is None
        assert claims.nbf is None
        assert claims.iat is None
        assert claims.cnf is None

    @pytest.mark.parametrize(
        "invalid, msg",
        [
            (
                {CWTClaims.ISS: "coap://as.example.com"},
                "It is already CBOR-like format.",
            ),
            (
                {"cnf": "xxx"},
                "cnf value should be dict.",
            ),
            (
                {"cnf": {"foo": "bar"}},
                "Supported cnf value not found.",
            ),
        ],
    )
    def test_claims_from_json_with_invalid_arg(self, invalid, msg):
        with pytest.raises(ValueError) as err:
            Claims.from_json(invalid)
            pytest.fail("from_json should fail.")
        assert msg in str(err.value)

    def test_claims_from_json_with_undefined_key(self):
        claims = Claims.from_json(
            {
                "iss": "coap://as.example.com",
                "ext1": "foo",
            },
            {"ext": -70001},
        )
        assert claims.get("ext1") is None

    def test_claims_from_json_with_unknown_key(self):
        claims = Claims.from_json(
            {
                "iss": "coap://as.example.com",
                "unknown": "something",
            }
        ).to_dict()
        assert len(claims) == 1
        assert claims[CWTClaims.ISS] == "coap://as.example.com"

    def test_claims_from_json_with_private_claim_names(self):
        claims = Claims.from_json(
            {
                "iss": "coap://as.example.com",
                "ext": "foo",
            },
            private_claim_names={"ext": -70001},
        ).to_dict()
        assert len(claims) == 2
        assert claims[CWTClaims.ISS] == "coap://as.example.com"
        assert claims[-70001] == "foo"

    def test_claims_from_json_with_well_known_value(self):
        with pytest.raises(ValueError) as err:
            Claims.from_json(
                {
                    "iss": "coap://as.example.com",
                    "ext1": "foo",
                },
                private_claim_names={"ext": CWTClaims.ISS},
            )
            pytest.fail("from_json should fail.")
        assert (
            "The claim key should be other than the values listed in https://python-cwt.readthedocs.io/en/stable/claims.html."
            in str(err.value)
        )
