"""Public contract tests for CBOR Web Token claim checks."""

from __future__ import annotations

import pytest

from cwtcheck import check_typ, validate_cnf, verify_claims

NOW = 1_700_000_000
ISSUER = "issuer.example"
AUDIENCE = "svc-a"


def claims(**overrides):
    base = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "exp": NOW + 300,
        "nbf": NOW - 60,
        "iat": NOW - 120,
        "typ": "application/cwt",
        "cti": "cti-public-1",
        "cnf": {"kid": "device-1"},
    }
    base.update(overrides)
    return base


def policy():
    return {"iss": ISSUER, "aud": AUDIENCE, "now": NOW, "replay": {}}


def test_expiry_at_current_instant_is_rejected() -> None:
    with pytest.raises(ValueError):
        verify_claims(claims(exp=NOW), policy())


def test_not_before_in_the_future_is_rejected() -> None:
    with pytest.raises(ValueError):
        verify_claims(claims(nbf=NOW + 60), policy())


def test_type_header_must_match() -> None:
    assert check_typ("application/json") is False


def test_confirmation_claim_is_required() -> None:
    assert validate_cnf({}) is False


def test_audience_list_may_hold_several_values() -> None:
    token_claims = claims(aud=["svc-b", AUDIENCE])
    assert verify_claims(token_claims, policy()) is True