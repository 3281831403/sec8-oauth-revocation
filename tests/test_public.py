"""Public smoke tests for OAuth token revocation."""

from __future__ import annotations

import pytest

from oauthrev import (
    limits,
    new_store,
    parse_revocation_request,
    process_revocation,
    register_token,
    revoke_token,
    revocation_report,
    token_id,
)

NOW = 500
REFRESH = "refresh-0001"
ACCESS_A = "access-000001"
ACCESS_B = "access-000002"


def seed():
    store = new_store()
    register_token(store, REFRESH, "fam-1", "refresh", "client-a", 100, 900)
    register_token(store, ACCESS_B, "fam-1", "access", "client-a", 300, 900)
    register_token(store, ACCESS_A, "fam-1", "access", "client-a", 200, 900)
    return store


def build(count, family="fam"):
    store = new_store()
    register_token(store, "refresh-%04d" % count, family, "refresh", "client-a", 100, 900)
    for index in range(count - 1):
        register_token(store, "access-%05d" % index, family, "access", "client-a", 200 + index, 900)
    return store


def test_limits_follow_the_mode() -> None:
    standard = limits()
    assert standard["mode"] == "standard"
    assert (standard["max_chain"], standard["max_log"]) == (16, 128)
    assert standard["token_chars"] == (8, 512)
    rotating = limits("rotating")
    assert rotating["mode"] == "rotating"
    assert (rotating["max_chain"], rotating["max_log"]) == (4, 32)
    with pytest.raises(ValueError):
        limits("burst")


def test_form_decoding_and_hint_validation() -> None:
    parsed = parse_revocation_request("token=refresh%2D0001&token_type_hint=refresh_token")
    assert parsed == {"token": "refresh-0001", "token_type_hint": "refresh_token"}
    assert parse_revocation_request("token=a+b%20c&extra=1")["token"] == "a b c"
    assert parse_revocation_request("?token=abcdefgh")["token_type_hint"] is None
    assert parse_revocation_request("token=abcdefgh&token_type_hint=access_token")["token"] == "abcdefgh"
    for bad in (
        "token=a%2",
        "token=a%zz",
        "token=a&token=b",
        "token=abcdefgh&token_type_hint=bearer",
        "token_type_hint=access_token",
        "",
    ):
        with pytest.raises(ValueError):
            parse_revocation_request(bad)


def test_refresh_revocation_reaches_the_whole_family() -> None:
    store = seed()
    expected = [token_id(REFRESH), token_id(ACCESS_A), token_id(ACCESS_B)]
    outcome = revoke_token(store, REFRESH, now=NOW)
    assert outcome["state"] == "revoked"
    assert outcome["family"] == "fam-1"
    assert outcome["revoked"] == expected
    report = revocation_report(store)
    assert (report["active"], report["revoked"]) == (0, 3)
    assert report["log"] == expected
    assert all(store["tokens"][item]["state"] == "revoked" for item in expected)
    fresh = seed()
    plan = process_revocation(fresh, "token=" + REFRESH + "&token_type_hint=access_token", NOW)
    assert plan["state"] == "revoked"
    assert plan["revoked"] == expected
    assert plan["hint_ignored"] is True
    assert plan["stages"] == ["parse", "shape", "lookup", "policy", "cascade", "settle"]


def test_repeated_revocation_changes_nothing() -> None:
    store = seed()
    first = revoke_token(store, REFRESH, now=NOW)
    assert first["state"] == "revoked"
    assert len(first["revoked"]) == 3
    logged = list(store["log"])
    second = revoke_token(store, REFRESH, now=NOW)
    assert second["state"] == "revoked_earlier"
    assert second["revoked"] == []
    assert store["log"] == logged
    again = process_revocation(store, "token=" + REFRESH, NOW)
    assert again["state"] == "revoked_earlier"
    assert store["log"] == logged
    assert revocation_report(store)["active"] == 0


def test_family_size_boundary_and_refusal() -> None:
    exact = build(4)
    accepted = process_revocation(exact, "token=refresh-0004", NOW, mode="rotating")
    assert accepted["state"] == "revoked"
    assert len(accepted["revoked"]) == 4
    assert revocation_report(exact)["active"] == 0
    big = build(5)
    refused = process_revocation(big, "token=refresh-0005", NOW, mode="rotating")
    assert refused["state"] == "rejected"
    assert refused["stage"] == "policy"
    assert refused["reason"] == "family_too_large"
    assert refused["stages"] == ["parse", "shape", "lookup", "policy"]
    assert refused["revoked"] is None
    assert revocation_report(big)["active"] == 5
    assert revocation_report(big)["log"] == []