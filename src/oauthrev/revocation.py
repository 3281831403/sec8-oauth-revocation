"""OAuth 2.0 token revocation with family cascade.

A token store keeps one record per token: family, kind, client, issue and expiry
instant, and a state that moves from active to revoked.  Revoking a refresh token
revokes every live token of its family in issue order; revoking an access token
touches only itself.  The request pipeline walks parse, shape, lookup, policy,
cascade and settle.  A revocation that is refused leaves the store untouched and
reports no revoked tokens, while a repeat of an earlier revocation reports that
the token was already revoked and appends nothing to the log.
"""

from __future__ import annotations

import hashlib

ERROR = "invalid revocation object"

STAGES = ["parse", "shape", "lookup", "policy", "cascade", "settle"]

LIMITS = {
    "standard": {"max_chain": 16, "max_log": 128},
    "rotating": {"max_chain": 4, "max_log": 32},
}
DEFAULT_MODE = "standard"

TOKEN_MIN = 8
TOKEN_MAX = 512
HINTS = ("access_token", "refresh_token")
KINDS = ("access", "refresh")
HEX_DIGITS = frozenset("0123456789abcdefABCDEF")


def limits(mode=DEFAULT_MODE):
    """Return the caps that a revocation pass in this mode must obey."""
    if mode not in LIMITS:
        raise ValueError(ERROR)
    entry = LIMITS[mode]
    return {
        "mode": mode,
        "max_chain": entry["max_chain"],
        "max_log": entry["max_log"],
        "token_chars": (TOKEN_MIN, TOKEN_MAX),
    }


def new_store():
    """An empty token store with its append only log."""
    return {"tokens": {}, "log": []}


def _unquote(text):
    out = []
    index = 0
    while index < len(text):
        char = text[index]
        if char == "+":
            out.append(" ")
            index += 1
        elif char == "%":
            if index + 2 >= len(text):
                raise ValueError(ERROR)
            pair = text[index + 1 : index + 3]
            if pair[0] not in HEX_DIGITS or pair[1] not in HEX_DIGITS:
                raise ValueError(ERROR)
            out.append(chr(int(pair, 16)))
            index += 3
        else:
            out.append(char)
            index += 1
    return "".join(out)


def _check_token(value):
    text = str(value)
    if not TOKEN_MIN <= len(text) <= TOKEN_MAX:
        raise ValueError(ERROR)
    if not text.isascii() or not text.isprintable() or any(item.isspace() for item in text):
        raise ValueError(ERROR)
    return text


def _check_label(value, low, high):
    text = str(value)
    if not low <= len(text) <= high:
        raise ValueError(ERROR)
    if not text.isascii() or not text.isprintable() or any(item in " &=?#" for item in text):
        raise ValueError(ERROR)
    return text


def token_id(token):
    """The stored identity of a token: a digest of the whole secret."""
    text = _check_token(token)
    return hashlib.sha256(bytes(text, "ascii")).hexdigest()


def register_token(store, token, family, kind, client_id, issued_at, expires_at):
    """Add one issued token and return its stored identity."""
    if kind not in KINDS:
        raise ValueError(ERROR)
    family = _check_label(family, 1, 64)
    client_id = _check_label(client_id, 1, 64)
    issued_at = int(issued_at)
    expires_at = int(expires_at)
    if expires_at <= issued_at:
        raise ValueError(ERROR)
    fingerprint = token_id(token)
    if fingerprint in store["tokens"]:
        raise ValueError(ERROR)
    store["tokens"][fingerprint] = {
        "family": family,
        "kind": kind,
        "client_id": client_id,
        "issued_at": issued_at,
        "expires_at": expires_at,
        "state": "active",
    }
    return fingerprint


def _expired(record, now):
    return record["expires_at"] <= now


def _active_family(store, family):
    active = [
        fingerprint
        for fingerprint, record in store["tokens"].items()
        if record["family"] == family and record["state"] == "active"
    ]
    active.sort(key=lambda fingerprint: (store["tokens"][fingerprint]["issued_at"], fingerprint))
    return active


def _live_family(store, family, now):
    """Active and unexpired family members, in issue order."""
    members = [
        (record["issued_at"], fingerprint)
        for fingerprint, record in store["tokens"].items()
        if record["family"] == family
        and record["state"] == "active"
        and not _expired(record, now)
    ]
    members.sort()
    return [fingerprint for _, fingerprint in members]


def revoke_family(store, family):
    """Revoke every live token of one family in issue order."""
    targets = _active_family(store, family)
    for fingerprint in targets:
        store["tokens"][fingerprint]["state"] = "revoked"
        store["log"].append(fingerprint)
    return targets


def revoke_token(store, token, hint=None, now=0, client_id=None):
    """Revoke one token, cascading a refresh token through its family."""
    fingerprint = token_id(token)
    record = store["tokens"].get(fingerprint)
    if record is None:
        return {"state": "unknown_token", "family": None, "revoked": [], "hint_ignored": False}
    ignored = hint is not None and hint != record["kind"] + "_token"
    if _expired(record, now):
        return {"state": "expired_token", "family": record["family"], "revoked": [], "hint_ignored": ignored}
    if client_id is not None and client_id != record["client_id"]:
        return {"state": "client_mismatch", "family": record["family"], "revoked": [], "hint_ignored": ignored}
    if record["state"] == "revoked":
        return {
            "state": "revoked_earlier",
            "family": record["family"],
            "revoked": [],
            "hint_ignored": ignored,
        }
    if record["kind"] == "refresh":
        revoked = _live_family(store, record["family"], now)
        for target in revoked:
            store["tokens"][target]["state"] = "revoked"
            store["log"].append(target)
    else:
        record["state"] = "revoked"
        store["log"].append(fingerprint)
        revoked = [fingerprint]
    return {"state": "revoked", "family": record["family"], "revoked": revoked, "hint_ignored": ignored}


def parse_revocation_request(form):
    """Decode a revocation form body without repairing broken escapes."""
    if isinstance(form, (bytes, bytearray)):
        try:
            text = bytes(form).decode("ascii")
        except UnicodeDecodeError as exc:
            raise ValueError(ERROR) from exc
    else:
        text = str(form)
    body = text[1:] if text.startswith("?") else text
    if not body:
        raise ValueError(ERROR)
    found = {}
    for segment in body.split("&"):
        if not segment or "=" not in segment:
            raise ValueError(ERROR)
        key, _, value = segment.partition("=")
        name = _unquote(key)
        if name not in ("token", "token_type_hint"):
            continue
        if name in found:
            raise ValueError(ERROR)
        found[name] = _unquote(value)
    if "token" not in found:
        raise ValueError(ERROR)
    hint = found.get("token_type_hint")
    if hint is not None and hint not in HINTS:
        raise ValueError(ERROR)
    return {"token": found["token"], "token_type_hint": hint}


def _refuse(result, attempted, reason):
    result["reason"] = reason
    result["stages"] = list(attempted)
    result["stage"] = attempted[-1]
    result["revoked"] = None
    return result


def process_revocation(store, form, now, client_id=None, mode=DEFAULT_MODE):
    """Run the six stage revocation and report the first stage that refuses."""
    caps = limits(mode)
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "revoked": None,
        "family": None,
        "hint_ignored": False,
        "mode": mode,
    }
    attempted = ["parse"]
    try:
        request = parse_revocation_request(form)
    except ValueError:
        return _refuse(result, attempted, "malformed_request")
    result["stage"] = "shape"
    attempted.append("shape")
    try:
        _check_token(request["token"])
    except ValueError:
        return _refuse(result, attempted, "malformed_token")
    result["stage"] = "lookup"
    attempted.append("lookup")
    fingerprint = token_id(request["token"])
    record = store["tokens"].get(fingerprint)
    if record is None:
        result.update(state="unknown_token", stage="lookup", reason="", stages=list(attempted))
        return result
    if _expired(record, now):
        result.update(state="expired_token", stage="lookup", reason="", stages=list(attempted))
        return result
    result["stage"] = "policy"
    attempted.append("policy")
    if client_id is not None and client_id != record["client_id"]:
        return _refuse(result, attempted, "client_mismatch")
    if len(_active_family(store, record["family"])) > caps["max_chain"]:
        return _refuse(result, attempted, "family_too_large")
    result["stage"] = "cascade"
    attempted.append("cascade")
    outcome = revoke_token(store, request["token"], hint=request["token_type_hint"], now=now)
    result["stage"] = "settle"
    attempted.append("settle")
    result.update(
        state=outcome["state"],
        stage="settle",
        reason="",
        stages=list(attempted),
        revoked=outcome["revoked"],
        family=outcome["family"],
        hint_ignored=outcome["hint_ignored"],
    )
    return result


def revocation_report(store):
    """Summarise the store in a stable order."""
    active = 0
    revoked = 0
    families = {}
    for record in store["tokens"].values():
        if record["state"] == "active":
            active += 1
        else:
            revoked += 1
        families[record["family"]] = families.get(record["family"], 0) + 1
    return {
        "active": active,
        "revoked": revoked,
        "families": [[key, families[key]] for key in sorted(families)],
        "log": list(store["log"]),
    }