"""CBOR Web Token claim validation helpers.

The decoder covers the deterministic CBOR subset used by CWT claims: maps,
arrays, text and byte strings, signed integers, booleans and null.  Claim
validation is driven entirely by an explicit policy object so no wall clock
or ambient state is involved.
"""

from __future__ import annotations

_TYPE = "application/cwt"
_MAX_TIME = 1 << 53


class _Cursor:
    def __init__(self, data):
        if not isinstance(data, (bytes, bytearray)):
            raise ValueError("token must be bytes")
        self.data = bytes(data)
        self.pos = 0

    def take(self, count):
        if count < 0 or self.pos + count > len(self.data):
            raise ValueError("truncated cbor")
        chunk = self.data[self.pos:self.pos + count]
        self.pos += count
        return chunk

    def argument(self, info):
        if info < 24:
            return info
        if info == 24:
            return self.take(1)[0]
        if info == 25:
            return int.from_bytes(self.take(2), "big")
        if info == 26:
            return int.from_bytes(self.take(4), "big")
        if info == 27:
            return int.from_bytes(self.take(8), "big")
        raise ValueError("unsupported cbor length")

    def item(self, depth=0):
        if depth > 8:
            raise ValueError("cbor nesting too deep")
        initial = self.take(1)[0]
        major = initial >> 5
        info = initial & 0x1F

        if major == 0:
            return self.argument(info)
        if major == 1:
            return -1 - self.argument(info)
        if major == 2:
            return self.take(self.argument(info))
        if major == 3:
            raw = self.take(self.argument(info))
            try:
                return raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise ValueError("invalid utf-8") from exc
        if major == 4:
            count = self.argument(info)
            if count > len(self.data) - self.pos:
                raise ValueError("invalid array length")
            return [self.item(depth + 1) for _ in range(count)]
        if major == 5:
            count = self.argument(info)
            if count > len(self.data) - self.pos:
                raise ValueError("invalid map length")
            result = {}
            for _ in range(count):
                key = self.item(depth + 1)
                if not isinstance(key, str):
                    raise ValueError("map keys must be text")
                if key in result:
                    raise ValueError("duplicate map key")
                result[key] = self.item(depth + 1)
            return result
        if major == 6:
            raise ValueError("unexpected cbor tag")
        if major == 7:
            if info == 20:
                return False
            if info == 21:
                return True
            if info == 22:
                return None
            raise ValueError("unsupported cbor simple value")
        raise ValueError("unsupported cbor type")


def decode(token_bytes):
    """Decode a CWT claims map from its CBOR representation."""
    cursor = _Cursor(token_bytes)
    value = cursor.item()
    if cursor.pos != len(cursor.data):
        raise ValueError("trailing cbor data")
    if not isinstance(value, dict):
        raise ValueError("claims must be a map")
    return value


def check_typ(typ):
    """Return True when the CWT type header has the expected value."""
    return isinstance(typ, str) and typ == _TYPE


def _non_empty_text(value):
    return isinstance(value, str) and value != ""


def validate_cnf(claims):
    """Return True when the confirmation claim carries a usable key."""
    if not isinstance(claims, dict):
        return False
    cnf = claims.get("cnf")
    if not isinstance(cnf, dict):
        return False
    if _non_empty_text(cnf.get("kid")):
        return True
    jwk = cnf.get("jwk")
    if isinstance(jwk, dict) and _non_empty_text(jwk.get("kty")):
        return True
    return False


def _time_value(claims, name, required):
    if name not in claims:
        if required:
            raise ValueError("missing time claim")
        return None
    value = claims[name]
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("invalid time claim")
    if value < 0 or value > _MAX_TIME:
        raise ValueError("time claim out of range")
    return value


def _issuer_matches(claims, policy):
    issuer = claims.get("iss")
    if not isinstance(issuer, str):
        raise ValueError("issuer mismatch")
    if issuer != policy.get("iss"):
        raise ValueError("issuer mismatch")


def _audience_matches(claims, policy):
    if "aud" not in claims:
        raise ValueError("audience mismatch")
    audience = claims["aud"]
    if isinstance(audience, str):
        values = [audience]
    elif isinstance(audience, list):
        if any(not isinstance(item, str) for item in audience):
            raise ValueError("audience entries must be text")
        values = audience
    else:
        raise ValueError("audience mismatch")
    expected = policy.get("aud")
    if not isinstance(expected, str) or expected not in values:
        raise ValueError("audience mismatch")


def verify_claims(claims, policy):
    """Validate CWT claims against a policy and record the token id."""
    if not isinstance(claims, dict):
        raise ValueError("invalid claims")
    if not isinstance(policy, dict):
        raise ValueError("invalid policy")

    now = policy.get("now")
    if isinstance(now, bool) or not isinstance(now, int):
        raise ValueError("invalid policy clock")

    typ = claims.get("typ")
    if not check_typ(typ):
        raise ValueError("type mismatch")

    if not validate_cnf(claims):
        raise ValueError("missing confirmation")

    _issuer_matches(claims, policy)
    _audience_matches(claims, policy)

    expires = _time_value(claims, "exp", True)
    if expires <= now:
        raise ValueError("token expired")

    not_before = _time_value(claims, "nbf", False)
    if not_before is not None and not_before > now:
        raise ValueError("token not yet valid")

    issued_at = _time_value(claims, "iat", False)
    if issued_at is not None and issued_at > now:
        raise ValueError("token issued in the future")

    token_id = claims.get("cti")
    if not _non_empty_text(token_id):
        raise ValueError("invalid token id")

    replay = policy.get("replay")
    if not isinstance(replay, dict):
        raise ValueError("invalid replay table")
    if token_id in replay:
        raise ValueError("replay detected")
    replay[token_id] = expires

    return True


def batch_verify(items):
    """Verify independent token requests and return one boolean per item."""
    results = []
    for item in items:
        try:
            claims = decode(item["token"])
            result = verify_claims(claims, item["policy"])
            results.append(bool(result))
        except Exception:  # noqa: BLE001 - per-item isolation
            results.append(False)
    return results
