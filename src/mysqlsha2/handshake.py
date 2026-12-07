"""MySQL caching_sha2_password handshake: parse, scramble, fast, full, complete."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import re

ERROR = "invalid sha2 handshake"
PLUGIN = "caching_sha2_password"
NATIVE = "mysql_native_password"
PLUGINS = (PLUGIN, NATIVE)
STAGES = ("parse", "scramble", "fast", "full", "complete")
PROTOCOL = 10
FLAG_PROTOCOL_41 = 0x00000200
FLAG_SECURE = 0x00008000
FLAG_PLUGIN_AUTH = 0x00080000
REQUIRED = FLAG_PROTOCOL_41 | FLAG_SECURE | FLAG_PLUGIN_AUTH
NONCE_BYTES = 20
MAX_ID = 4294967295
MAX_VERSION = 32
MAX_PASSWORD = 256
PACKET_KEYS = ("protocol", "server_version", "connection_id", "nonce", "flags", "plugin")
CREDENTIAL_KEYS = ("user", "password")
REQUEST_KEYS = ("tls", "rsa_key", "plain", "encrypted")
BUNDLE_KEYS = ("handshake", "user", "password", "cache", "account", "request", "switch")
USERNAME = re.compile(r"^[A-Za-z0-9._@-]{1,32}$")
VERSION = re.compile(r"^\d+\.\d+\.\d+[-A-Za-z0-9.]*$")
HEX = re.compile(r"^[0-9a-f]{64}$")
SALT = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")


def _fail():
    raise ValueError(ERROR)


def _int(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= high:
        _fail()
    return value


def _mapping(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _b64(value, low, high):
    if not isinstance(value, str) or SALT.match(value) is None:
        _fail()
    try:
        raw = base64.b64decode(value.encode("ascii"), validate=True)
    except (binascii.Error, ValueError, UnicodeEncodeError):
        _fail()
    if base64.b64encode(raw).decode("ascii") != value:
        _fail()
    if not low <= len(raw) <= high:
        _fail()
    return raw


def _xor(left, right):
    return bytes(one ^ other for one, other in zip(left, right))


def profile():
    """Report handshake vocabulary and the packet budgets."""
    return {
        "stages": list(STAGES),
        "plugins": list(PLUGINS),
        "protocol": PROTOCOL,
        "required_flags": REQUIRED,
        "nonce_bytes": NONCE_BYTES,
        "max_password": MAX_PASSWORD,
        "digest": {PLUGIN: "sha256", NATIVE: "sha1"},
    }


def parse_handshake(packet):
    """Validate the server greeting and normalize its authentication data."""
    _mapping(packet, PACKET_KEYS)
    protocol = _int(packet["protocol"], 0, 255)
    if protocol != PROTOCOL:
        _fail()
    version = packet["server_version"]
    if not isinstance(version, str) or len(version) > MAX_VERSION or VERSION.match(version) is None:
        _fail()
    connection_id = _int(packet["connection_id"], 1, MAX_ID)
    nonce = packet["nonce"]
    if not isinstance(nonce, bytes) or len(nonce) != NONCE_BYTES:
        _fail()
    if any(byte < 0x21 or byte > 0x7E for byte in nonce):
        _fail()
    flags = _int(packet["flags"], 0, MAX_ID)
    if flags & REQUIRED != REQUIRED:
        _fail()
    plugin = packet["plugin"]
    if plugin not in PLUGINS:
        _fail()
    return {
        "stage": "parse",
        "stages": [STAGES[0]],
        "protocol": protocol,
        "server_version": version,
        "connection_id": connection_id,
        "nonce": nonce,
        "flags": flags,
        "plugin": plugin,
        "switched": False,
    }


def switch_plugin(parsed, target):
    """Allow one explicit authentication plugin switch before any response."""
    if parsed.get("stage") != "parse":
        return parsed
    if target not in PLUGINS:
        _fail()
    if parsed["switched"]:
        _fail()
    if target == parsed["plugin"]:
        _fail()
    state = dict(parsed)
    state["plugin"] = target
    state["switched"] = True
    return state


def build_scramble(parsed, credentials):
    """Derive the client authentication response for the negotiated plugin."""
    if parsed.get("stage") != "parse":
        return parsed
    _mapping(credentials, CREDENTIAL_KEYS)
    user = credentials["user"]
    if not isinstance(user, str) or USERNAME.match(user) is None:
        _fail()
    password = credentials["password"]
    if not isinstance(password, str) or len(password) > MAX_PASSWORD or "\x00" in password:
        _fail()
    raw = password.encode("utf-8")
    nonce = parsed["nonce"]
    empty = not raw
    if empty:
        response = b"\x00" * NONCE_BYTES
    elif parsed["plugin"] == PLUGIN:
        first = hashlib.sha256(raw).digest()
        second = hashlib.sha256(first).digest()
        third = hashlib.sha256(second + nonce).digest()
        response = _xor(first, third)
    else:
        first = hashlib.sha1(raw).digest()
        second = hashlib.sha1(first).digest()
        third = hashlib.sha1(nonce + second).digest()
        response = _xor(first, third)
    return {
        "stage": "scramble",
        "stages": list(STAGES[:2]),
        "protocol": parsed["protocol"],
        "connection_id": parsed["connection_id"],
        "nonce": nonce,
        "plugin": parsed["plugin"],
        "switched": parsed["switched"],
        "user": user,
        "empty": empty,
        "response": response,
    }


def _rejected(stage, reason, user, plugin, extra=None):
    index = STAGES.index(stage)
    state = {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: index + 1]),
        "reason": reason,
        "user": user,
        "plugin": plugin,
        "response": b"",
        "audit": [],
    }
    if extra:
        state.update(extra)
    return state


def _accepted(stage, reason, source, path, tls):
    return {
        "state": "accepted",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "reason": reason,
        "user": source["user"],
        "plugin": source["plugin"],
        "connection_id": source["connection_id"],
        "response": source["response"],
        "path": path,
        "tls": tls,
        "audit": [],
    }


def _pending(source, reason):
    return {
        "state": "pending",
        "stage": "fast",
        "stages": list(STAGES[:3]),
        "reason": reason,
        "user": source["user"],
        "plugin": source["plugin"],
        "connection_id": source["connection_id"],
        "response": source["response"],
        "audit": [],
    }


def fast_auth(scrambled, cache):
    """Try the cached digest path; a miss falls through to the full exchange."""
    if scrambled.get("stage") != "scramble":
        return scrambled
    if not isinstance(cache, dict):
        _fail()
    user = scrambled["user"]
    if scrambled.get("empty"):
        return _rejected("fast", "empty_password", user, scrambled["plugin"])
    if user not in cache:
        return _pending(scrambled, "cache_miss")
    entry = cache[user]
    if not isinstance(entry, bytes) or len(entry) != len(scrambled["response"]):
        cache.pop(user, None)
        return _pending(scrambled, "cache_stale")
    if not hmac.compare_digest(entry, scrambled["response"]):
        cache.pop(user, None)
        return _pending(scrambled, "fast_mismatch")
    return _accepted("fast", "cache_hit", scrambled, "fast", False)


def full_auth(scrambled, account, request):
    """Complete authentication over TLS or through the RSA public key exchange."""
    if scrambled.get("stage") != "scramble":
        return scrambled
    _mapping(account, ("verifier",))
    verifier = account["verifier"]
    if not isinstance(verifier, str) or HEX.match(verifier) is None:
        _fail()
    _mapping(request, REQUEST_KEYS)
    tls = request["tls"]
    if not isinstance(tls, bool):
        _fail()
    rsa_key = request["rsa_key"]
    if rsa_key is not None and not isinstance(rsa_key, str):
        _fail()
    if not tls and rsa_key is None:
        return _rejected("full", "insecure_transport", scrambled["user"], scrambled["plugin"])
    if tls:
        plain = request["plain"]
        if not isinstance(plain, str) or len(plain) > MAX_PASSWORD or "\x00" in plain:
            _fail()
        digest = hashlib.sha256(plain.encode("utf-8")).digest()
        if not hmac.compare_digest(digest, bytes.fromhex(verifier)):
            return _rejected("full", "bad_password", scrambled["user"], scrambled["plugin"])
        return _accepted("full", "tls_password", scrambled, "full", True)
    if not 1 <= len(rsa_key) <= 4096:
        _fail()
    payload = _b64(request["encrypted"], 32, 32)
    if not hmac.compare_digest(payload, bytes.fromhex(verifier)):
        return _rejected("full", "bad_password", scrambled["user"], scrambled["plugin"])
    return _accepted("full", "rsa_password", scrambled, "full", False)


def complete(accepted, cache):
    """Store the fresh digest in the cache and emit the audit record."""
    if accepted.get("state") != "accepted":
        return accepted
    if not isinstance(cache, dict):
        _fail()
    state = dict(accepted)
    state["stage"] = "complete"
    state["stages"] = list(STAGES)
    cache[accepted["user"]] = accepted["response"]
    state["audit"] = [
        {
            "user": accepted["user"],
            "plugin": accepted["plugin"],
            "path": accepted["path"],
            "tls": accepted["tls"],
            "connection_id": accepted["connection_id"],
            "response_len": len(accepted["response"]),
        }
    ]
    return state


def run_handshake(bundle):
    """Drive parse, scramble, fast, full and complete with stage rollback."""
    if not isinstance(bundle, dict) or set(bundle) != set(BUNDLE_KEYS):
        return _rejected("parse", "malformed_bundle", None, None)
    try:
        parsed = parse_handshake(bundle["handshake"])
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("parse", "malformed_handshake", None, None)
    try:
        if bundle["switch"] is not None:
            parsed = switch_plugin(parsed, bundle["switch"])
        scrambled = build_scramble(
            parsed, {"user": bundle["user"], "password": bundle["password"]}
        )
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("scramble", "malformed_credentials", None, parsed["plugin"])
    cache = bundle["cache"]
    try:
        decided = fast_auth(scrambled, cache)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("fast", "malformed_cache", scrambled["user"], scrambled["plugin"])
    if decided["state"] == "pending":
        try:
            decided = full_auth(scrambled, bundle["account"], bundle["request"])
        except (ValueError, TypeError, KeyError, AttributeError):
            return _rejected("full", "malformed_request", scrambled["user"], scrambled["plugin"])
    if decided["state"] != "accepted":
        return decided
    return complete(decided, cache)