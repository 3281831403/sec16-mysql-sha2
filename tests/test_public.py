"""Public acceptance tests for the MySQL caching_sha2_password handshake exercise."""

from __future__ import annotations

import hashlib

import pytest

from mysqlsha2 import (
    FLAG_PLUGIN_AUTH,
    FLAG_PROTOCOL_41,
    FLAG_SECURE,
    PLUGIN,
    STAGES,
    build_scramble,
    fast_auth,
    full_auth,
    parse_handshake,
    profile,
    run_handshake,
    switch_plugin,
)

NONCE = b"0123456789abcdefghij"
PASSWORD = "s3cret-pass"
REQUIRED = FLAG_PROTOCOL_41 | FLAG_SECURE | FLAG_PLUGIN_AUTH


def packet(**changes):
    base = {
        "protocol": 10,
        "server_version": "8.0.36",
        "connection_id": 42,
        "nonce": NONCE,
        "flags": REQUIRED,
        "plugin": PLUGIN,
    }
    base.update(changes)
    return base


def creds(user="alice", password=PASSWORD):
    return {"user": user, "password": password}


def sha2_response(password, nonce):
    first = hashlib.sha256(password.encode()).digest()
    second = hashlib.sha256(first).digest()
    third = hashlib.sha256(second + nonce).digest()
    return bytes(one ^ other for one, other in zip(first, third))


def verifier(password=PASSWORD):
    return {"verifier": hashlib.sha256(password.encode()).hexdigest()}


def test_profile_and_greeting_shape():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["plugins"] == ["caching_sha2_password", "mysql_native_password"]
    assert front["nonce_bytes"] == 20
    assert front["required_flags"] == REQUIRED

    parsed = parse_handshake(packet())
    assert parsed["stage"] == "parse" and parsed["stages"] == ["parse"]
    assert parsed["connection_id"] == 42 and parsed["plugin"] == PLUGIN
    assert parsed["nonce"] == NONCE

    with pytest.raises(ValueError):
        parse_handshake(packet(protocol=9))
    with pytest.raises(ValueError):
        parse_handshake(packet(server_version="eight"))


def test_nonce_and_capability_bounds():
    with pytest.raises(ValueError):
        parse_handshake(packet(nonce=b"x" * 19))
    with pytest.raises(ValueError):
        parse_handshake(packet(nonce=b"x" * 21))
    with pytest.raises(ValueError):
        parse_handshake(packet(nonce="0123456789abcdefghij"))
    with pytest.raises(ValueError):
        parse_handshake(packet(flags=REQUIRED & ~FLAG_PLUGIN_AUTH))
    assert parse_handshake(packet(flags=REQUIRED | 0x1))["flags"] == REQUIRED | 0x1


def test_scramble_vector_for_caching_sha2():
    scrambled = build_scramble(parse_handshake(packet()), creds())
    assert scrambled["stage"] == "scramble"
    assert scrambled["stages"] == ["parse", "scramble"]
    assert scrambled["response"] == sha2_response(PASSWORD, NONCE)
    assert len(scrambled["response"]) == 32
    assert scrambled["user"] == "alice"

    empty = build_scramble(parse_handshake(packet()), creds(password=""))
    assert empty["response"] == b"\x00" * 20  # 口径：空口令响应为 20 个零字节
    assert fast_auth(empty, {})["reason"] == "empty_password"  # 且不得据此放行


def test_fast_path_hit_and_miss():
    scrambled = build_scramble(parse_handshake(packet()), creds())
    hit = fast_auth(scrambled, {"alice": scrambled["response"]})
    assert hit["state"] == "accepted" and hit["stage"] == "fast"
    assert hit["stages"] == ["parse", "scramble", "fast"] and hit["path"] == "fast"

    miss = fast_auth(scrambled, {})
    assert miss["state"] == "pending" and miss["reason"] == "cache_miss"

    stale = fast_auth(scrambled, {"alice": b"short"})
    assert stale["state"] == "pending" and stale["reason"] == "cache_stale"


def test_full_path_requires_transport_security():
    scrambled = build_scramble(parse_handshake(packet()), creds())
    account = verifier()

    over_tls = full_auth(
        scrambled, account, {"tls": True, "rsa_key": None, "plain": PASSWORD, "encrypted": None}
    )
    assert over_tls["state"] == "accepted" and over_tls["stage"] == "full"
    assert over_tls["tls"] is True and over_tls["path"] == "full"

    wrong = full_auth(
        scrambled, account, {"tls": True, "rsa_key": None, "plain": "nope", "encrypted": None}
    )
    assert wrong["state"] == "rejected" and wrong["reason"] == "bad_password"

    insecure = full_auth(
        scrambled, account, {"tls": False, "rsa_key": None, "plain": None, "encrypted": None}
    )
    assert insecure["reason"] == "insecure_transport" and insecure["stage"] == "full"
    assert insecure["stages"] == ["parse", "scramble", "fast", "full"]
    assert insecure["audit"] == []

    native = switch_plugin(parse_handshake(packet()), "mysql_native_password")
    assert native["plugin"] == "mysql_native_password" and native["switched"] is True
    with pytest.raises(ValueError):
        switch_plugin(native, "caching_sha2_password")

    bundle = {
        "handshake": packet(),
        "user": "alice",
        "password": PASSWORD,
        "cache": {},
        "account": account,
        "request": {"tls": True, "rsa_key": None, "plain": PASSWORD, "encrypted": None},
        "switch": None,
    }
    done = run_handshake(bundle)
    assert done["stage"] == "complete" and done["stages"] == list(STAGES)
    assert bundle["cache"]["alice"] == sha2_response(PASSWORD, NONCE)