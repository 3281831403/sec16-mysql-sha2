"""握手口径一致性测试：逐条对应 docs/handshake-spec.md。"""

from __future__ import annotations

import base64
import copy
import hashlib

import pytest

from mysqlsha2 import (
    FLAG_PLUGIN_AUTH,
    FLAG_PROTOCOL_41,
    FLAG_SECURE,
    NATIVE,
    PLUGIN,
    build_scramble,
    complete,
    fast_auth,
    full_auth,
    parse_handshake,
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


def account(password=PASSWORD):
    return {"verifier": hashlib.sha256(password.encode()).hexdigest()}


def request_tls(plain=PASSWORD):
    return {"tls": True, "rsa_key": None, "plain": plain, "encrypted": None}


def request_rsa(rsa_key="PUBLIC-KEY", digest=None):
    digest = digest if digest is not None else hashlib.sha256(PASSWORD.encode()).digest()
    return {
        "tls": False,
        "rsa_key": rsa_key,
        "plain": None,
        "encrypted": base64.b64encode(digest).decode(),
    }


def scrambled(plugin=PLUGIN, password=PASSWORD):
    return build_scramble(parse_handshake(packet(plugin=plugin)), creds(password=password))


# ---- 1. 解析阶段 -------------------------------------------------------

def test_protocol_only_ten():
    assert parse_handshake(packet(protocol=10))["protocol"] == 10
    for bad in (9, 11, 0, 255):
        with pytest.raises(ValueError):
            parse_handshake(packet(protocol=bad))


def test_version_shape_and_length():
    for ok in ("8.0.36", "10.11.7-ubuntu", "100.200.300-rc.1"):
        assert parse_handshake(packet(server_version=ok))["server_version"] == ok
    for bad in ("8.0", "8.0.x", "v8.0.36", "8.0.36 ", "8.0.36;rm"):
        with pytest.raises(ValueError):
            parse_handshake(packet(server_version=bad))
    with pytest.raises(ValueError):
        parse_handshake(packet(server_version="8.0.36-" + "a" * 27))  # 总长 33


def test_connection_id_bounds():
    parse_handshake(packet(connection_id=1))
    parse_handshake(packet(connection_id=4294967295))
    for bad in (0, 4294967296, -1):
        with pytest.raises(ValueError):
            parse_handshake(packet(connection_id=bad))
    with pytest.raises(ValueError):
        parse_handshake(packet(connection_id=True))


def test_nonce_exactly_twenty_printable():
    with pytest.raises(ValueError):
        parse_handshake(packet(nonce=b"x" * 19))
    with pytest.raises(ValueError):
        parse_handshake(packet(nonce=b"x" * 21))
    with pytest.raises(ValueError):
        parse_handshake(packet(nonce="0123456789abcdefghij"))
    with pytest.raises(ValueError):
        parse_handshake(packet(nonce=b" " + b"x" * 19))       # 0x20 不可打印
    with pytest.raises(ValueError):
        parse_handshake(packet(nonce=b"\x7f" + b"x" * 19))


def test_flags_require_three_bits_extra_ignored():
    for missing in (FLAG_PROTOCOL_41, FLAG_SECURE, FLAG_PLUGIN_AUTH):
        with pytest.raises(ValueError):
            parse_handshake(packet(flags=REQUIRED & ~missing))
    extra = REQUIRED | 0x1 | 0x40000000
    assert parse_handshake(packet(flags=extra))["flags"] == extra  # 多余位保留


def test_plugin_name_whitelist():
    for name in (PLUGIN, NATIVE):
        assert parse_handshake(packet(plugin=name))["plugin"] == name
    with pytest.raises(ValueError):
        parse_handshake(packet(plugin="auth_socket"))


# ---- 2. 插件切换 -------------------------------------------------------

def test_switch_rules():
    parsed = parse_handshake(packet())
    moved = switch_plugin(parsed, NATIVE)
    assert moved["plugin"] == NATIVE and moved["switched"] is True
    with pytest.raises(ValueError):
        switch_plugin(moved, PLUGIN)          # 只能一次
    with pytest.raises(ValueError):
        switch_plugin(parsed, PLUGIN)         # 不得与当前相同
    with pytest.raises(ValueError):
        switch_plugin(parsed, "auth_socket")  # 目标非法


# ---- 3. 摘要链 ---------------------------------------------------------

def test_sha2_chain_includes_nonce_and_is_32_bytes():
    state = scrambled(PLUGIN)
    p = PASSWORD.encode()
    first = hashlib.sha256(p).digest()
    second = hashlib.sha256(first).digest()
    third = hashlib.sha256(second + NONCE).digest()
    expected = bytes(a ^ b for a, b in zip(first, third))
    assert state["response"] == expected and len(state["response"]) == 32


def test_native_chain_includes_nonce_and_is_20_bytes():
    state = scrambled(NATIVE)
    p = PASSWORD.encode()
    first = hashlib.sha1(p).digest()
    second = hashlib.sha1(first).digest()
    third = hashlib.sha1(NONCE + second).digest()
    expected = bytes(a ^ b for a, b in zip(first, third))
    assert state["response"] == expected and len(state["response"]) == 20


def test_empty_password_is_twenty_zeroes_and_rejected():
    for plugin in (PLUGIN, NATIVE):
        state = scrambled(plugin, password="")
        assert state["response"] == b"\x00" * 20
        decision = fast_auth(state, {"alice": state["response"]})
        assert decision["state"] == "rejected"
        assert decision["reason"] == "empty_password"


# ---- 4. 快路径 ---------------------------------------------------------

def test_fast_miss_without_entry():
    state = scrambled()
    decision = fast_auth(state, {})
    assert decision["state"] == "pending" and decision["reason"] == "cache_miss"


def test_fast_stale_entry_evicted():
    state = scrambled()
    cache = {"alice": b"short"}
    decision = fast_auth(state, cache)
    assert decision["state"] == "pending" and decision["reason"] == "cache_stale"
    assert "alice" not in cache  # 条目长度不符 → 逐出


def test_fast_mismatch_evicted_and_falls_through():
    state = scrambled()
    cache = {"alice": b"y" * len(state["response"])}
    decision = fast_auth(state, cache)
    assert decision["state"] == "pending" and decision["reason"] == "fast_mismatch"
    assert "alice" not in cache  # 比对失败 → 逐出 → 转全量


def test_fast_hit():
    state = scrambled()
    decision = fast_auth(state, {"alice": state["response"]})
    assert decision["state"] == "accepted" and decision["path"] == "fast"


# ---- 5. 全量路径 -------------------------------------------------------

def test_full_requires_tls_or_rsa():
    state = scrambled()
    decision = full_auth(
        state, account(),
        {"tls": False, "rsa_key": None, "plain": None, "encrypted": None},
    )
    assert decision["state"] == "rejected"
    assert decision["reason"] == "insecure_transport"


def test_full_tls_digest_must_match_verifier():
    state = scrambled()
    ok = full_auth(state, account(), request_tls())
    assert ok["state"] == "accepted" and ok["path"] == "full" and ok["tls"] is True
    bad = full_auth(state, account(), request_tls("nope"))
    assert bad["state"] == "rejected" and bad["reason"] == "bad_password"


def test_full_rsa_unwrapped_digest_must_match():
    state = scrambled()
    ok = full_auth(state, account(), request_rsa())
    assert ok["state"] == "accepted" and ok["path"] == "full" and ok["tls"] is False
    wrong = hashlib.sha256(b"nope").digest()
    bad = full_auth(state, account(), request_rsa(digest=wrong))
    assert bad["state"] == "rejected" and bad["reason"] == "bad_password"


# ---- 6/7. 收尾、审计与通用性质 ----------------------------------------

def test_failure_keeps_stages_and_no_audit():
    decision = full_auth(
        scrambled(), account(),
        {"tls": False, "rsa_key": None, "plain": None, "encrypted": None},
    )
    assert decision["stages"] == ["parse", "scramble", "fast", "full"]
    assert decision["audit"] == []


def test_complete_writes_cache_and_audit_once():
    state = scrambled()
    decided = full_auth(state, account(), request_tls())
    cache = {}
    done = complete(decided, cache)
    assert done["stage"] == "complete" and done["stages"] == [
        "parse", "scramble", "fast", "full", "complete"
    ]
    assert cache["alice"] == state["response"]
    assert len(done["audit"]) == 1 and done["audit"][0]["user"] == "alice"


def test_end_to_end_then_second_run_uses_fast_path():
    bundle = {
        "handshake": packet(),
        "user": "alice",
        "password": PASSWORD,
        "cache": {},
        "account": account(),
        "request": request_tls(),
        "switch": None,
    }
    first = run_handshake(copy.deepcopy(bundle))
    assert first["stage"] == "complete" and first["path"] == "full"
    bundle["cache"] = {"alice": first["response"]}
    second = run_handshake(copy.deepcopy(bundle))
    assert second["path"] == "fast" and second["stage"] == "complete"


def test_deterministic_and_inputs_not_mutated_except_cache():
    bundle = {
        "handshake": packet(),
        "user": "alice",
        "password": PASSWORD,
        "cache": {},
        "account": account(),
        "request": request_tls(),
        "switch": None,
    }
    snapshot = copy.deepcopy({k: v for k, v in bundle.items() if k != "cache"})
    first = run_handshake(copy.deepcopy(bundle))
    second = run_handshake(copy.deepcopy(bundle))
    assert {k: v for k, v in bundle.items() if k != "cache"} == snapshot
    assert first["response"] == second["response"]
    assert first["audit"][0]["response_len"] == second["audit"][0]["response_len"]
