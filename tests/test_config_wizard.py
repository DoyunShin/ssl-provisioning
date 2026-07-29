"""Tests for sslpv.services.config_wizard."""

import json
import os
import re

from sslpv.services.config_wizard import (
    _collect_apikeys,
    _write_config,
    build_config_dict,
    generate_api_key,
    run_config,
)

_KEY_PATTERN = re.compile(r"^[A-Za-z0-9]{64,}$")

_CANONICAL_KEYS = [
    "fullchain",
    "privkey",
    "apikeys",
    "host",
    "port",
    "server_certfile",
    "server_keyfile",
    "trusted_proxies",
]


class _FakePrompt:
    """Queue-based fake for ``sslpv.utils.interactive._prompt``.

    Returns queued answers in order, ignoring the prompt text. Raises
    AssertionError if the code under test asks more questions than were
    queued, so tests fail loudly on a prompt-order mismatch.
    """

    def __init__(self, answers):
        self._answers = list(answers)

    def __call__(self, text: str) -> str:
        if not self._answers:
            raise AssertionError(f"No more queued answers; prompt was: {text!r}")
        return self._answers.pop(0)


# ---------------------------------------------------------------------------
# generate_api_key
# ---------------------------------------------------------------------------


def test_generate_api_key_default_length_and_charset():
    key = generate_api_key()
    assert len(key) == 64
    assert re.match(r"^[A-Za-z0-9]+$", key)
    assert any(c.isupper() for c in key)
    assert any(c.islower() for c in key)
    assert any(c.isdigit() for c in key)


def test_generate_api_key_two_calls_differ():
    assert generate_api_key() != generate_api_key()


def test_generate_api_key_clamps_below_minimum():
    assert len(generate_api_key(30)) == 64


def test_generate_api_key_respects_longer_length():
    assert len(generate_api_key(100)) == 100


# ---------------------------------------------------------------------------
# build_config_dict
# ---------------------------------------------------------------------------


def test_build_config_dict_key_order_and_values():
    config = build_config_dict(
        fullchain="/etc/fullchain.pem",
        privkey="/etc/privkey.pem",
        apikeys=["key1", "key2"],
        host="0.0.0.0",
        port=1243,
        server_certfile=None,
        server_keyfile=None,
        trusted_proxies=["127.0.0.1"],
    )

    assert list(config.keys()) == _CANONICAL_KEYS
    assert config["fullchain"] == "/etc/fullchain.pem"
    assert config["privkey"] == "/etc/privkey.pem"
    assert config["apikeys"] == ["key1", "key2"]
    assert config["host"] == "0.0.0.0"
    assert config["port"] == 1243
    assert config["server_certfile"] is None
    assert config["server_keyfile"] is None
    assert config["trusted_proxies"] == ["127.0.0.1"]


# ---------------------------------------------------------------------------
# _write_config
# ---------------------------------------------------------------------------


def test_write_config_mode_and_roundtrip(tmp_path):
    path = str(tmp_path / "config.json")
    data = build_config_dict(
        fullchain="/etc/fullchain.pem",
        privkey="/etc/privkey.pem",
        apikeys=["key1"],
        host="0.0.0.0",
        port=1243,
        server_certfile=None,
        server_keyfile=None,
        trusted_proxies=[],
    )

    _write_config(path, data)

    mode = oct(os.stat(path).st_mode & 0o777)
    assert mode == "0o600"
    with open(path, encoding="utf-8") as fh:
        loaded = json.load(fh)
    assert loaded == data


# ---------------------------------------------------------------------------
# run_config happy path
# ---------------------------------------------------------------------------


def test_run_config_happy_path(tmp_path, monkeypatch):
    output_path = str(tmp_path / "config.json")
    # Real prompt order: output, fullchain, privkey, key length,
    # add-another, host, port, sep-tls, proxies, write.
    answers = [
        output_path,
        "/tmp/fc.pem",
        "/tmp/pk.pem",
        "",
        "n",
        "",
        "1243",
        "n",
        "",
        "y",
    ]
    monkeypatch.setattr("sslpv.utils.interactive._prompt", _FakePrompt(answers))

    result = run_config()

    assert result == 0
    assert os.path.exists(output_path)
    mode = oct(os.stat(output_path).st_mode & 0o777)
    assert mode == "0o600"

    with open(output_path, encoding="utf-8") as fh:
        data = json.load(fh)

    assert list(data.keys()) == _CANONICAL_KEYS
    assert data["fullchain"] == "/tmp/fc.pem"
    assert data["privkey"] == "/tmp/pk.pem"
    assert data["host"] == "0.0.0.0"
    assert data["port"] == 1243
    assert data["server_certfile"] is None
    assert data["server_keyfile"] is None
    assert data["trusted_proxies"] == []
    assert len(data["apikeys"]) >= 1
    for key in data["apikeys"]:
        assert _KEY_PATTERN.match(key)


# ---------------------------------------------------------------------------
# _collect_apikeys typed + auto-generate flow
# ---------------------------------------------------------------------------


def test_collect_apikeys_typed_and_auto_flow(monkeypatch):
    answers = [
        "",                # key length -> default 64
        "y",               # add another? yes
        "my-manual-key",   # typed key
        "y",               # add another? yes
        "",                # blank -> auto-generate
        "n",               # add another? no
    ]
    monkeypatch.setattr("sslpv.utils.interactive._prompt", _FakePrompt(answers))

    result = _collect_apikeys()

    assert len(result) == 3
    assert _KEY_PATTERN.match(result[0])
    assert result[1] == "my-manual-key"
    assert _KEY_PATTERN.match(result[2])
