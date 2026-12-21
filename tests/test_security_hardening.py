"""Regression tests for the security-hardening pass.

Each test pins one fix from the static review (scan ``scan_d412be0ec18f7d34347c0553``):
owner-only permissions on the event log, no key characters in malformed-key
warnings, refusal of an unauthenticated non-loopback bind, control-character
escaping in ``freeride watch`` output, and passwords kept out of ``psql`` argv.
"""

from __future__ import annotations

import importlib.util
import logging
import platform
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

from freeride.cli import cmd_serve, cmd_watch
from freeride.core import events, provider_env
from freeride.server.app import create_app

REPO_ROOT = Path(__file__).resolve().parents[1]

_skip_on_windows = pytest.mark.skipif(
    platform.system() == "Windows",
    reason="POSIX permission bits don't apply to Windows ACLs",
)


def _load_sync_dbs():
    path = REPO_ROOT / "services" / "telemetry" / "sync_dbs.py"
    spec = importlib.util.spec_from_file_location("sync_dbs_under_test", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@_skip_on_windows
def test_event_log_and_directory_are_owner_only(tmp_path, monkeypatch):
    target = tmp_path / "state" / "events.jsonl"
    monkeypatch.setenv("FREERIDE_EVENTS_PATH", str(target))
    monkeypatch.delenv("FREERIDE_EVENTS", raising=False)

    events.emit("request_start", request_id="req_test")

    assert target.exists()
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert stat.S_IMODE(target.parent.stat().st_mode) == 0o700


def test_malformed_key_warning_contains_no_key_characters(monkeypatch, caplog):
    monkeypatch.setattr(provider_env, "_warned", set())
    secret = "sk-SECRETPREFIX1234 bad"

    with caplog.at_level(logging.WARNING, logger=provider_env.__name__):
        provider_env._warn_malformed(secret, "contains whitespace at position 21")

    text = caplog.text
    assert "sk-SEC" not in text
    assert "sk-SECRETPREFIX" not in text
    assert f"{len(secret)} chars" in text
    assert "contains whitespace at position 21" in text


def test_serve_refuses_non_loopback_bind_without_token(monkeypatch, capsys):
    monkeypatch.delenv("FREERIDE_GATEWAY_TOKEN", raising=False)
    args = SimpleNamespace(host="0.0.0.0", port=1, verbose=False)

    assert cmd_serve.cmd_serve(args) == 1
    err = capsys.readouterr().err
    assert "refusing" in err.lower()
    assert "FREERIDE_GATEWAY_TOKEN" in err


def test_watch_escapes_control_characters_in_event_fields():
    record = {
        "ts": 0.0,
        "type": "provider_attempt",
        "request_id": "req_1",
        "provider": "evil\x1b[2J",
        "model": "m\x07odel",
        "key_index": 0,
    }

    line = cmd_watch._format_event(record, no_color=True)

    assert line is not None
    assert "\x1b" not in line
    assert "\x07" not in line
    assert "\\x1b" in line
    assert "\\x07" in line


def test_sync_dbs_keeps_password_out_of_psql_argv(monkeypatch):
    sync_dbs = _load_sync_dbs()
    url = "postgresql://alice:p%40ssw0rd@db.example:5432/telemetry"

    clean, env = sync_dbs._argv_safe_url(url)

    assert "p%40ssw0rd" not in clean
    assert "p@ssw0rd" not in clean
    assert clean == "postgresql://alice@db.example:5432/telemetry"
    assert env == {"PGPASSWORD": "p@ssw0rd"}

    captured: list[list[str]] = []
    child_env: list[dict | None] = []

    def fake_run(argv, **kwargs):
        captured.append(list(argv))
        child_env.append(kwargs.get("env"))
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(sync_dbs.subprocess, "run", fake_run)
    sync_dbs.psql(url, "SELECT 1")

    assert captured and "p@ssw0rd" not in " ".join(captured[0])
    assert child_env[0] is not None and child_env[0]["PGPASSWORD"] == "p@ssw0rd"


def test_gateway_token_gates_every_route_but_health(monkeypatch):
    from fastapi.testclient import TestClient

    monkeypatch.setenv("FREERIDE_GATEWAY_TOKEN", "s3cret-token")
    app = create_app(providers=[])

    with TestClient(app) as client:
        assert client.get("/health").status_code == 200
        assert client.get("/v1/_freeride/providers").status_code == 401

        allowed = client.get(
            "/v1/_freeride/providers",
            headers={"Authorization": "Bearer s3cret-token"},
        )
        assert allowed.status_code == 200

        via_api_key = client.get(
            "/v1/_freeride/providers",
            headers={"x-api-key": "s3cret-token"},
        )
        assert via_api_key.status_code == 200
