"""Append-only event log for `freeride watch` and post-hoc debugging.

Events are written as JSONL lines to ``~/.freeride/events.jsonl`` while
``freeride serve`` is running. ``freeride watch`` tails the file and
pretty-prints transitions in real time. The file is opt-out (set
``FREERIDE_EVENTS=0``) and rotates aggressively so disk usage stays
bounded.

Privacy: events deliberately exclude prompts, completions, full model
ids, and key material. Only the provider name, key index, model id (the
catalog-level id, not user content), error kind, and timings.
"""

from __future__ import annotations

import json
import logging
import os
import threading
import time
import uuid
from pathlib import Path
from typing import Any


logger = logging.getLogger(__name__)


# 1 MiB cap with a single rotation slot. Worst-case ~2 MiB on disk.
_MAX_BYTES = 1 * 1024 * 1024
_BACKUP_SUFFIX = ".1"

_DEFAULT_PATH = Path.home() / ".freeride" / "events.jsonl"
_LOCK = threading.Lock()


def _enabled() -> bool:
    """Events default ON; opt out via ``FREERIDE_EVENTS=0``."""
    val = os.environ.get("FREERIDE_EVENTS", "").strip().lower()
    return val not in ("0", "false", "no", "off")


def _path() -> Path:
    """Allow tests to point at a tmp file via ``FREERIDE_EVENTS_PATH``."""
    override = os.environ.get("FREERIDE_EVENTS_PATH", "").strip()
    return Path(override) if override else _DEFAULT_PATH


def new_request_id() -> str:
    """Short opaque id correlating a multi-event request flow."""
    return f"req_{uuid.uuid4().hex[:8]}"


def emit(event_type: str, **fields: Any) -> None:
    """Append one event line. Best-effort; never raises."""
    if not _enabled():
        return
    record: dict[str, Any] = {
        "ts": round(time.time(), 3),
        "type": event_type,
    }
    record.update(fields)
    try:
        path = _path()
        with _LOCK:
            path.parent.mkdir(parents=True, exist_ok=True)
            _tighten_permissions(path.parent, 0o700)
            _maybe_rotate(path)
            fd = os.open(str(path), os.O_CREAT | os.O_WRONLY | os.O_APPEND, 0o600)
            _tighten_permissions(path, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, separators=(",", ":")) + "\n")
    except Exception:
        # Event-logging must never break a real request. Log once and move on.
        logger.debug("event emit failed; continuing", exc_info=True)


def _tighten_permissions(path: Path, mode: int) -> None:
    """Best-effort chmod so the event log and ``~/.freeride`` stay owner-only.

    The log carries credential fingerprints and request metadata, so it must
    not inherit the process umask the way a plain ``open()`` would. Failures
    (e.g. read-only or exotic filesystems) are non-fatal: the write path is
    already best-effort and must never break a request.
    """
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def _maybe_rotate(path: Path) -> None:
    """When the active file exceeds ``_MAX_BYTES``, move it to ``.1`` and
    start fresh. Single-backup rotation; we don't keep history.
    """
    try:
        size = path.stat().st_size
    except FileNotFoundError:
        return
    if size < _MAX_BYTES:
        return
    backup = path.with_name(path.name + _BACKUP_SUFFIX)
    try:
        if backup.exists():
            backup.unlink()
        path.rename(backup)
    except Exception:
        # If rotation fails, fall back to truncating in place so we don't
        # grow without bound.
        try:
            path.write_text("")
        except Exception:
            pass
