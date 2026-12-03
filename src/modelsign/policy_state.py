"""Explicitly initialized, locked high-water marks for cooperating POSIX processes."""

from __future__ import annotations
from contextlib import contextmanager
from typing import Callable
import os
import re
from pathlib import Path
import tempfile
import time
from modelsign.trust_bundle import (
    PolicyError,
    strict_load,
    integer,
    identifier,
    fields,
    MAX_BYTES,
)
from modelsign.identity.canonical import canonical_json


@contextmanager
def _locked(path: Path, timeout: int = 10):
    try:
        import fcntl
    except ImportError as e:
        raise PolicyError("persistent policy state requires POSIX flock support") from e
    fd = None
    try:
        if path.is_symlink():
            raise PolicyError("state must not be a symlink")
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(path) + ".lock", flags, 0o600)
        deadline = time.monotonic() + timeout
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise PolicyError("policy state lock timed out")
                time.sleep(0.02)
        yield
    except PolicyError:
        raise
    except Exception as e:
        raise PolicyError(f"policy state failed: {e}") from e
    finally:
        if fd is not None:
            os.close(fd)


def _write(path: Path, data: dict) -> None:
    encoded = canonical_json(data)
    if len(encoded) > MAX_BYTES:
        raise PolicyError("policy state exceeds 1 MiB")
    fd, temp = tempfile.mkstemp(prefix=".modelsign-state-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def _digest(value, label):
    if (
        not isinstance(value, str)
        or re.fullmatch(r"sha256:[0-9a-f]{64}", value) is None
    ):
        raise PolicyError(f"invalid {label}")


def _read(path: Path, scope: dict) -> dict:
    if not os.access(path, os.W_OK) or not os.access(path.parent, os.W_OK):
        raise PolicyError("policy state or its directory is not writable")
    if path.is_symlink():
        raise PolicyError("state must not be a symlink")
    state = strict_load(path)
    fields(state, {"schema_version", "scope", "bundle", "models"}, "state")
    if (
        type(state["schema_version"]) is not int
        or state["schema_version"] != 1
        or state["scope"] != scope
    ):
        raise PolicyError("state version or authority scope mismatch")
    fields(state["bundle"], {"sequence", "digest"}, "bundle state")
    integer(state["bundle"]["sequence"], "stored sequence")
    if state["bundle"]["digest"] is not None:
        _digest(state["bundle"]["digest"], "stored bundle digest")
    if not isinstance(state["models"], dict):
        raise PolicyError("corrupt model state")
    for model, record in state["models"].items():
        identifier(model, "model_id")
        fields(record, {"version", "binding"}, "model state")
        integer(record["version"], "stored security version")
        if record["binding"] is not None:
            _digest(record["binding"], "stored model binding")
    return state


def initialize_state(
    path: Path | str, scope: dict, model_floors: dict[str, int], bundle_floor: int = 0
) -> None:
    """Create once. The parent directory must already exist; never reset implicitly."""
    target = Path(path).expanduser().absolute()
    integer(bundle_floor, "bundle floor")
    for model, version in model_floors.items():
        identifier(model, "model_id")
        integer(version, "model floor")
    with _locked(target):
        if target.exists():
            raise PolicyError("policy state already exists")
        _write(
            target,
            {
                "schema_version": 1,
                "scope": dict(scope),
                "bundle": {"sequence": bundle_floor, "digest": None},
                "models": {
                    model: {"version": version, "binding": None}
                    for model, version in model_floors.items()
                },
            },
        )


def accept_bundle(
    path: Path | str, scope: dict, sequence: int, digest: str, *, lock_timeout: int = 10
) -> None:
    target = Path(path).expanduser().absolute()
    integer(sequence, "bundle sequence")
    _digest(digest, "bundle digest")
    with _locked(target, lock_timeout):
        state = _read(target, scope)
        old = state["bundle"]
        if sequence < old["sequence"]:
            raise PolicyError("bundle sequence rollback")
        if sequence == old["sequence"] and old["digest"] not in (None, digest):
            raise PolicyError("bundle sequence equivocation")
        if old != {"sequence": sequence, "digest": digest}:
            state["bundle"] = {"sequence": sequence, "digest": digest}
            _write(target, state)


def commit_model(
    path: Path | str,
    scope: dict,
    model_id: str,
    version: int,
    binding: str,
    bundle: tuple[int, str] | None,
    *,
    before_commit: Callable[[], None] | None = None,
    lock_timeout: int = 10,
) -> None:
    target = Path(path).expanduser().absolute()
    integer(version, "security version")
    _digest(binding, "model binding")
    if bundle is not None:
        integer(bundle[0], "bundle sequence")
        _digest(bundle[1], "bundle digest")
    identifier(model_id, "model_id")
    with _locked(target, lock_timeout):
        state = _read(target, scope)
        if bundle is not None and state["bundle"] != {
            "sequence": bundle[0],
            "digest": bundle[1],
        }:
            raise PolicyError("trust bundle changed concurrently; refresh and retry")
        old = state["models"].get(model_id)
        if old is not None:
            if version < old["version"]:
                raise PolicyError("model security version rollback")
            if version == old["version"] and old["binding"] not in (None, binding):
                raise PolicyError(
                    "model version reused with different content or identity"
                )
        if before_commit is not None:
            before_commit()
        record = {"version": version, "binding": binding}
        if old != record:
            state["models"][model_id] = record
            _write(target, state)


def reset_state(
    path: Path | str,
    scope: dict,
    model_floors: dict[str, int],
    bundle_floor: int,
    backup: Path | str,
    reason: str,
) -> None:
    """Explicit administrative downgrade/recovery, with an exclusive audit backup."""
    if not isinstance(reason, str) or not reason.strip() or len(reason) > 1024:
        raise PolicyError("reset requires a nonempty reason up to 1024 characters")
    integer(bundle_floor, "bundle floor")
    for model, version in model_floors.items():
        identifier(model, "model_id")
        integer(version, "model floor")
    target = Path(path).expanduser().absolute()
    backup_path = Path(backup).expanduser().absolute()
    with _locked(target):
        previous = _read(target, scope)
        record = canonical_json({"reason": reason, "previous_state": previous})
        fd = os.open(backup_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(record)
            stream.flush()
            os.fsync(stream.fileno())
        directory = os.open(backup_path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
        _write(
            target,
            {
                "schema_version": 1,
                "scope": dict(scope),
                "bundle": {"sequence": bundle_floor, "digest": None},
                "models": {
                    model: {"version": version, "binding": None}
                    for model, version in model_floors.items()
                },
            },
        )
