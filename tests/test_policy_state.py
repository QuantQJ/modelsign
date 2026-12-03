from modelsign.trust_bundle import key_id


def D(value):
    return key_id(value.encode())


import json, multiprocessing
import pytest
from modelsign.policy_state import initialize_state, accept_bundle, commit_model
from modelsign.trust_bundle import PolicyError

SCOPE = {"authority": "sha256:" + "a" * 64, "issuer": "org", "audience": "prod"}


def test_state_rollback_and_equivocation(tmp_path):
    p = tmp_path / "state.json"
    with pytest.raises(PolicyError):
        accept_bundle(p, SCOPE, 1, D("a"))
    initialize_state(p, SCOPE, {"org/model": 3}, 2)
    with pytest.raises(PolicyError):
        initialize_state(p, SCOPE, {}, 0)
    accept_bundle(p, SCOPE, 2, D("b"))
    with pytest.raises(PolicyError):
        accept_bundle(p, SCOPE, 1, D("a"))
    with pytest.raises(PolicyError):
        accept_bundle(p, SCOPE, 2, D("different"))
    commit_model(p, SCOPE, "org/model", 3, D("content"), (2, D("b")))
    for version, binding in [(2, D("content")), (3, D("different"))]:
        with pytest.raises(PolicyError):
            commit_model(p, SCOPE, "org/model", version, binding, (2, D("b")))
    accept_bundle(p, SCOPE, 3, D("new"))
    with pytest.raises(PolicyError):
        commit_model(p, SCOPE, "org/other", 99, D("new"), (2, D("b")))
    assert "org/other" not in json.loads(p.read_text())["models"]


def test_corruption_and_scope(tmp_path):
    p = tmp_path / "state"
    initialize_state(p, SCOPE, {}, 0)
    with pytest.raises(PolicyError):
        accept_bundle(p, dict(SCOPE, audience="other"), 1, D("a"))
    p.write_text("{}")
    with pytest.raises(PolicyError):
        accept_bundle(p, SCOPE, 1, D("a"))


def writer(path, version):
    try:
        commit_model(path, SCOPE, "org/model", version, D(str(version)), None)
    except PolicyError:
        pass


def test_process_race_is_monotonic(tmp_path):
    p = tmp_path / "state"
    initialize_state(p, SCOPE, {}, 0)
    ctx = multiprocessing.get_context("spawn")
    workers = [ctx.Process(target=writer, args=(p, n)) for n in range(1, 9)]
    for w in workers:
        w.start()
    for w in workers:
        w.join(10)
        assert w.exitcode == 0
    assert json.loads(p.read_text())["models"]["org/model"]["version"] == 8


def test_write_failure_preserves_state(tmp_path, monkeypatch):
    import modelsign.policy_state as state

    p = tmp_path / "state"
    initialize_state(p, SCOPE, {}, 0)
    original = p.read_bytes()

    def fail(*args):
        raise OSError("disk failure")

    monkeypatch.setattr(state.os, "replace", fail)
    with pytest.raises(PolicyError):
        accept_bundle(p, SCOPE, 1, D("new"))
    assert p.read_bytes() == original


def test_explicit_reset_backs_up_and_records_reason(tmp_path):
    from modelsign.policy_state import reset_state

    p = tmp_path / "state"
    backup = tmp_path / "backup.json"
    initialize_state(p, SCOPE, {"org/model": 12}, 4)
    with pytest.raises(PolicyError):
        reset_state(p, SCOPE, {}, 0, backup, "")
    reset_state(p, SCOPE, {"org/model": 5}, 2, backup, "approved recovery")
    record = json.loads(backup.read_text())
    assert record["reason"] == "approved recovery"
    assert record["previous_state"]["models"]["org/model"]["version"] == 12
    assert json.loads(p.read_text())["models"]["org/model"]["version"] == 5
    with pytest.raises(PolicyError):
        reset_state(p, SCOPE, {}, 0, backup, "again")


@pytest.mark.parametrize("record", ["bundle", "model"])
def test_corrupt_digest_is_not_repaired_by_accepting_later_state(tmp_path, record):
    p = tmp_path / "state"
    initialize_state(p, SCOPE, {}, 0)
    data = json.loads(p.read_text())
    if record == "bundle":
        data["bundle"] = {"sequence": 1, "digest": "corrupted!"}
    else:
        data["models"]["org/model"] = {"version": 1, "binding": "corrupted!"}
    p.write_text(json.dumps(data))
    original = p.read_bytes()
    with pytest.raises(PolicyError):
        accept_bundle(p, SCOPE, 2, D("new"))
    with pytest.raises(PolicyError):
        commit_model(p, SCOPE, "org/model", 2, D("new"), None)
    assert p.read_bytes() == original


def test_readonly_identical_state_still_fails(tmp_path):
    p = tmp_path / "state"
    initialize_state(p, SCOPE, {}, 0)
    accept_bundle(p, SCOPE, 1, D("a"))
    p.chmod(0o400)
    try:
        with pytest.raises(PolicyError):
            accept_bundle(p, SCOPE, 1, D("a"))
    finally:
        p.chmod(0o600)


@pytest.mark.parametrize("failure_at", [1, 2])
def test_fsync_failure_never_returns_success(tmp_path, monkeypatch, failure_at):
    import modelsign.policy_state as state

    p = tmp_path / "state"
    initialize_state(p, SCOPE, {}, 0)
    original = p.read_bytes()
    real = state.os.fsync
    calls = 0

    def fail(fd):
        nonlocal calls
        calls += 1
        if calls == failure_at:
            raise OSError("simulated fsync failure")
        return real(fd)

    monkeypatch.setattr(state.os, "fsync", fail)
    with pytest.raises(PolicyError):
        accept_bundle(p, SCOPE, 2, D("new"))
    if failure_at == 1:
        assert p.read_bytes() == original
    else:
        assert json.loads(p.read_text())["bundle"]["sequence"] == 2
    # A directory-fsync error after replacement reports failure; it never lowers state.


@pytest.mark.parametrize("operation", ["bundle", "model"])
def test_configured_lock_wait_survives_slow_admission(tmp_path, monkeypatch, operation):
    import fcntl
    import modelsign.policy_state as state

    path = tmp_path / "state"
    initialize_state(path, SCOPE, {})
    clock = [0.0]

    def flock(fd, flags):
        if clock[0] < 15:
            raise BlockingIOError()

    monkeypatch.setattr(fcntl, "flock", flock)
    monkeypatch.setattr(state.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(
        state.time, "sleep", lambda delay: clock.__setitem__(0, clock[0] + 1)
    )
    if operation == "bundle":
        accept_bundle(path, SCOPE, 1, D("bundle"), lock_timeout=40)
    else:
        commit_model(path, SCOPE, "org/model", 1, D("model"), None, lock_timeout=40)
    assert clock[0] == 15
