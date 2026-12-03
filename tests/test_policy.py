import json
from dataclasses import replace
from datetime import datetime, timezone
import pytest
from modelsign.api import sign_model, verify_model
from modelsign.crypto.keys import generate_keypair
from modelsign.trust_bundle import issue_bundle, PolicyError
from modelsign.policy import VerificationPolicy, initialize_policy_state
from test_trust_bundle import bundle_data, NOW


@pytest.fixture
def setup(tmp_path, tmp_keypair, bundle_data):
    root, rootpub = generate_keypair(tmp_path / "root")
    bundle = tmp_path / "bundle.json"
    bundle.write_text(json.dumps(issue_bundle(bundle_data, root)))
    policy = VerificationPolicy(
        trust_bundle=bundle,
        root_pubkey=rootpub,
        issuer="org",
        audience="prod",
        expected_model_id="org/model",
        state_path=tmp_path / "state",
    )
    initialize_policy_state(policy)
    model = tmp_path / "model.bin"
    model.write_bytes(b"model")

    def signed(version=12, model_id="org/model"):
        sign_model(
            model,
            card={"name": "test", "model_id": model_id, "security_version": version},
            key=tmp_keypair["private"],
        )

    signed()
    return model, policy, signed, bundle_data, root


def test_floor_and_state(setup, monkeypatch):
    monkeypatch.setattr("modelsign.policy.utcnow", lambda: NOW)
    model, policy, signed, _, _ = setup
    assert verify_model(model, policy=policy)
    signed(11)
    assert not verify_model(model, policy=policy)
    signed(13, "other")
    assert not verify_model(model, policy=policy)
    signed(12)
    assert verify_model(model, policy=policy)


def test_revocation_remembered_across_models(setup, monkeypatch):
    monkeypatch.setattr("modelsign.policy.utcnow", lambda: NOW)
    model, policy, signed, payload, root = setup
    original = policy.trust_bundle.read_bytes()
    payload["sequence"] = 13
    payload["keys"][0]["revoked_at"] = "2026-12-02T00:00:00Z"
    payload["keys"][0]["revocation_reason"] = "key_compromise"
    policy.trust_bundle.write_text(json.dumps(issue_bundle(payload, root)))
    assert not verify_model(model, policy=policy)
    policy.trust_bundle.write_bytes(original)
    result = verify_model(model, policy=replace(policy, expected_model_id="other"))
    assert not result and "rollback" in result.detail


def test_approval_failure_does_not_poison_model_floor(setup, monkeypatch):
    monkeypatch.setattr("modelsign.policy.utcnow", lambda: NOW)
    model, policy, signed, _, _ = setup
    signed(99)
    rejected = verify_model(
        model, policy=replace(policy, required_approval_roles=("release",))
    )
    assert not rejected
    assert json.loads(policy.state_path.read_text())["models"] == {}
    signed(12)
    assert verify_model(model, policy=policy)


def test_standalone_floor(tmp_model_file, tmp_keypair):
    sign_model(
        tmp_model_file,
        card={"name": "x", "model_id": "org/model", "security_version": 5},
        key=tmp_keypair["private"],
    )
    policy = VerificationPolicy(expected_model_id="org/model", min_security_version=6)
    assert not verify_model(tmp_model_file, pubkey=tmp_keypair["public"], policy=policy)
    assert verify_model(
        tmp_model_file,
        pubkey=tmp_keypair["public"],
        policy=replace(policy, min_security_version=5),
    )
    assert not verify_model(
        tmp_model_file,
        require_trusted=False,
        policy=replace(policy, min_security_version=5),
    )


def test_guard_requires_policy(setup, monkeypatch):
    from modelsign.guard import require_verified, LoadBlocked, _HubGuard

    monkeypatch.setattr("modelsign.policy.utcnow", lambda: NOW)
    model, policy, _, _, _ = setup
    assert require_verified(model, policy=policy)
    guard = _HubGuard(policy=policy, allow_unsigned=True)
    with pytest.raises(LoadBlocked):
        guard._unsigned(model)
    with pytest.raises(LoadBlocked):
        guard._check_oms(model, model)


def test_missing_state_and_timestamp_failure(setup, monkeypatch, tmp_path):
    monkeypatch.setattr("modelsign.policy.utcnow", lambda: NOW)
    model, policy, _, _, _ = setup
    missing = replace(policy, state_path=tmp_path / "missing")
    assert not verify_model(model, policy=missing)
    assert not missing.state_path.exists()
    result = verify_model(model, policy=policy, require_timestamp=True)
    assert not result
    state = json.loads(policy.state_path.read_text())
    assert state["bundle"]["sequence"] == 12 and state["models"] == {}


def test_invalid_signature_does_not_advance_model(setup, monkeypatch):
    monkeypatch.setattr("modelsign.policy.utcnow", lambda: NOW)
    model, policy, _, _, _ = setup
    model.write_bytes(b"bad")
    assert not verify_model(model, policy=policy)
    assert json.loads(policy.state_path.read_text())["models"] == {}


def test_same_version_changed_bytes_rejected(setup, monkeypatch, tmp_keypair):
    monkeypatch.setattr("modelsign.policy.utcnow", lambda: NOW)
    model, policy, signed, _, _ = setup
    assert verify_model(model, policy=policy)
    model.write_bytes(b"different")
    signed(12)
    assert not verify_model(model, policy=policy)
    signed(13)
    assert verify_model(model, policy=policy)


def test_authorized_key_rotation_preserves_floor(setup, monkeypatch, tmp_path):
    import base64
    from modelsign.crypto.keys import load_public_key, public_key_to_bytes
    from modelsign.trust_bundle import key_id

    monkeypatch.setattr("modelsign.policy.utcnow", lambda: NOW)
    model, policy, _, payload, root = setup
    assert verify_model(model, policy=policy)
    private, public = generate_keypair(tmp_path / "rotated")
    raw = public_key_to_bytes(load_public_key(public))
    entry = payload["keys"][0]
    entry["public_key"] = base64.b64encode(raw).decode()
    entry["key_id"] = key_id(raw)
    payload["sequence"] = 13
    policy.trust_bundle.write_text(json.dumps(issue_bundle(payload, root)))
    sign_model(
        model,
        card={"name": "test", "model_id": "org/model", "security_version": 11},
        key=private,
    )
    assert not verify_model(model, policy=policy)
    sign_model(
        model,
        card={"name": "test", "model_id": "org/model", "security_version": 12},
        key=private,
    )
    assert verify_model(model, policy=policy)


def test_wrong_explicit_key_and_wrong_scope(setup, monkeypatch, tmp_path):
    monkeypatch.setattr("modelsign.policy.utcnow", lambda: NOW)
    model, policy, _, _, _ = setup
    _, wrong = generate_keypair(tmp_path / "wrong")
    assert not verify_model(model, policy=policy, pubkey=wrong)
    assert not verify_model(model, policy=replace(policy, audience="wrong"))


@pytest.mark.parametrize(
    "field,value",
    [
        ("valid_until", "2026-12-03T00:00:00Z"),
        ("valid_from", "2026-12-03T00:00:01Z"),
        ("model_ids", ["wrong"]),
    ],
)
def test_unauthorized_key_rejected(setup, monkeypatch, field, value):
    monkeypatch.setattr("modelsign.policy.utcnow", lambda: NOW)
    model, policy, _, payload, root = setup
    payload["keys"][0][field] = value
    policy.trust_bundle.write_text(json.dumps(issue_bundle(payload, root)))
    assert not verify_model(model, policy=policy)


def test_loader_cannot_disable_local_coverage():
    from modelsign.guard import install

    policy = VerificationPolicy(expected_model_id="org/model", min_security_version=1)
    for options in [dict(cover_local=False), dict(allow_per_file=True)]:
        with pytest.raises(ValueError):
            install(policy=policy, **options)


from test_guard import fake_hub


def test_installed_hub_guard_enforces_floor(fake_hub, tmp_keypair):
    from modelsign import guard

    path = fake_hub.repo / "model.bin"
    path.write_bytes(b"weights")
    sign_model(
        path,
        card={"name": "test", "model_id": "org/model", "security_version": 2},
        key=tmp_keypair["private"],
    )
    guard.install(
        pubkey=tmp_keypair["public"],
        policy=VerificationPolicy(
            expected_model_id="org/model", min_security_version=3
        ),
        allow_unsigned=True,
    )
    with pytest.raises(guard.LoadBlocked):
        fake_hub.module.hf_hub_download("repo", "model.bin")
    path.unlink()
    (fake_hub.repo / "model.bin.sig").unlink()
    path.write_bytes(b"unsigned")
    with pytest.raises(guard.LoadBlocked):
        fake_hub.module.hf_hub_download("repo", "model.bin")


def test_bad_bundle_does_not_advance_trust_state(setup, monkeypatch):
    monkeypatch.setattr("modelsign.policy.utcnow", lambda: NOW)
    model, policy, _, _, _ = setup
    before = policy.state_path.read_bytes()
    document = json.loads(policy.trust_bundle.read_text())
    document["signed"]["sequence"] = 999
    policy.trust_bundle.write_text(json.dumps(document))
    assert not verify_model(model, policy=policy)
    assert policy.state_path.read_bytes() == before


def test_policy_file_rejects_duplicates_and_unknowns(tmp_path):
    from modelsign.policy import load_policy

    p = tmp_path / "policy.json"
    for text in ['{"min_approvals":1,"min_approvals":0}', '{"typo":true}']:
        p.write_text(text)
        with pytest.raises(PolicyError):
            load_policy(p)


from test_timestamps import tsa


def test_old_valid_timestamp_cannot_override_revocation(
    setup, monkeypatch, tmp_keypair, tsa
):
    from datetime import timedelta
    from modelsign.api import default_sig_path

    model, policy, _, payload, root = setup
    sign_model(
        model,
        card={"name": "test", "model_id": "org/model", "security_version": 12},
        key=tmp_keypair["private"],
        timestamp=tsa["url"],
        tsa_ca=tsa["ca"],
    )
    assert verify_model(
        model, pubkey=tmp_keypair["public"], require_timestamp=True, tsa_ca=tsa["ca"]
    )
    stamp = json.loads(default_sig_path(model).read_text())
    # The verified TSA token exists before a later issued revocation bundle.
    issued = datetime.now(timezone.utc) + timedelta(seconds=1)
    monkeypatch.setattr(
        "modelsign.policy.utcnow", lambda: issued + timedelta(seconds=1)
    )
    payload["issued_at"] = issued.strftime("%Y-%m-%dT%H:%M:%SZ")
    payload["expires_at"] = (issued + timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    payload["keys"][0]["valid_from"] = (issued - timedelta(days=1)).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    payload["keys"][0]["valid_until"] = (issued + timedelta(days=2)).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    payload["keys"][0]["revoked_at"] = payload["issued_at"]
    payload["keys"][0]["revocation_reason"] = "key_compromise"
    payload["sequence"] = 13
    policy.trust_bundle.write_text(json.dumps(issue_bundle(payload, root)))
    result = verify_model(
        model, policy=policy, require_timestamp=True, tsa_ca=tsa["ca"]
    )
    assert not result and "revoked" in result.detail


def test_bundle_changed_during_verification_cannot_commit(setup, monkeypatch):
    import modelsign.api as api
    from modelsign.policy import state_scope
    from modelsign.policy_state import accept_bundle
    from modelsign.trust_bundle import key_id

    monkeypatch.setattr("modelsign.policy.utcnow", lambda: NOW)
    model, policy, _, _, _ = setup
    original = api._verify_model

    def changed(*args, **kwargs):
        result = original(*args, **kwargs)
        accept_bundle(
            policy.state_path, state_scope(policy), 13, key_id(b"new accepted metadata")
        )
        return result

    monkeypatch.setattr(api, "_verify_model", changed)
    result = verify_model(model, policy=policy)
    assert not result and "changed concurrently" in result.detail
    assert json.loads(policy.state_path.read_text())["models"] == {}


def test_identity_only_api_and_state_version_requirement(
    tmp_model_file, tmp_keypair, tmp_path
):
    sign_model(
        tmp_model_file,
        card={"name": "x", "model_id": "org/model"},
        key=tmp_keypair["private"],
    )
    policy = VerificationPolicy(expected_model_id="org/model")
    assert verify_model(tmp_model_file, pubkey=tmp_keypair["public"], policy=policy)
    stateful = replace(policy, state_path=tmp_path / "state")
    initialize_policy_state(stateful, pubkey=tmp_keypair["public"])
    result = verify_model(tmp_model_file, pubkey=tmp_keypair["public"], policy=stateful)
    assert not result and result.error == "policy"


def test_policy_api_preserves_operational_and_malformed_errors(
    tmp_model_file, tmp_keypair
):
    from modelsign.api import VerifyError, default_sig_path

    policy = VerificationPolicy(expected_model_id="org/model")
    with pytest.raises(VerifyError):
        verify_model(tmp_model_file, policy=policy)
    default_sig_path(tmp_model_file).write_text("{broken")
    result = verify_model(tmp_model_file, policy=policy)
    assert not result and result.error == "malformed sig"
