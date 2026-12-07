import base64
import json
from dataclasses import replace
import pytest
from cryptography.hazmat.primitives import serialization
from modelsign.oms import (
    export_bundle,
    verify_bundle,
    generate_ec_keypair,
    load_ec_public_key,
)
from modelsign.policy import VerificationPolicy, initialize_policy_state
from modelsign.crypto.keys import generate_keypair
from modelsign.trust_bundle import issue_bundle, key_id
from test_trust_bundle import bundle_data, NOW


@pytest.fixture
def oms_setup(tmp_path, bundle_data, monkeypatch):
    monkeypatch.setattr("modelsign.policy.utcnow", lambda: NOW)
    monkeypatch.setattr("modelsign.control.store.utcnow", lambda: NOW)
    priv, pub = generate_ec_keypair(tmp_path / "oms")
    root, rootpub = generate_keypair(tmp_path / "root")
    raw = load_ec_public_key(pub).public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    bundle_data["schema_version"] = 2
    bundle_data["keys"][0].update(
        algorithm="ecdsa-p256",
        public_key=base64.b64encode(raw).decode(),
        key_id=key_id(raw),
    )
    bundle = tmp_path / "trust.json"
    bundle.write_text(json.dumps(issue_bundle(bundle_data, root)))
    model = tmp_path / "model"
    model.mkdir()
    (model / "weights").write_bytes(b"weights")
    policy = VerificationPolicy(
        trust_bundle=bundle,
        root_pubkey=rootpub,
        issuer="org",
        audience="prod",
        expected_model_id="org/model",
        state_path=tmp_path / "state",
    )
    initialize_policy_state(policy)
    return model, priv, pub, policy, bundle_data, root


def test_oms_policy_signed_version_and_revocation(oms_setup):
    model, priv, pub, policy, payload, root = oms_setup
    export_bundle(
        model, key=priv, identity={"model_id": "org/model", "security_version": 2}
    )
    assert verify_bundle(model, model / "model.sig", pubkey=pub, policy=policy)
    export_bundle(
        model, key=priv, identity={"model_id": "org/model", "security_version": 1}
    )
    result = verify_bundle(model, model / "model.sig", pubkey=pub, policy=policy)
    assert not result and "rollback" in result.detail
    payload["sequence"] += 1
    payload["keys"][0].update(
        revoked_at=payload["issued_at"], revocation_reason="key_compromise"
    )
    policy.trust_bundle.write_text(json.dumps(issue_bundle(payload, root)))
    assert (
        "revoked"
        in verify_bundle(model, model / "model.sig", pubkey=pub, policy=policy).detail
    )


def test_oms_policy_rejects_missing_identity_and_ignored_weights(oms_setup):
    model, priv, pub, policy, _, _ = oms_setup
    export_bundle(model, key=priv)
    assert not verify_bundle(model, model / "model.sig", pubkey=pub, policy=policy)
    (model / "other").write_bytes(b"other")
    export_bundle(
        model,
        key=priv,
        ignore_paths=["weights"],
        identity={"model_id": "org/model", "security_version": 2},
    )
    assert not verify_bundle(model, model / "model.sig", pubkey=pub, policy=policy)


def test_oms_guard_policy(oms_setup):
    from modelsign.guard import _HubGuard, LoadBlocked

    model, priv, pub, policy, _, _ = oms_setup
    export_bundle(
        model, key=priv, identity={"model_id": "org/model", "security_version": 2}
    )
    guard = _HubGuard(oms_pubkey=pub, policy=policy)
    guard._check_oms(model, model / "model.sig")
    (model / "weights").write_bytes(b"tampered")
    with pytest.raises(LoadBlocked):
        guard._check_oms(model, model / "model.sig")


def test_oms_same_version_renamed_resource_rejected(oms_setup):
    model, priv, pub, policy, _, _ = oms_setup
    identity = {"model_id": "org/model", "security_version": 2}
    export_bundle(model, key=priv, identity=identity)
    assert verify_bundle(model, model / "model.sig", pubkey=pub, policy=policy)
    (model / "weights").rename(model / "renamed")
    export_bundle(model, key=priv, identity=identity)
    result = verify_bundle(model, model / "model.sig", pubkey=pub, policy=policy)
    assert not result and "version" in result.detail


def test_control_oms_binding_and_compat(oms_setup, tmp_path):
    import base64
    from modelsign.control.store import Store
    from modelsign.oms import pae_compat, load_ec_private_key
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives import hashes
    from modelsign.identity.canonical import canonical_json

    model, priv, pub, policy, payload, _ = oms_setup
    admin = Store.initialize(tmp_path / "fleet.db", policy.root_pubkey, "org", "prod")
    store = Store(tmp_path / "fleet.db")
    worker = store.add_token(admin, "worker", ["org/model"])
    store.publish(admin, json.loads(policy.trust_bundle.read_text()))
    store.set_rule(admin, "org/model", 0, False)

    def proof(bundle):
        return {
            "format": "oms",
            "bundle": bundle,
            "public_key": payload["keys"][0]["public_key"],
            "nonce": "nonce",
            "sequence": payload["sequence"],
            "bundle_digest": key_id(canonical_json(payload)),
        }

    bundle = export_bundle(
        model, key=priv, identity={"model_id": "org/model", "security_version": 2}
    )
    raw = base64.b64decode(bundle["dsseEnvelope"]["payload"])
    bundle["dsseEnvelope"]["signatures"][0]["sig"] = base64.b64encode(
        load_ec_private_key(priv).sign(pae_compat(raw), ec.ECDSA(hashes.SHA256()))
    ).decode()
    assert store.admit(worker, proof(bundle))["accepted"]
    (model / "weights").rename(model / "renamed")
    renamed = export_bundle(
        model, key=priv, identity={"model_id": "org/model", "security_version": 2}
    )
    from modelsign.trust_bundle import PolicyError

    with pytest.raises(PolicyError, match="version"):
        store.admit(worker, proof(renamed))
