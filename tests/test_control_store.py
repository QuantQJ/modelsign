import json
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
import pytest
from modelsign.api import sign_model
from modelsign.crypto.keys import generate_keypair
from modelsign.identity.canonical import canonical_json
from modelsign.trust_bundle import issue_bundle, key_id, PolicyError
from test_trust_bundle import bundle_data, NOW


@pytest.fixture
def fleet(tmp_path, tmp_keypair, bundle_data, monkeypatch):
    from modelsign.control.store import Store

    monkeypatch.setattr("modelsign.control.store.utcnow", lambda: NOW)
    root, rootpub = generate_keypair(tmp_path / "root")
    admin = Store.initialize(tmp_path / "fleet.db", rootpub, "org", "prod")
    store = Store(tmp_path / "fleet.db")
    worker = store.add_token(admin, "node-a", ["org/model"])
    other = store.add_token(admin, "node-b", ["org/model"])
    doc = issue_bundle(bundle_data, root)
    store.publish(admin, doc)
    store.set_rule(admin, "org/model", 0, False)
    model = tmp_path / "weights"
    model.write_bytes(b"weights")

    def proof(version):
        sig = sign_model(
            model,
            key=tmp_keypair["private"],
            card={"name": "x", "model_id": "org/model", "security_version": version},
        )
        return {
            "format": "modelsign",
            "kind": "file",
            "name": model.name,
            "sha256": sig.sha256,
            "identity": sig.identity,
            "signature": sig.signature,
            "public_key": sig.public_key,
            "sequence": bundle_data["sequence"],
            "bundle_digest": key_id(canonical_json(bundle_data)),
            "nonce": "test-nonce",
        }

    return store, admin, worker, other, proof, bundle_data, root


def test_fleet_across_workers_and_restart(fleet):
    from modelsign.control.store import Store

    store, admin, a, b, proof, _, _ = fleet
    assert store.admit(a, proof(4))["accepted"]
    with pytest.raises(PolicyError, match="rollback"):
        Store(store.path).admit(b, proof(3))
    assert store.admit(b, proof(4))["accepted"]
    store.set_rule(admin, "org/model", 5, False)
    with pytest.raises(PolicyError, match="floor"):
        store.admit(a, proof(4))


def test_worker_cannot_admin_or_poison_unsigned_version(fleet):
    store, admin, a, b, proof, _, _ = fleet
    with pytest.raises(PolicyError):
        store.set_rule(a, "org/model", 999, False)
    attack = proof(1)
    attack["identity"]["security_version"] = 999
    with pytest.raises(PolicyError):
        store.admit(a, attack)
    assert store.admit(b, proof(1))["accepted"]
    store.revoke_token(admin, "node-a")
    with pytest.raises(PolicyError, match="credential"):
        store.admit(a, proof(1))


def test_bundle_revocation_race(fleet):
    store, admin, a, b, proof, payload, root = fleet
    pending = proof(1)
    payload["sequence"] += 1
    payload["keys"][0].update(
        revoked_at=payload["issued_at"], revocation_reason="key_compromise"
    )
    store.publish(admin, issue_bundle(payload, root))
    with pytest.raises(PolicyError, match="bundle"):
        store.admit(a, pending)
    with pytest.raises(PolicyError, match="revoked"):
        store.admit(b, proof(1))


def test_concurrent_fleet_admissions(fleet):
    store, _, a, b, proof, _, _ = fleet
    high, low = proof(9), proof(8)

    def attempt(pair):
        try:
            return store.admit(*pair)["accepted"]
        except PolicyError:
            return False

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(attempt, [(a, high), (b, low)]))
    assert outcomes[0]
    with pytest.raises(PolicyError, match="rollback"):
        store.admit(b, low)


def test_database_loss_never_reinitializes(fleet):
    from modelsign.control.store import Store

    store, _, _, _, _, _, _ = fleet
    store.path.unlink()
    with pytest.raises((PolicyError, OSError)):
        Store(store.path)


def test_native_unicode_filename_proof(fleet, tmp_path, tmp_keypair):
    store, _, worker, _, proof, _, _ = fleet
    base = proof(1)
    model = tmp_path / "模型.bin"
    model.write_bytes(b"unicode filename")
    signed = sign_model(
        model,
        key=tmp_keypair["private"],
        card={"name": "x", "model_id": "org/model", "security_version": 1},
    )
    base.update(
        name=model.name,
        sha256=signed.sha256,
        signature=signed.signature,
        identity=signed.identity,
    )
    assert store.admit(worker, base)["accepted"]
