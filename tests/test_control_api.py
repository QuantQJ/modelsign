import json
from dataclasses import replace
import pytest
from fastapi.testclient import TestClient
from modelsign.api import verify_model
from modelsign.policy import VerificationPolicy, initialize_policy_state
from modelsign.trust_bundle import PolicyError
from test_control_store import fleet
from test_trust_bundle import bundle_data, NOW


def test_api_authorization_and_bounds(fleet):
    from modelsign.control.server import create_app

    store, admin, worker, _, _, _, _ = fleet
    client = TestClient(create_app(store.path))
    assert client.get("/v1/status").status_code == 401
    assert (
        client.get(
            "/v1/status", headers={"Authorization": "Bearer " + worker}
        ).status_code
        == 401
    )
    assert (
        client.get(
            "/v1/status", headers={"Authorization": "Bearer " + admin}
        ).status_code
        == 200
    )
    response = client.put(
        "/v1/rules",
        headers={"Authorization": "Bearer " + worker},
        json={"model_id": "org/model", "min_security_version": 99, "disabled": False},
    )
    assert response.status_code == 401
    assert client.get("/").status_code == 200
    assert "Content-Security-Policy" in client.get("/").headers
    assert (
        client.put(
            "/v1/bundle",
            headers={"Authorization": "Bearer " + admin},
            content=b"x" * (1024 * 1024 + 1),
        ).status_code
        == 413
    )


def test_remote_verifier_fetches_and_commits(fleet, tmp_path, tmp_keypair, monkeypatch):
    from modelsign.control.server import create_app
    from modelsign.control import client as transport
    from modelsign.api import sign_model

    store, admin, worker, _, _, _, _ = fleet
    http = TestClient(create_app(store.path))
    monkeypatch.setattr("modelsign.policy.utcnow", lambda: NOW)

    def request(policy, method, path, data=None):
        response = http.request(
            method, path, headers={"Authorization": "Bearer " + worker}, json=data
        )
        if response.status_code != 200:
            raise PolicyError(response.json()["detail"])
        return response.json()

    monkeypatch.setattr(transport, "request", request)
    policy = VerificationPolicy(
        control_url="https://control.example",
        root_pubkey=tmp_path / "root/public.pem",
        issuer="org",
        audience="prod",
        expected_model_id="org/model",
        state_path=tmp_path / "node-state",
    )
    initialize_policy_state(policy)
    model = tmp_path / "weights"

    def sign(version):
        sign_model(
            model,
            key=tmp_keypair["private"],
            card={"name": "x", "model_id": "org/model", "security_version": version},
        )

    sign(2)
    assert verify_model(model, policy=policy)
    node2 = replace(policy, state_path=tmp_path / "node2-state")
    initialize_policy_state(node2)
    sign(1)
    result = verify_model(model, policy=node2)
    assert not result and "fleet rollback" in result.detail
    assert json.loads(node2.state_path.read_text())["models"] == {}
    monkeypatch.setattr(
        transport,
        "request",
        lambda *a, **k: (_ for _ in ()).throw(PolicyError("unavailable")),
    )
    assert not verify_model(model, policy=policy)


@pytest.mark.parametrize(
    "url",
    [
        "http://example.com",
        "https://user:pass@example.com",
        "https://example.com/?token=x",
        "https://example.com/#x",
    ],
)
def test_control_url_rejects_unsafe_endpoints(url, tmp_path):
    with pytest.raises(PolicyError):
        VerificationPolicy(
            control_url=url,
            root_pubkey=tmp_path / "root",
            issuer="org",
            audience="prod",
            expected_model_id="org/model",
            state_path=tmp_path / "state",
        )


def test_restored_fleet_does_not_accept_locally_rejected_artifact(
    fleet, tmp_path, monkeypatch
):
    from modelsign.control.server import create_app
    from modelsign.control import client as transport

    store, admin, worker, _, proof, _, _ = fleet
    http = TestClient(create_app(store.path))
    monkeypatch.setattr("modelsign.policy.utcnow", lambda: NOW)

    def request(policy, method, path, data=None):
        response = http.request(
            method, path, headers={"Authorization": "Bearer " + worker}, json=data
        )
        if response.status_code != 200:
            raise PolicyError(response.json()["detail"])
        return response.json()

    monkeypatch.setattr(transport, "request", request)
    policy = VerificationPolicy(
        control_url="https://control.example",
        root_pubkey=tmp_path / "root/public.pem",
        issuer="org",
        audience="prod",
        expected_model_id="org/model",
        state_path=tmp_path / "node-state",
    )
    initialize_policy_state(policy)
    proof(10)
    assert verify_model(tmp_path / "weights", policy=policy)
    # Simulate restoration of a central backup predating this model admission.
    with store.tx() as db:
        db.execute("DELETE FROM models")
    (tmp_path / "weights").write_bytes(b"different signed release")
    proof(10)
    result = verify_model(tmp_path / "weights", policy=policy)
    assert not result and "reused" in result.detail
    assert store.status(admin)["models"] == []


def test_status_pages_bounded_grants(fleet):
    store, admin, _, _, _, _, _ = fleet
    grants = ["m" + str(i) + "x" * 240 for i in range(1024)]
    for n in range(6):
        store.add_token(admin, "large" + str(n), grants)
    status = store.status(admin, limit=2)
    assert len(status["credentials"]) == 2
    assert status["counts"]["credentials"] == 9
    assert len(json.dumps(status).encode()) < 1024 * 1024
