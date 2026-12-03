import base64, json
from datetime import datetime, timezone
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from modelsign.crypto.keys import public_key_to_bytes
from modelsign.trust_bundle import (
    issue_bundle,
    verify_bundle,
    strict_load,
    key_id,
    PolicyError,
)

NOW = datetime(2026, 12, 3, tzinfo=timezone.utc)


@pytest.fixture
def bundle_data(tmp_keypair):
    raw = public_key_to_bytes(tmp_keypair["key"].public_key())
    return {
        "type": "modelsign-trust-bundle",
        "schema_version": 1,
        "issuer": "org",
        "audience": "prod",
        "sequence": 12,
        "issued_at": "2026-12-02T00:00:00Z",
        "expires_at": "2026-12-04T00:00:00Z",
        "keys": [
            {
                "key_id": key_id(raw),
                "public_key": base64.b64encode(raw).decode(),
                "valid_from": "2026-12-01T00:00:00Z",
                "valid_until": "2027-01-01T00:00:00Z",
                "revoked_at": None,
                "revocation_reason": None,
                "model_ids": ["org/model"],
                "roles": ["model_signer"],
            }
        ],
    }


def test_bundle_signature_and_scope(bundle_data):
    root = Ed25519PrivateKey.generate()
    doc = issue_bundle(bundle_data, root)
    assert (
        verify_bundle(doc, root.public_key(), "org", "prod", now=NOW)["sequence"] == 12
    )
    for key, issuer, audience in [
        (Ed25519PrivateKey.generate().public_key(), "org", "prod"),
        (root.public_key(), "other", "prod"),
        (root.public_key(), "org", "other"),
    ]:
        with pytest.raises(PolicyError):
            verify_bundle(doc, key, issuer, audience, now=NOW)
    doc["signed"]["sequence"] = 13
    with pytest.raises(PolicyError):
        verify_bundle(doc, root.public_key(), "org", "prod", now=NOW)


@pytest.mark.parametrize(
    "field,value",
    [
        ("sequence", True),
        ("sequence", 1.0),
        ("sequence", 2**53),
        ("sequence", -1),
        ("issuer", ""),
        ("unknown", 1),
        ("expires_at", "2026-02-30T00:00:00Z"),
    ],
)
def test_bad_schema(bundle_data, field, value):
    bundle_data[field] = value
    with pytest.raises(PolicyError):
        issue_bundle(bundle_data, Ed25519PrivateKey.generate())


def test_freshness(bundle_data):
    root = Ed25519PrivateKey.generate()
    doc = issue_bundle(bundle_data, root)
    for kw in [
        dict(min_sequence=13),
        dict(max_age=60),
        dict(now=datetime(2027, 1, 1, tzinfo=timezone.utc)),
        dict(now=datetime(2026, 1, 1, tzinfo=timezone.utc)),
    ]:
        opts = dict(now=NOW)
        opts.update(kw)
        with pytest.raises(PolicyError):
            verify_bundle(doc, root.public_key(), "org", "prod", **opts)


def test_duplicate_json_and_limits(tmp_path):
    p = tmp_path / "bundle"
    p.write_text('{"a":1,"a":2}')
    with pytest.raises(PolicyError):
        strict_load(p)
    p.write_bytes(b" " * (1024 * 1024 + 1))
    with pytest.raises(PolicyError):
        strict_load(p)


def test_identity_reserved_collision():
    from modelsign.identity.card import ModelCard, validate_card

    with pytest.raises(ValueError):
        validate_card(ModelCard(name="good", extra={"name": "bad"}))
    for value in [True, 1.0, -1, 2**53]:
        with pytest.raises(ValueError):
            validate_card(
                ModelCard(name="x", model_id="org/model", security_version=value)
            )


@pytest.mark.parametrize(
    "field,value",
    [
        ("key_id", []),
        ("model_ids", [{}]),
        ("revoked_at", 12),
        ("roles", "model_signer"),
    ],
)
def test_malformed_key_records_are_controlled(bundle_data, field, value):
    bundle_data["keys"][0][field] = value
    with pytest.raises(PolicyError):
        issue_bundle(bundle_data, Ed25519PrivateKey.generate())


def test_duplicate_key_and_revocation_reason(bundle_data):
    root = Ed25519PrivateKey.generate()
    bundle_data["keys"].append(dict(bundle_data["keys"][0]))
    with pytest.raises(PolicyError):
        issue_bundle(bundle_data, root)
    bundle_data["keys"].pop()
    bundle_data["keys"][0]["revocation_reason"] = "key_compromise"
    with pytest.raises(PolicyError):
        issue_bundle(bundle_data, root)


def test_model_card_preserves_positional_constructor():
    from modelsign.identity.card import ModelCard
    card = ModelCard('Example', 'transformer', 'base-model')
    assert card.architecture == 'transformer'
    assert card.base_model == 'base-model'
    assert card.model_id is None and card.security_version is None
