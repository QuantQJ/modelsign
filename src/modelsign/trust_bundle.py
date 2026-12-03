"""Offline, root-authenticated current-authorization bundles."""

from __future__ import annotations
import base64
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from modelsign.crypto.keys import load_private_key, load_public_key
from modelsign.identity.canonical import canonical_json

MAX_BYTES = 1024 * 1024
PREFIX = b"modelsign-trust-bundle-v1\x00"


class PolicyError(ValueError):
    """Policy input or verification failed; never an invitation to fall back."""


def integer(value: Any, label: str) -> int:
    if type(value) is not int or not 0 <= value <= 2**53 - 1:
        raise PolicyError(f"{label} must be a nonnegative safe integer")
    return value


def identifier(value: Any, label: str) -> str:
    if (
        not isinstance(value, str)
        or not 1 <= len(value) <= 256
        or not value.isascii()
        or any(ord(c) < 33 or ord(c) > 126 for c in value)
    ):
        raise PolicyError(f"invalid {label}")
    return value


def instant(value: Any) -> datetime:
    if (
        not isinstance(value, str)
        or re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", value
        )
        is None
    ):
        raise PolicyError("invalid UTC timestamp")
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=timezone.utc
        )
    except ValueError as e:
        raise PolicyError("invalid UTC timestamp") from e


def decode(value: Any, length: int) -> bytes:
    try:
        raw = base64.b64decode(value, validate=True)
        if len(raw) != length or base64.b64encode(raw).decode() != value:
            raise ValueError("noncanonical encoding")
        return raw
    except Exception as e:
        raise PolicyError("invalid base64 key/signature") from e


def key_id(raw: bytes) -> str:
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise PolicyError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def strict_load(path: Path | str) -> dict:
    try:
        with Path(path).expanduser().open("rb") as stream:
            data = stream.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            raise PolicyError("JSON document exceeds 1 MiB")
        obj = json.loads(data, object_pairs_hook=_pairs)
        if not isinstance(obj, dict):
            raise PolicyError("expected a JSON object")
        canonical_json(
            obj
        )  # rejects nonfinite numbers, unsafe integers, invalid Unicode
        return obj
    except PolicyError:
        raise
    except Exception as e:
        raise PolicyError(f"could not read policy JSON: {e}") from e


def fields(obj: Any, expected: set[str], label: str) -> None:
    if not isinstance(obj, dict) or set(obj) != expected:
        raise PolicyError(f"invalid {label} fields")


def validate_payload(payload: dict) -> None:
    fields(
        payload,
        {
            "type",
            "schema_version",
            "issuer",
            "audience",
            "sequence",
            "issued_at",
            "expires_at",
            "keys",
        },
        "bundle",
    )
    if (
        payload["type"] != "modelsign-trust-bundle"
        or type(payload["schema_version"]) is not int
        or payload["schema_version"] not in (1, 2)
    ):
        raise PolicyError("unsupported bundle schema")
    identifier(payload["issuer"], "issuer")
    identifier(payload["audience"], "audience")
    integer(payload["sequence"], "sequence")
    issued = instant(payload["issued_at"])
    expires = instant(payload["expires_at"])
    if issued >= expires:
        raise PolicyError("empty bundle validity interval")
    entries = payload["keys"]
    if not isinstance(entries, list) or len(entries) > 1024:
        raise PolicyError("invalid bundle key list")
    seen = set()
    for entry in entries:
        fields(
            entry,
            {
                "key_id",
                "public_key",
                "valid_from",
                "valid_until",
                "revoked_at",
                "revocation_reason",
                "model_ids",
                "roles",
            }
            | ({"algorithm"} if payload["schema_version"] == 2 else set()),
            "key",
        )
        raw = publisher_bytes(publisher_key(entry))
        if entry["key_id"] != key_id(raw) or entry["key_id"] in seen:
            raise PolicyError("duplicate or inconsistent key ID")
        seen.add(entry["key_id"])
        if instant(entry["valid_from"]) >= instant(entry["valid_until"]):
            raise PolicyError("empty key validity interval")
        revoked, reason = entry["revoked_at"], entry["revocation_reason"]
        if revoked is None:
            if reason is not None:
                raise PolicyError("revocation reason without revocation")
        elif (
            reason not in ("key_compromise", "superseded", "administrative")
            or instant(revoked) > issued
        ):
            raise PolicyError("invalid revocation")
        models = entry["model_ids"]
        if not isinstance(models, list) or not 1 <= len(models) <= 1024:
            raise PolicyError("invalid model grants")
        for model in models:
            identifier(model, "model_id")
        if len(set(models)) != len(models):
            raise PolicyError("duplicate model grant")
        if entry["roles"] != ["model_signer"]:
            raise PolicyError("unsupported key role")
    try:
        if len(canonical_json(payload)) > MAX_BYTES - 256:
            raise PolicyError("bundle too large")
    except PolicyError:
        raise
    except Exception as e:
        raise PolicyError(f"invalid canonical bundle: {e}") from e


def issue_bundle(payload: dict, key: Ed25519PrivateKey | Path | str) -> dict:
    validate_payload(payload)
    private = key if isinstance(key, Ed25519PrivateKey) else load_private_key(Path(key))
    # Copy through canonical bytes so caller mutation cannot change what was signed.
    encoded = canonical_json(payload)
    return {
        "signed": json.loads(encoded),
        "signature": base64.b64encode(private.sign(PREFIX + encoded)).decode(),
    }


def verify_bundle(
    document: dict,
    root: Ed25519PublicKey | Path | str,
    issuer: str,
    audience: str,
    *,
    now: datetime | None = None,
    min_sequence: int = 0,
    max_age: int | None = None,
) -> dict:
    try:
        fields(document, {"signed", "signature"}, "envelope")
        payload = document["signed"]
        validate_payload(payload)
        public = (
            root if isinstance(root, Ed25519PublicKey) else load_public_key(Path(root))
        )
        public.verify(
            decode(document["signature"], 64), PREFIX + canonical_json(payload)
        )
        if payload["issuer"] != issuer or payload["audience"] != audience:
            raise PolicyError("bundle scope mismatch")
        current = now if now is not None else datetime.now(timezone.utc)
        issued = instant(payload["issued_at"])
        if not issued <= current < instant(payload["expires_at"]):
            raise PolicyError("bundle is not current")
        if payload["sequence"] < integer(min_sequence, "minimum bundle sequence"):
            raise PolicyError("bundle below sequence floor")
        if max_age is not None and (current - issued).total_seconds() > integer(
            max_age, "maximum trust age"
        ):
            raise PolicyError("bundle exceeds maximum age")
        return json.loads(canonical_json(payload))
    except PolicyError:
        raise
    except Exception as e:
        raise PolicyError(f"bundle verification failed: {type(e).__name__}") from e


def publisher_bytes(key) -> bytes:
    """Canonical publisher identity: raw Ed25519 or P-256 SPKI DER."""
    if isinstance(key, Ed25519PublicKey):
        return key.public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
    if isinstance(key, ec.EllipticCurvePublicKey) and isinstance(
        key.curve, ec.SECP256R1
    ):
        return key.public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    raise PolicyError("unsupported publisher algorithm")


def publisher_key(entry):
    algorithm = entry.get("algorithm", "ed25519")
    if algorithm == "ed25519":
        return Ed25519PublicKey.from_public_bytes(decode(entry["public_key"], 32))
    if algorithm == "ecdsa-p256":
        try:
            raw = decode(entry["public_key"], 91)
            key = serialization.load_der_public_key(raw)
            if publisher_bytes(key) != raw:
                raise PolicyError("noncanonical publisher key")
            return key
        except (ValueError, TypeError) as exc:
            raise PolicyError("invalid P-256 publisher key") from exc
    raise PolicyError("unsupported publisher algorithm")
