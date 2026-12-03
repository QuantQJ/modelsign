"""Serialized fleet state on a single durable local SQLite database."""

from __future__ import annotations

import base64
from contextlib import contextmanager
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from modelsign.crypto.keys import load_public_key, public_key_to_bytes
from modelsign.crypto.sign import build_dir_message, build_file_message_v2
from modelsign.identity.canonical import canonical_json
from modelsign.trust_bundle import (
    PolicyError,
    MAX_BYTES,
    decode,
    fields,
    identifier,
    instant,
    integer,
    key_id,
    publisher_key,
    publisher_bytes,
    verify_bundle,
)


def utcnow():
    return datetime.now(timezone.utc)


def token_hash(token):
    if not isinstance(token, str) or not 32 <= len(token) <= 256:
        raise PolicyError("invalid credential")
    return key_id(token.encode())


def bounded(value):
    encoded = canonical_json(value)
    if len(encoded) > MAX_BYTES:
        raise PolicyError("request exceeds 1 MiB")
    return encoded.decode()


def proof_identity(proof, public):
    """Authenticate a publisher claim without receiving model weights."""
    if proof.get("format") == "modelsign":
        if not isinstance(public, Ed25519PublicKey):
            raise PolicyError("publisher algorithm mismatch")
        identity = proof["identity"]
        sha = proof["sha256"]
        if (
            not isinstance(identity, dict)
            or re.fullmatch(r"sha256:[0-9a-f]{64}", sha) is None
        ):
            raise PolicyError("invalid artifact identity/hash")
        if proof["kind"] == "directory":
            message = build_dir_message(sha[7:], canonical_json(identity))
        elif proof["kind"] == "file":
            name = proof["name"]
            if not isinstance(name, str) or not 1 <= len(name.encode("utf-8")) <= 4096:
                raise PolicyError("invalid signed filename")
            message = build_file_message_v2(name, sha[7:], canonical_json(identity))
        else:
            raise PolicyError("unsupported artifact kind")
        public.verify(decode(proof["signature"], 64), message)
    elif proof.get("format") == "oms":
        from modelsign.oms import _statement_from, pae, pae_compat, manifest_digest

        if not isinstance(public, ec.EllipticCurvePublicKey):
            raise PolicyError("publisher algorithm mismatch")
        bundle = proof["bundle"]
        statement, payload = _statement_from(bundle)
        signatures = bundle["dsseEnvelope"]["signatures"]
        raw_sig = base64.b64decode(signatures[0]["sig"], validate=True)
        for encoding in (pae, pae_compat):
            try:
                public.verify(raw_sig, encoding(payload), ec.ECDSA(hashes.SHA256()))
                break
            except InvalidSignature:
                continue
        else:
            raise PolicyError("invalid OMS signature")
        metadata = statement["predicate"].get("modelsign")
        if not isinstance(metadata, dict):
            raise PolicyError("OMS requires authenticated modelsign identity")
        identity = {
            **metadata,
            "name": statement["subject"][0]["name"],
            "format": "oms",
            "oms_statement_digest": key_id(canonical_json(statement)),
        }
        resources = statement["predicate"]["resources"]
        recomputed = manifest_digest(
            [r["digest"] for r in sorted(resources, key=lambda r: r["name"])]
        )
        if statement["subject"][0]["digest"]["sha256"] != recomputed:
            raise PolicyError("OMS manifest digest mismatch")
        sha = "sha256:" + recomputed
    else:
        raise PolicyError("unsupported artifact format")
    model = identifier(identity.get("model_id"), "model ID")
    version = integer(identity.get("security_version"), "signed security version")
    binding = key_id(canonical_json({"sha256": sha, "identity": identity}))
    return model, version, binding


class Store:
    def __init__(self, path):
        self.path = Path(path).expanduser().absolute()
        if self.path.is_symlink() or not self.path.is_file():
            raise PolicyError(
                "control database missing or unsafe; explicit initialization required"
            )
        with self.tx() as db:
            if (
                db.execute("SELECT value FROM metadata WHERE name='schema'").fetchone()[
                    0
                ]
                != "1"
            ):
                raise PolicyError("unsupported control database schema")

    @classmethod
    def initialize(cls, path, root_pubkey, issuer, audience):
        path = Path(path).expanduser().absolute()
        identifier(issuer, "issuer")
        identifier(audience, "audience")
        root = base64.b64encode(
            public_key_to_bytes(load_public_key(Path(root_pubkey)))
        ).decode()
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(fd)
        admin = secrets.token_urlsafe(32)
        db = sqlite3.connect(path)
        try:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript("""
                CREATE TABLE metadata(name TEXT PRIMARY KEY,value TEXT NOT NULL);
                CREATE TABLE tokens(id TEXT PRIMARY KEY,hash TEXT UNIQUE NOT NULL,role TEXT NOT NULL,models TEXT NOT NULL,revoked INTEGER NOT NULL DEFAULT 0);
                CREATE TABLE bundle(id INTEGER PRIMARY KEY CHECK(id=1),sequence INTEGER NOT NULL,digest TEXT NOT NULL,document TEXT NOT NULL);
                CREATE TABLE rules(model TEXT PRIMARY KEY,floor INTEGER NOT NULL,disabled INTEGER NOT NULL);
                CREATE TABLE models(model TEXT PRIMARY KEY,version INTEGER NOT NULL,binding TEXT NOT NULL,node TEXT NOT NULL,accepted_at TEXT NOT NULL);
                CREATE TABLE events(id INTEGER PRIMARY KEY AUTOINCREMENT,at TEXT NOT NULL,actor TEXT NOT NULL,event TEXT NOT NULL,detail TEXT NOT NULL);
            """)
            db.executemany(
                "INSERT INTO metadata VALUES(?,?)",
                [
                    ("schema", "1"),
                    ("root", root),
                    ("issuer", issuer),
                    ("audience", audience),
                ],
            )
            db.execute(
                "INSERT INTO tokens(id,hash,role,models) VALUES(?,?,?,?)",
                ("bootstrap-admin", token_hash(admin), "admin", "[]"),
            )
            db.commit()
        finally:
            db.close()
        return admin

    @contextmanager
    def tx(self):
        db = sqlite3.connect(self.path.as_uri() + "?mode=rw", uri=True, timeout=5)
        db.row_factory = sqlite3.Row
        try:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            yield db
            db.commit()
        except Exception:
            db.rollback()
            raise
        finally:
            db.close()

    def auth(self, db, token, role=None):
        row = db.execute(
            "SELECT * FROM tokens WHERE hash=? AND revoked=0", (token_hash(token),)
        ).fetchone()
        if row is None or (role is not None and row["role"] != role):
            raise PolicyError("invalid credential or role")
        return row

    def event(self, db, actor, event, detail):
        db.execute(
            "INSERT INTO events(at,actor,event,detail) VALUES(?,?,?,?)",
            (utcnow().isoformat(), actor, event, bounded(detail)),
        )

    def add_token(self, admin, name, models, role="worker"):
        identifier(name, "credential name")
        if (
            role not in ("admin", "worker")
            or not isinstance(models, list)
            or len(models) > 1024
        ):
            raise PolicyError("invalid credential grants")
        if role == "worker" and not models:
            raise PolicyError("worker must have exact model grants")
        if role == "admin" and models:
            raise PolicyError("admin credentials have no model grants")
        for model in models:
            identifier(model, "model grant")
        raw = secrets.token_urlsafe(32)
        with self.tx() as db:
            actor = self.auth(db, admin, "admin")
            db.execute(
                "INSERT INTO tokens(id,hash,role,models) VALUES(?,?,?,?)",
                (name, token_hash(raw), role, bounded(models)),
            )
            self.event(
                db,
                actor["id"],
                "credential_created",
                {"id": name, "role": role, "models": models},
            )
        return raw

    def revoke_token(self, admin, name):
        with self.tx() as db:
            actor = self.auth(db, admin, "admin")
            if actor["id"] == name:
                raise PolicyError(
                    "cannot revoke the active admin credential; use another admin"
                )
            if not db.execute("SELECT id FROM tokens WHERE id=?", (name,)).fetchone():
                raise PolicyError("unknown credential")
            db.execute("UPDATE tokens SET revoked=1 WHERE id=?", (name,))
            self.event(db, actor["id"], "credential_revoked", {"id": name})

    def validate_bundle(self, db, document):
        config = dict(db.execute("SELECT name,value FROM metadata").fetchall())
        root = Ed25519PublicKey.from_public_bytes(decode(config["root"], 32))
        return verify_bundle(
            document, root, config["issuer"], config["audience"], now=utcnow()
        )

    def publish(self, admin, document):
        encoded = bounded(document)
        with self.tx() as db:
            actor = self.auth(db, admin, "admin")
            payload = self.validate_bundle(db, document)
            digest = key_id(canonical_json(payload))
            old = db.execute("SELECT * FROM bundle WHERE id=1").fetchone()
            if old and (
                payload["sequence"] < old["sequence"]
                or (payload["sequence"] == old["sequence"] and digest != old["digest"])
            ):
                raise PolicyError("bundle rollback or sequence reuse")
            db.execute(
                "INSERT OR REPLACE INTO bundle VALUES(1,?,?,?)",
                (payload["sequence"], digest, encoded),
            )
            self.event(
                db,
                actor["id"],
                "bundle_published",
                {"sequence": payload["sequence"], "digest": digest},
            )

    def get_bundle(self, token):
        with self.tx() as db:
            self.auth(db, token)
            row = db.execute("SELECT document FROM bundle WHERE id=1").fetchone()
            if not row:
                raise PolicyError("no bundle published")
            document = json.loads(row["document"])
            self.validate_bundle(db, document)
            return document

    def set_rule(self, admin, model, floor, disabled):
        identifier(model, "model ID")
        integer(floor, "minimum security version")
        if type(disabled) is not bool:
            raise PolicyError("disabled must be boolean")
        with self.tx() as db:
            actor = self.auth(db, admin, "admin")
            old = db.execute(
                "SELECT floor FROM rules WHERE model=?", (model,)
            ).fetchone()
            if old and floor < old["floor"]:
                raise PolicyError("policy floor cannot decrease")
            db.execute(
                "INSERT OR REPLACE INTO rules VALUES(?,?,?)",
                (model, floor, int(disabled)),
            )
            self.event(
                db,
                actor["id"],
                "model_policy",
                {"model": model, "floor": floor, "disabled": disabled},
            )

    def admit(self, token, proof):
        bounded(proof)
        try:
            with self.tx() as db:
                actor = self.auth(db, token, "worker")
                row = db.execute("SELECT * FROM bundle WHERE id=1").fetchone()
                if row is None:
                    raise PolicyError("no bundle published")
                payload = self.validate_bundle(db, json.loads(row["document"]))
                if (
                    proof.get("sequence") != row["sequence"]
                    or proof.get("bundle_digest") != row["digest"]
                ):
                    raise PolicyError("bundle changed; retry verification")
                entry = next(
                    (
                        e
                        for e in payload["keys"]
                        if e["public_key"] == proof.get("public_key")
                    ),
                    None,
                )
                if entry is None:
                    raise PolicyError("publisher not authorized")
                if entry["revoked_at"] is not None:
                    raise PolicyError("publisher revoked")
                if (
                    not instant(entry["valid_from"])
                    <= utcnow()
                    < instant(entry["valid_until"])
                ):
                    raise PolicyError("publisher validity expired")
                model, version, binding = proof_identity(proof, publisher_key(entry))
                if model not in entry["model_ids"] or model not in json.loads(
                    actor["models"]
                ):
                    raise PolicyError("model not authorized for credential/publisher")
                rule = db.execute(
                    "SELECT * FROM rules WHERE model=?", (model,)
                ).fetchone()
                if rule is None or rule["disabled"]:
                    raise PolicyError("model disabled or not enrolled")
                if version < rule["floor"]:
                    raise PolicyError("model below central version floor")
                prior = db.execute(
                    "SELECT * FROM models WHERE model=?", (model,)
                ).fetchone()
                if prior and (
                    version < prior["version"]
                    or (version == prior["version"] and binding != prior["binding"])
                ):
                    raise PolicyError("fleet rollback or version content reuse")
                nonce = identifier(proof.get("nonce"), "request nonce")
                db.execute(
                    "INSERT OR REPLACE INTO models VALUES(?,?,?,?,?)",
                    (model, version, binding, actor["id"], utcnow().isoformat()),
                )
                self.event(
                    db,
                    actor["id"],
                    "admitted",
                    {"model": model, "version": version, "binding": binding},
                )
                return {
                    "accepted": True,
                    "model_id": model,
                    "security_version": version,
                    "binding": binding,
                    "sequence": row["sequence"],
                    "bundle_digest": row["digest"],
                    "nonce": nonce,
                }
        except (InvalidSignature, KeyError, TypeError, ValueError) as exc:
            if isinstance(exc, PolicyError):
                raise
            raise PolicyError("invalid authenticated artifact proof") from exc

    def status(self, admin, offset=0, limit=25):
        integer(offset, "status offset")
        integer(limit, "status limit")
        if not 1 <= limit <= 50:
            raise PolicyError("status limit must be 1..50")
        with self.tx() as db:
            self.auth(db, admin, "admin")
            config = dict(db.execute("SELECT name,value FROM metadata").fetchall())
            bundle = db.execute(
                "SELECT sequence,digest,document FROM bundle WHERE id=1"
            ).fetchone()
            credentials = []
            for row in db.execute(
                "SELECT id,role,models,revoked FROM tokens ORDER BY id LIMIT ? OFFSET ?",
                (limit, offset),
            ):
                record = dict(row)
                grants = json.loads(record["models"])
                record["grant_count"] = len(grants)
                record["models"] = json.dumps(grants[:10])
                credentials.append(record)
            events = []
            for row in db.execute(
                "SELECT * FROM events ORDER BY id DESC LIMIT ? OFFSET ?",
                (limit, offset),
            ):
                record = dict(row)
                record["detail_truncated"] = len(record["detail"]) > 1024
                record["detail"] = record["detail"][:1024]
                events.append(record)
            counts = {
                name: db.execute("SELECT COUNT(*) FROM " + table).fetchone()[0]
                for name, table in (
                    ("rules", "rules"),
                    ("models", "models"),
                    ("credentials", "tokens"),
                    ("events", "events"),
                )
            }
            result = {
                "issuer": config["issuer"],
                "audience": config["audience"],
                "offset": offset,
                "limit": limit,
                "counts": counts,
                "bundle": (
                    None
                    if bundle is None
                    else {
                        "sequence": bundle["sequence"],
                        "digest": bundle["digest"],
                        "expires_at": json.loads(bundle["document"])["signed"][
                            "expires_at"
                        ],
                    }
                ),
                "rules": [
                    dict(r)
                    for r in db.execute(
                        "SELECT * FROM rules ORDER BY model LIMIT ? OFFSET ?",
                        (limit, offset),
                    )
                ],
                "models": [
                    dict(r)
                    for r in db.execute(
                        "SELECT * FROM models ORDER BY model LIMIT ? OFFSET ?",
                        (limit, offset),
                    )
                ],
                "credentials": credentials,
                "events": events,
            }
            bounded(result)
            return result
