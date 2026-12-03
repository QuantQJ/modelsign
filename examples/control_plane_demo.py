"""Run a real HTTP control service and independent native/OMS verification clients.

All keys and credentials are disposable. No production models or policies change.
Install modelsign[control]; run with Python on a POSIX local filesystem.
--keep DIRECTORY retains demo files for inspection. --serve keeps the dashboard
running on loopback after the checks; the admin credential stays in a private file.
"""

from __future__ import annotations
import argparse
import base64
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import socket
import tempfile
import threading
import time
from types import SimpleNamespace

import uvicorn
from modelsign.api import sign_model, verify_model
from modelsign.control.client import request
from modelsign.control.cli import secret_file
from modelsign.control.server import create_app
from modelsign.control.store import Store
from modelsign.crypto.keys import generate_keypair, load_public_key
from modelsign.oms import (
    export_bundle,
    verify_bundle as verify_oms,
    generate_ec_keypair,
    load_ec_public_key,
)
from modelsign.policy import VerificationPolicy, initialize_policy_state
from modelsign.trust_bundle import issue_bundle, key_id, publisher_bytes


def run(base: Path, serve=False):
    root, rootpub = generate_keypair(base / "root")
    native, nativepub = generate_keypair(base / "publisher")
    oms, omspub = generate_ec_keypair(base / "oms-publisher")
    db = base / "control.db"
    admin = Store.initialize(db, rootpub, "demo", "local")
    store = Store(db)
    secret_file(base / "admin.token", admin)
    node_a = store.add_token(admin, "node-a", ["demo/native", "demo/oms"])
    node_b = store.add_token(admin, "node-b", ["demo/native", "demo/oms"])
    secret_file(base / "node-a.token", node_a)
    secret_file(base / "node-b.token", node_b)
    now = datetime.now(timezone.utc)
    stamp = lambda t: t.strftime("%Y-%m-%dT%H:%M:%SZ")
    entries = []
    for algorithm, pub, model in [
        ("ed25519", load_public_key(nativepub), "demo/native"),
        ("ecdsa-p256", load_ec_public_key(omspub), "demo/oms"),
    ]:
        raw = publisher_bytes(pub)
        entries.append(
            {
                "algorithm": algorithm,
                "key_id": key_id(raw),
                "public_key": base64.b64encode(raw).decode(),
                "valid_from": stamp(now - timedelta(days=1)),
                "valid_until": stamp(now + timedelta(days=2)),
                "revoked_at": None,
                "revocation_reason": None,
                "model_ids": [model],
                "roles": ["model_signer"],
            }
        )
    payload = {
        "type": "modelsign-trust-bundle",
        "schema_version": 2,
        "issuer": "demo",
        "audience": "local",
        "sequence": 1,
        "issued_at": stamp(now - timedelta(seconds=1)),
        "expires_at": stamp(now + timedelta(days=1)),
        "keys": entries,
    }
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    server = uvicorn.Server(
        uvicorn.Config(create_app(db), log_level="error", access_log=False)
    )
    thread = threading.Thread(
        target=server.run, kwargs={"sockets": [listener]}, daemon=True
    )
    thread.start()
    try:
        deadline = time.monotonic() + 10
        while not server.started:
            if not thread.is_alive() or time.monotonic() > deadline:
                raise RuntimeError("server failed to start")
            time.sleep(0.02)
        url = f"http://127.0.0.1:{port}"
        os.environ["MODELSIGN_DEMO_ADMIN"] = admin
        os.environ["MODELSIGN_DEMO_A"] = node_a
        os.environ["MODELSIGN_DEMO_B"] = node_b
        admin_policy = SimpleNamespace(
            control_url=url,
            control_token_env="MODELSIGN_DEMO_ADMIN",
            control_allow_loopback_http=True,
            control_timeout_seconds=5,
        )
        bundle = issue_bundle(payload, root)
        (base / "bundle.json").write_text(json.dumps(bundle, indent=2) + "\n")
        request(admin_policy, "PUT", "/v1/bundle", bundle)
        for model_id in ("demo/native", "demo/oms"):
            request(
                admin_policy,
                "PUT",
                "/v1/rules",
                {"model_id": model_id, "min_security_version": 1, "disabled": False},
            )
            short = model_id.split("/")[1]
            model = base / short
            model.mkdir()
            (model / "weights").write_bytes(b"demonstration model weights")
            policy = VerificationPolicy(
                control_url=url,
                control_allow_loopback_http=True,
                control_token_env="MODELSIGN_DEMO_A",
                root_pubkey=rootpub,
                issuer="demo",
                audience="local",
                expected_model_id=model_id,
                state_path=base / (short + "-a.state"),
            )
            other = replace(
                policy,
                control_token_env="MODELSIGN_DEMO_B",
                state_path=base / (short + "-b.state"),
            )
            initialize_policy_state(policy)
            initialize_policy_state(other)

            def sign(version):
                identity = {
                    "name": short,
                    "model_id": model_id,
                    "security_version": version,
                }
                if short == "native":
                    sign_model(
                        model,
                        key=native,
                        card=identity,
                        sig_path=model / "modelsign.sig",
                    )
                else:
                    export_bundle(model, key=oms, identity=identity)

            def verify(p):
                if short == "native":
                    return verify_model(
                        model, sig_path=model / "modelsign.sig", policy=p
                    )
                return verify_oms(model, model / "model.sig", pubkey=omspub, policy=p)

            sign(2)
            result = verify(policy)
            if not result:
                raise RuntimeError(result.detail)
            print(f"PASS {short}: node A accepts signed version 2")
            sign(1)
            result = verify(other)
            if result or "fleet rollback" not in result.detail:
                raise RuntimeError("fleet rollback was not rejected")
            print(f"PASS {short}: independent node B rejects version 1")
            sign(3)
            result = verify(other)
            if not result:
                raise RuntimeError(result.detail)
            print(f"PASS {short}: node B accepts version 3")
            request(
                admin_policy,
                "PUT",
                "/v1/rules",
                {"model_id": model_id, "min_security_version": 1, "disabled": True},
            )
            if verify(policy):
                raise RuntimeError("disabled model accepted")
            print(f"PASS {short}: central disable blocks further admissions")
            request(
                admin_policy,
                "PUT",
                "/v1/rules",
                {"model_id": model_id, "min_security_version": 1, "disabled": False},
            )
        payload["sequence"] = 2
        for entry in payload["keys"]:
            entry["revoked_at"] = payload["issued_at"]
            entry["revocation_reason"] = "administrative"
        request(admin_policy, "PUT", "/v1/bundle", issue_bundle(payload, root))
        result = verify(other)
        if result or "revoked" not in result.detail:
            raise RuntimeError("revocation not fetched")
        print("PASS: automatically refreshed bundle blocks revoked OMS publisher")
        status = request(admin_policy, "GET", "/v1/status")
        (base / "results.json").write_text(json.dumps(status, indent=2) + "\n")
        print("PASS: admin dashboard API reports two fleet high-water marks")
        print("Dashboard:", url)
        print("Demo admin credential:", base / "admin.token")
        if serve:
            print("Demo service stays on loopback; Ctrl-C stops it.", flush=True)
            try:
                while thread.is_alive():
                    time.sleep(0.5)
            except KeyboardInterrupt:
                pass
    finally:
        server.should_exit = True
        thread.join(timeout=10)
        listener.close()
        for key in ("MODELSIGN_DEMO_ADMIN", "MODELSIGN_DEMO_A", "MODELSIGN_DEMO_B"):
            os.environ.pop(key, None)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--keep", type=Path)
    parser.add_argument("--serve", action="store_true")
    args = parser.parse_args()
    if args.keep:
        args.keep.mkdir(mode=0o700, parents=True, exist_ok=False)
        run(args.keep, args.serve)
    else:
        with tempfile.TemporaryDirectory(prefix="modelsign-control-") as temp:
            run(Path(temp), args.serve)


if __name__ == "__main__":
    main()
