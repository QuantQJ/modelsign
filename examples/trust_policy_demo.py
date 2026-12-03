"""Offline current-revocation and rollback demonstration using disposable keys."""

import base64
import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from modelsign.api import sign_model, verify_model
from modelsign.crypto.keys import generate_keypair, load_public_key, public_key_to_bytes
from modelsign.policy import VerificationPolicy, initialize_policy_state
from modelsign.trust_bundle import issue_bundle, key_id


def main():
    with TemporaryDirectory(prefix="modelsign-policy-") as temporary:
        path = Path(temporary)
        root, rootpub = generate_keypair(path / "root")
        publisher, pub = generate_keypair(path / "publisher")
        now = datetime.now(timezone.utc)
        stamp = lambda t: t.strftime("%Y-%m-%dT%H:%M:%SZ")
        raw = public_key_to_bytes(load_public_key(pub))
        payload = {
            "type": "modelsign-trust-bundle",
            "schema_version": 1,
            "issuer": "demo",
            "audience": "local",
            "sequence": 1,
            "issued_at": stamp(now - timedelta(minutes=1)),
            "expires_at": stamp(now + timedelta(days=1)),
            "keys": [
                {
                    "key_id": key_id(raw),
                    "public_key": base64.b64encode(raw).decode(),
                    "valid_from": stamp(now - timedelta(days=1)),
                    "valid_until": stamp(now + timedelta(days=2)),
                    "revoked_at": None,
                    "revocation_reason": None,
                    "model_ids": ["demo/model"],
                    "roles": ["model_signer"],
                }
            ],
        }
        bundle = path / "bundle.json"
        bundle.write_text(json.dumps(issue_bundle(payload, root)))
        old_bundle = bundle.read_bytes()
        policy = VerificationPolicy(
            trust_bundle=bundle,
            root_pubkey=rootpub,
            issuer="demo",
            audience="local",
            expected_model_id="demo/model",
            state_path=path / "state.json",
        )
        policy_file = path / "policy.json"
        policy_file.write_text(
            json.dumps(
                {
                    "trust_bundle": str(bundle),
                    "root_pubkey": str(rootpub),
                    "issuer": "demo",
                    "audience": "local",
                    "expected_model_id": "demo/model",
                    "state_path": str(path / "state.json"),
                }
            )
        )
        cli = str(Path(sys.executable).with_name("modelsign"))
        subprocess.run(
            [cli, "policy-state", "init", "--policy", str(policy_file)],
            check=True,
            capture_output=True,
            text=True,
        )
        model = path / "model.bin"
        model.write_bytes(b"disposable model")

        def sign(version):
            sign_model(
                model,
                card={
                    "name": "Demo",
                    "model_id": "demo/model",
                    "security_version": version,
                },
                key=publisher,
            )

        def check(expected, label):
            process = subprocess.run(
                [cli, "verify", str(model), "--policy", str(policy_file), "--json"],
                capture_output=True,
                text=True,
            )
            result = json.loads(process.stdout)
            if (
                process.returncode != (0 if expected else 1)
                or result["verified"] != expected
            ):
                raise RuntimeError(f"{label}: {process.stdout} {process.stderr}")
            print(f"PASS: {label}")

        sign(12)
        check(True, "authorized version 12 accepted")
        sign(11)
        check(False, "version rollback rejected")
        sign(12)
        payload["sequence"] = 2
        payload["keys"][0]["revoked_at"] = payload["issued_at"]
        payload["keys"][0]["revocation_reason"] = "key_compromise"
        bundle.write_text(json.dumps(issue_bundle(payload, root)))
        check(False, "revoked publisher rejected")
        bundle.write_bytes(old_bundle)
        check(False, "old trust bundle replay rejected after revocation")


if __name__ == "__main__":
    main()
