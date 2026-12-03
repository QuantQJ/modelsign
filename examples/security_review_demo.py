"""Offline ModelSign 1.3 demo; synthetic bytes, not model inference.

Run with the published package installed. All keys and artifacts are disposable.
No network requests, cloud credentials, or production key material are used.
"""
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import modelsign
from modelsign.api import default_sig_path, sign_model, verify_model
from modelsign.approvals import approve, require_approval
from modelsign.attest import Attestor, verify_attestation
from modelsign.crypto.keys import generate_keypair
from modelsign.guard import LoadBlocked, require_verified


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def main():
    results = {}
    with TemporaryDirectory(prefix="modelsign-review-") as directory:
        root = Path(directory)
        publisher, publisher_pub = generate_keypair(root / "publisher")
        approver, approver_pub = generate_keypair(root / "approver")
        serving, serving_pub = generate_keypair(root / "serving")
        _, wrong_pub = generate_keypair(root / "wrong-key")
        model = root / "demo-model.bin"
        original = b"synthetic model bytes for signature testing only\n"
        model.write_bytes(original)
        sign_model(model, name="Security review demo", key=publisher)
        approve(model, key=approver, role="release")
        require_approval(default_sig_path(model), roles=["release"], pubkeys=[approver_pub])
        verified = require_verified(model, pubkey=publisher_pub)
        results["valid_model_and_approval"] = True

        # Synthetic response, explicitly NOT the result of running this model.
        output, request = b'{"label":"positive"}', b'{"text":"demo"}'
        attestation = Attestor(verified, serving).attest(output, request=request)
        options = dict(pubkey=serving_pub, output=output, request=request,
                       model_sig=default_sig_path(model), model_pubkey=publisher_pub)
        result = verify_attestation(attestation, **options)
        check(result.verified and result.output_checked and result.request_checked
              and result.model_checked and result.signer_checked, "valid attestation failed")
        results["all_attestation_bindings_checked"] = True
        for name, replacement in [
            ("changed_output_rejected", {"output": b"changed"}),
            ("changed_request_rejected", {"request": b"changed"}),
            ("wrong_attestor_rejected", {"pubkey": wrong_pub}),
            ("wrong_model_signer_rejected", {"model_pubkey": wrong_pub}),
        ]:
            check(not verify_attestation(attestation, **dict(options, **replacement)), name)
            results[name] = True

        model.write_bytes(original + b"tampered")
        try:
            require_verified(model, pubkey=publisher_pub)
        except LoadBlocked:
            results["changed_model_blocked"] = True
        else:
            raise RuntimeError("changed model was accepted")
        model.write_bytes(original)
        check(verify_model(model, pubkey=publisher_pub).verified, "restored model failed")
        results["original_model_still_verifies"] = True
    print(json.dumps({"modelsign_version": modelsign.__version__,
                      "synthetic_demo": True, "checks": results}, indent=2))


if __name__ == "__main__":
    main()
