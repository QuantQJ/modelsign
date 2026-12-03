import json
from click.testing import CliRunner
from modelsign.cli import main
from modelsign.api import sign_model
from modelsign.crypto.keys import generate_keypair
from test_trust_bundle import bundle_data, NOW


def test_cli_floor(tmp_model_file, tmp_keypair):
    sign_model(
        tmp_model_file,
        card={"name": "x", "model_id": "org/model", "security_version": 5},
        key=tmp_keypair["private"],
    )
    args = [
        "verify",
        str(tmp_model_file),
        "--pubkey",
        str(tmp_keypair["public"]),
        "--model-id",
        "org/model",
        "--min-security-version",
    ]
    assert CliRunner().invoke(main, args + ["5"]).exit_code == 0
    assert CliRunner().invoke(main, args + ["6"]).exit_code == 1


def test_bundle_commands_and_relative_policy(
    tmp_path, tmp_keypair, bundle_data, monkeypatch
):
    monkeypatch.setattr("modelsign.policy.utcnow", lambda: NOW)
    root, rootpub = generate_keypair(tmp_path / "root")
    payload = tmp_path / "payload.json"
    payload.write_text(json.dumps(bundle_data))
    runner = CliRunner()
    bundle = tmp_path / "bundle.json"
    signed = runner.invoke(
        main,
        [
            "trust-bundle",
            "sign",
            str(payload),
            "--key",
            str(root),
            "--out",
            str(bundle),
        ],
    )
    assert signed.exit_code == 0, signed.output
    policy = tmp_path / "policy.json"
    policy.write_text(
        json.dumps(
            {
                "trust_bundle": "bundle.json",
                "root_pubkey": "root/public.pem",
                "issuer": "org",
                "audience": "prod",
                "expected_model_id": "org/model",
                "state_path": "state.json",
            }
        )
    )
    init = runner.invoke(main, ["policy-state", "init", "--policy", str(policy)])
    assert init.exit_code == 0, init.output
    assert (
        runner.invoke(main, ["policy-state", "init", "--policy", str(policy)]).exit_code
        != 0
    )
    model = tmp_path / "model"
    model.write_bytes(b"x")
    sign_model(
        model,
        card={"name": "x", "model_id": "org/model", "security_version": 12},
        key=tmp_keypair["private"],
    )
    assert (
        runner.invoke(main, ["verify", str(model), "--policy", str(policy)]).exit_code
        == 0
    )
    assert (
        runner.invoke(
            main, ["verify", str(model), "--policy", str(policy), "--model-id", "other"]
        ).exit_code
        != 0
    )


def test_reset_requires_explicit_confirmation(tmp_path):
    result = CliRunner().invoke(
        main,
        [
            "policy-state",
            "reset",
            "--policy",
            str(tmp_path / "missing"),
            "--backup",
            str(tmp_path / "backup"),
            "--reason",
            "test",
        ],
    )
    assert result.exit_code != 0
    assert "--confirm-reset" in result.output
    assert not (tmp_path / "backup").exists()


def test_malformed_policy_json_has_structured_error(tmp_path):
    p = tmp_path / "bad.json"
    p.write_text('{"unknown":true}')
    result = CliRunner().invoke(main, ["verify", "model", "--policy", str(p), "--json"])
    assert result.exit_code == 2
    record = json.loads(result.output)
    assert record["verified"] is False and record["error"] == "policy"


def test_identity_only_without_version(tmp_model_file, tmp_keypair):
    sign_model(
        tmp_model_file,
        card={"name": "x", "model_id": "org/model"},
        key=tmp_keypair["private"],
    )
    args = [
        "verify",
        str(tmp_model_file),
        "--pubkey",
        str(tmp_keypair["public"]),
        "--model-id",
        "org/model",
    ]
    runner = CliRunner()
    assert runner.invoke(main, args).exit_code == 0
    assert runner.invoke(main, args + ["--min-security-version", "0"]).exit_code == 1


def test_policy_operational_errors(tmp_model_file, tmp_keypair, tmp_path, monkeypatch):
    from modelsign.api import default_sig_path

    sign_model(
        tmp_model_file,
        card={"name": "x", "model_id": "org/model", "security_version": 1},
        key=tmp_keypair["private"],
    )
    args = ["verify", str(tmp_model_file), "--model-id", "org/model", "--json"]
    runner = CliRunner()
    result = runner.invoke(main, args + ["--pubkey", str(tmp_path / "missing.pem")])
    assert result.exit_code == 2, result.output
    json.loads(result.output)

    def unreadable(*args, **kwargs):
        raise PermissionError("signature unreadable")

    with monkeypatch.context() as patch:
        patch.setattr("modelsign.policy.read_sig", unreadable)
        assert runner.invoke(main, args).exit_code == 2
    tmp_model_file.unlink()
    assert runner.invoke(main, args).exit_code == 2
    default_sig_path(tmp_model_file).unlink()
    assert runner.invoke(main, args).exit_code == 2


def test_approval_only_allows_explicit_embedded_key(
    tmp_model_file, tmp_keypair, tmp_path
):
    from modelsign.approvals import approve

    priv, pub = generate_keypair(tmp_path / "approver")
    sign_model(tmp_model_file, name="x", key=tmp_keypair["private"])
    approve(tmp_model_file, key=priv, role="release")
    args = [
        "verify",
        str(tmp_model_file),
        "--require-approval",
        "release",
        "--approver-key",
        str(pub),
    ]
    runner = CliRunner()
    assert runner.invoke(main, args).exit_code == 1
    result = runner.invoke(main, args + ["--allow-embedded-key"])
    assert result.exit_code == 0, result.output
    assert (
        runner.invoke(
            main, args + ["--allow-embedded-key", "--model-id", "org/model"]
        ).exit_code
        == 1
    )
