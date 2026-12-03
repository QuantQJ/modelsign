from click.testing import CliRunner
from modelsign.cli import main
from modelsign.crypto.keys import generate_keypair


def test_control_init_never_overwrites(tmp_path):
    _, pub = generate_keypair(tmp_path / "root")
    args = [
        "control",
        "init",
        "--db",
        str(tmp_path / "control.db"),
        "--root-pubkey",
        str(pub),
        "--issuer",
        "org",
        "--audience",
        "prod",
        "--admin-token-out",
        str(tmp_path / "admin.token"),
    ]
    result = CliRunner().invoke(main, args)
    assert result.exit_code == 0, result.output
    assert len((tmp_path / "admin.token").read_text().strip()) >= 32
    assert (tmp_path / "admin.token").read_text().strip() not in result.output
    assert CliRunner().invoke(main, args).exit_code != 0


def test_oms_cli_signed_identity_and_policy(tmp_path):
    import json
    from modelsign.oms import generate_ec_keypair

    priv, pub = generate_ec_keypair(tmp_path / "keys")
    model = tmp_path / "model"
    model.mkdir()
    (model / "weights").write_bytes(b"x")
    result = CliRunner().invoke(
        main,
        [
            "oms",
            "export",
            str(model),
            "--key",
            str(priv),
            "--model-id",
            "org/model",
            "--security-version",
            "2",
        ],
    )
    assert result.exit_code == 0, result.output
    policy = tmp_path / "policy.json"
    policy.write_text(
        json.dumps({"expected_model_id": "org/model", "min_security_version": 3})
    )
    result = CliRunner().invoke(
        main,
        ["oms", "verify", str(model), "--pubkey", str(pub), "--policy", str(policy)],
    )
    assert result.exit_code == 1, result.output
