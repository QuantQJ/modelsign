"""Runtime attestations: an output bound to the signed model behind it."""

import base64
import copy
import json

import pytest
from click.testing import CliRunner

from modelsign import sign_model, verify_model
from modelsign.api import VerifyResult
from modelsign.attest import (
    AttestationError,
    Attestor,
    content_digest,
    verify_attestation,
)
from modelsign.cli import main
from modelsign.crypto.keys import generate_keypair
from modelsign.sig import sig_digest


@pytest.fixture
def served(tmp_path):
    """A signed, verified model plus a separate serving key."""
    vendor = tmp_path / "vendor"; serving = tmp_path / "serving"
    vpriv, vpub = generate_keypair(vendor)
    spriv, spub = generate_keypair(serving)
    model = tmp_path / "model.safetensors"
    model.write_bytes(b"weights" * 100)
    sign_model(model, name="Llama-8B", key=vpriv)
    result = verify_model(model, pubkey=vpub)
    assert result
    return dict(tmp=tmp_path, model=model, sig=str(model) + ".sig", vpriv=vpriv, vpub=vpub,
                spriv=spriv, spub=spub, result=result)


def test_verify_result_carries_signature_digest(served):
    assert served["result"].signature_digest == sig_digest(served["sig"])


def test_sig_digest_is_malleable_but_the_attested_binding_is_not(served):
    """Editing unauthenticated .sig fields moves signature_digest, nothing else."""
    before = Attestor(served["result"], served["spriv"]).model
    _, attacker_pub = generate_keypair(served["tmp"] / "attacker")
    from modelsign.crypto.keys import load_public_key, public_key_to_bytes, compute_fingerprint
    akey = load_public_key(attacker_pub)
    data = json.loads(open(served["sig"]).read())
    data["signed_at"] = "2001-01-01T00:00:00Z"
    data["public_key"] = base64.b64encode(public_key_to_bytes(akey)).decode()
    data["key_fingerprint"] = compute_fingerprint(akey)
    open(served["sig"], "w").write(json.dumps(data))

    result = verify_model(served["model"], pubkey=served["vpub"])
    assert result  # still verifies: neither field is under the signature
    after = Attestor(result, served["spriv"]).model
    assert after["signature_digest"] != before["signature_digest"]
    for k in ("signer_key", "sha256", "identity_sha256", "name"):
        assert after[k] == before[k]
    assert after["signer_key"] != data["public_key"]  # the verifying key, not the embedded one

    att = Attestor(result, served["spriv"]).attest("out")
    ok = verify_attestation(att, pubkey=served["spub"], model_sig=served["sig"],
                            model_pubkey=served["vpub"])
    assert ok and ok.signer_checked and ok.model_checked
    bad = verify_attestation(att, pubkey=served["spub"], model_pubkey=attacker_pub)
    assert bad.error == "signer mismatch"


def test_model_sig_must_verify_under_model_pubkey(served):
    """A .sig re-made by someone else for the same bytes is not the vendor's."""
    att = Attestor(served["result"], served["spriv"]).attest("out")
    _, other_pub = generate_keypair(served["tmp"] / "o2")
    r = verify_attestation(att, pubkey=served["spub"], model_sig=served["sig"],
                           model_pubkey=other_pub)
    assert r.error == "signer mismatch"
    r = verify_attestation(att, pubkey=served["spub"], model_sig=served["sig"])
    assert r and r.model_checked and not r.signer_checked


def test_failed_verification_has_no_digest(served):
    served["model"].write_bytes(b"tampered")
    result = verify_model(served["model"], pubkey=served["vpub"])
    assert not result and result.signature_digest is None


def test_roundtrip_binds_output_request_and_model(served):
    att = Attestor(served["result"], served["spriv"]).attest({"text": "hi"}, request={"q": 1})
    json.dumps(att)  # plain JSON, safe to log
    r = verify_attestation(att, pubkey=served["spub"], output={"text": "hi"},
                           request={"q": 1}, model_sig=served["sig"])
    assert r and r.output_checked and r.request_checked and r.model_checked
    assert r.statement["model"]["name"] == "Llama-8B"
    assert r.statement["model"]["signature_digest"] == served["result"].signature_digest


def test_signature_only_check_says_what_it_did_not_compare(served):
    att = Attestor(served["result"], served["spriv"]).attest(b"out")
    r = verify_attestation(att, pubkey=served["spub"])
    assert r and not (r.output_checked or r.request_checked or r.model_checked)


def test_wrong_output_and_wrong_request_fail(served):
    att = Attestor(served["result"], served["spriv"]).attest("answer", request="question")
    assert verify_attestation(att, pubkey=served["spub"], output="other").error == "output mismatch"
    assert verify_attestation(att, pubkey=served["spub"], request="other").error == "request mismatch"


def test_request_demanded_but_not_attested_fails(served):
    att = Attestor(served["result"], served["spriv"]).attest("answer")
    assert verify_attestation(att, pubkey=served["spub"], request="q").error == "request mismatch"


def test_content_digest_forms():
    assert content_digest('{"a": 1}') != content_digest({"a": 1})
    assert content_digest('{"a":1}') == content_digest({"a": 1})  # canonical text
    assert content_digest({"a": 1, "b": 2}) == content_digest({"b": 2, "a": 1})
    assert content_digest(b"x") == content_digest("x")


@pytest.mark.parametrize("path,value", [
    (("model", "signature_digest"), "sha256:" + "0" * 64),
    (("model", "name"), "Other"),
    (("model", "signer_key"), base64.b64encode(b"k" * 32).decode()),
    (("model", "identity_sha256"), "sha256:" + "0" * 64),
    (("output_sha256",), "sha256:" + "0" * 64),
    (("issued_at",), "2020-01-01T00:00:00Z"),
    (("nonce",), "00" * 16),
])
def test_any_edit_to_the_statement_is_detected(served, path, value):
    att = Attestor(served["result"], served["spriv"]).attest("out")
    target = att["statement"]
    for k in path[:-1]:
        target = target[k]
    target[path[-1]] = value
    assert verify_attestation(att, pubkey=served["spub"]).error == "invalid signature"


def test_attestor_key_must_be_the_trusted_one(served):
    att = Attestor(served["result"], served["spriv"]).attest("out")
    # The vendor's key is a real key, just not the attestor we trust.
    assert verify_attestation(att, pubkey=served["vpub"]).error == "untrusted attestor"


def test_embedded_key_cannot_vouch_for_itself(served):
    """Re-signing with a fresh key and swapping attestor_key must not pass."""
    _, other_pub = generate_keypair(served["tmp"] / "other")
    forged = Attestor(served["result"], served["tmp"] / "other" / "private.pem").attest("out")
    assert verify_attestation(forged, pubkey=other_pub)
    assert verify_attestation(forged, pubkey=served["spub"]).error == "untrusted attestor"


def test_different_model_is_a_mismatch(served):
    other = served["tmp"] / "other.safetensors"
    other.write_bytes(b"different")
    sign_model(other, name="Other", key=served["vpriv"])
    att = Attestor(served["result"], served["spriv"]).attest("out")
    r = verify_attestation(att, pubkey=served["spub"], model_sig=str(other) + ".sig")
    assert r.error == "model mismatch"
    r = verify_attestation(att, pubkey=served["spub"], signature_digest="sha256:" + "1" * 64)
    assert r.error == "model mismatch"
    assert verify_attestation(att, pubkey=served["spub"],
                              signature_digest=served["result"].signature_digest).model_checked


def test_refuses_to_attest_for_unverified_or_untrusted_model(served):
    with pytest.raises(AttestationError):
        Attestor(VerifyResult(verified=False, model="m"), served["spriv"])
    embedded = verify_model(served["model"], keyring_dir=served["tmp"] / "empty",
                            require_trusted=False)
    assert embedded and not embedded.trusted
    with pytest.raises(AttestationError):
        Attestor(embedded, served["spriv"])
    att = Attestor(embedded, served["spriv"], allow_untrusted=True).attest("out")
    assert att["statement"]["model"]["trust"] == "embedded"


def test_refuses_a_result_without_a_signature_digest(served):
    bare = VerifyResult(verified=True, model="m", trust="pubkey", sha256="sha256:00",
                        signature_digest="sha256:00")
    with pytest.raises(AttestationError):
        Attestor(bare, served["spriv"])


@pytest.mark.parametrize("mutate", [
    lambda a: a.pop("statement"),
    lambda a: a.pop("signature"),
    lambda a: a.__setitem__("statement", "x"),
    lambda a: a["statement"].__setitem__("type", "other"),
    lambda a: a["statement"].__setitem__("version", 2),
    lambda a: a["statement"].__setitem__("version", True),
    lambda a: a["statement"].__setitem__("model", None),
    lambda a: a["statement"].__setitem__("attestor_key", "!!"),
    lambda a: a["statement"]["model"].pop("signer_key"),
    lambda a: a.__setitem__("signature", base64.b64encode(b"short").decode()),
])
def test_malformed_input_is_a_failed_result_not_an_exception(served, mutate):
    att = Attestor(served["result"], served["spriv"]).attest("out")
    mutate(att)
    r = verify_attestation(att, pubkey=served["spub"])
    assert not r and r.error == "malformed attestation"


def test_non_canonical_base64_is_refused(served):
    att = Attestor(served["result"], served["spriv"]).attest("out")
    sig = att["signature"]
    # 64 bytes encode with "==" padding and four unused bits in the last char.
    alt = sig[:-3] + chr(ord(sig[-3]) + 1) + "=="
    assert base64.b64decode(alt) == base64.b64decode(sig) and alt != sig
    att2 = copy.deepcopy(att); att2["signature"] = alt
    assert verify_attestation(att2, pubkey=served["spub"]).error == "malformed attestation"


def test_two_attestations_of_one_output_differ(served):
    a = Attestor(served["result"], served["spriv"])
    assert a.attest("out")["statement"]["nonce"] != a.attest("out")["statement"]["nonce"]


def test_cli_verify_attestation(served):
    att = Attestor(served["result"], served["spriv"]).attest(b"the output bytes")
    att_file = served["tmp"] / "att.json"; att_file.write_text(json.dumps(att))
    out_file = served["tmp"] / "out.bin"; out_file.write_bytes(b"the output bytes")
    runner = CliRunner()
    ok = runner.invoke(main, ["verify-attestation", str(att_file), "--pubkey", str(served["spub"]),
                              "--output", str(out_file), "--model-sig", served["sig"],
                              "--model-pubkey", str(served["vpub"]), "--json"])
    assert ok.exit_code == 0, ok.output
    body = json.loads(ok.output)
    assert body["verified"] and body["output_checked"] and body["model_checked"]
    assert body["signer_checked"]

    out_file.write_bytes(b"something else")
    bad = runner.invoke(main, ["verify-attestation", str(att_file), "--pubkey", str(served["spub"]),
                               "--output", str(out_file)])
    assert bad.exit_code == 1 and "output mismatch" in bad.output

    att_file.write_text("not json")
    assert runner.invoke(main, ["verify-attestation", str(att_file),
                                "--pubkey", str(served["spub"])]).exit_code == 1


@pytest.mark.parametrize('path,value', [
    (('version',), 1.0),
    (('nonce',), None),
    (('nonce',), 'not-hex'),
    (('issued_at',), '2026-02-30T00:00:00Z'),
    (('issued_at',), None),
    (('output_sha256',), 'sha256:no'),
    (('request_sha256',), 12),
    (('model', 'sha256'), None),
    (('model', 'identity_sha256'), 'sha256:no'),
    (('model', 'signature_digest'), ''),
    (('model', 'trust'), 'trusted-because-I-said-so'),
])
def test_rejects_signed_malformed_statement(served, path, value):
    from modelsign.attest import _message
    from modelsign.crypto.keys import load_private_key
    att = Attestor(served['result'], served['spriv']).attest(b'out')
    node = att['statement']
    for part in path[:-1]:
        node = node[part]
    if value is None:
        node.pop(path[-1], None)
    else:
        node[path[-1]] = value
    att['signature'] = base64.b64encode(load_private_key(served['spriv']).sign(_message(att['statement']))).decode()
    result = verify_attestation(att, pubkey=served['spub'])
    assert not result
    assert result.error == 'malformed attestation'


def test_invalid_unicode_is_a_controlled_content_error(served):
    att = Attestor(served['result'], served['spriv']).attest(b'out')
    with pytest.raises(AttestationError):
        content_digest('\ud800')
    result = verify_attestation(att, pubkey=served['spub'], output='\ud800')
    assert not result and result.error == 'unhashable content'
