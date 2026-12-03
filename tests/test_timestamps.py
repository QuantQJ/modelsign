"""Real RFC 3161 tokens: no mocked successful verification."""
import base64
import datetime as dt
import json
import os
import shutil
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from click.testing import CliRunner
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID

from modelsign.api import sign_model, verify_model, default_sig_path
from modelsign.approvals import approve, read_approvals
from modelsign.cli import main
from modelsign.guard import LoadBlocked, require_verified, _HubGuard
from modelsign.sig import read_sig, write_sig, sig_digest


@pytest.fixture
def tsa(tmp_path, monkeypatch):
    executable = os.environ.get('MODELSIGN_OPENSSL', shutil.which('openssl'))
    assert executable and 'OpenSSL 3.' in subprocess.check_output([executable, 'version'], text=True)
    monkeypatch.setenv('MODELSIGN_OPENSSL', executable)
    root_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = dt.datetime.now(dt.timezone.utc)
    root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Test timestamp root')])
    root = (x509.CertificateBuilder().subject_name(root_name).issuer_name(root_name)
            .public_key(root_key.public_key()).serial_number(1)
            .not_valid_before(now-dt.timedelta(days=1)).not_valid_after(now+dt.timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .sign(root_key, hashes.SHA256()))
    leaf = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Test TSA')]))
            .issuer_name(root_name).public_key(leaf_key.public_key()).serial_number(2)
            .not_valid_before(now-dt.timedelta(days=1)).not_valid_after(now+dt.timedelta(days=20))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]), critical=True)
            .sign(root_key, hashes.SHA256()))
    root_path = tmp_path/'ca.pem'; root_path.write_bytes(root.public_bytes(serialization.Encoding.PEM))
    (tmp_path/'tsa.pem').write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    (tmp_path/'tsa.key').write_bytes(leaf_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    (tmp_path/'serial').write_text('01')
    config = tmp_path/'tsa.cnf'
    config.write_text(f'''[tsa]
default_tsa = local
[local]
serial = {tmp_path}/serial
signer_cert = {tmp_path}/tsa.pem
certs = {root_path}
signer_key = {tmp_path}/tsa.key
signer_digest = sha256
default_policy = 1.2.3.4.1
other_policies = 1.2.3.4.2
digests = sha256
accuracy = secs:1
ordering = yes
tsa_name = yes
ess_cert_id_chain = no
ess_cert_id_alg = sha256
''')
    state = {'mode': 'ok', 'ca': root_path, 'key': leaf_key, 'cert': leaf, 'root': root, 'root_key': root_key}
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args): pass
        def do_POST(self):
            from asn1crypto import tsp
            data = self.rfile.read(int(self.headers['Content-Length']))
            q = tsp.TimeStampReq.load(data)
            if state['mode'] == 'nonce': q['nonce'] = int(q['nonce'].native)+1
            if state['mode'] == 'imprint': q['message_imprint']['hashed_message'] = b'x'*32
            (tmp_path/'request.der').write_bytes(q.dump())
            response = subprocess.run([executable, 'ts', '-reply', '-config', str(config), '-queryfile', str(tmp_path/'request.der')], capture_output=True, check=True).stdout
            if state['mode'] in ('future', 'before_cert', 'wrong_eku', 'ess', 'critical'):
                reply = tsp.TimeStampResp.load(response)
                data = reply['time_stamp_token']['content']
                info = data['encap_content_info']['content'].parsed
                if state['mode'] == 'future': info['gen_time'] = now + dt.timedelta(days=2)
                if state['mode'] == 'before_cert': info['gen_time'] = now - dt.timedelta(days=2)
                if state['mode'] == 'critical':
                    info['extensions'] = [{'extn_id': '1.2.3.4.999', 'critical': True, 'extn_value': b'\x05\x00'}]
                if state['mode'] == 'ess':
                    for attr in data['signer_infos'][0]['signed_attrs']:
                        if attr['type'].native == 'signing_certificate_v2':
                            attr['values'][0]['certs'][0]['cert_hash'] = b'x'*32
                if state['mode'] == 'wrong_eku':
                    # A real signature and matching ESS certificate digest, but
                    # a TLS-only signer certificate must not qualify as a TSA.
                    from asn1crypto import x509 as asn_x509
                    wrong_leaf = (x509.CertificateBuilder().subject_name(leaf.subject)
                        .issuer_name(root_name).public_key(leaf_key.public_key()).serial_number(2)
                        .not_valid_before(now-dt.timedelta(days=1)).not_valid_after(now+dt.timedelta(days=20))
                        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=True)
                        .sign(root_key, hashes.SHA256()))
                    der = wrong_leaf.public_bytes(serialization.Encoding.DER)
                    certs = data['certificates']
                    for i, cert in enumerate(certs):
                        if cert.chosen.serial_number == 2: certs[i] = asn_x509.Certificate.load(der)
                    import hashlib
                    for attr in data['signer_infos'][0]['signed_attrs']:
                        if attr['type'].native == 'signing_certificate_v2':
                            attr['values'][0]['certs'][0]['cert_hash'] = hashlib.sha256(der).digest()
                data['encap_content_info']['content'] = info
                import hashlib
                signer = data['signer_infos'][0]
                for attr in signer['signed_attrs']:
                    if attr['type'].native == 'message_digest':
                        attr['values'][0] = hashlib.sha256(info.dump()).digest()
                signer['signature'] = leaf_key.sign(signer['signed_attrs'].untag().dump(), padding.PKCS1v15(), hashes.SHA256())
                response = reply.dump()
            if state['mode'] == 'garbage': response = b'not DER' 
            if state['mode'] == 'oversized': response = b'x'*(1024*1024+1)
            self.send_response(302 if state['mode'] == 'redirect' else 200)
            if state['mode'] == 'redirect': self.send_header('Location', '/other')
            self.send_header('Content-Type', 'text/html' if state['mode'] == 'content_type' else 'application/timestamp-reply')
            self.end_headers(); self.wfile.write(response)
    server = HTTPServer(('127.0.0.1', 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
    state['url'] = f'http://127.0.0.1:{server.server_port}'
    yield state
    server.shutdown(); server.server_close(); thread.join()


def signed(model, keys, tsa):
    return sign_model(model, name='Timestamp test', key=keys['private'], timestamp=tsa['url'], tsa_ca=tsa['ca'])


def test_missing_timestamp_policy_fails_closed(tmp_model_file, tmp_keypair):
    sign_model(tmp_model_file, name='old', key=tmp_keypair['private'])
    result = verify_model(tmp_model_file, pubkey=tmp_keypair['public'], require_timestamp=True)
    assert not result.verified
    assert result.error == 'timestamp'


def test_roundtrip_offline_and_digest_stable(tmp_model_file, tmp_keypair, tsa, monkeypatch):
    sig = signed(tmp_model_file, tmp_keypair, tsa)
    assert read_sig(default_sig_path(tmp_model_file)).timestamp == sig.timestamp
    digest = sig_digest(sig); original_signature = sig.signature
    sig.timestamp = None
    assert sig_digest(sig) == digest and sig.signature == original_signature
    import urllib.request
    monkeypatch.setattr(urllib.request.OpenerDirector, 'open', lambda *a, **kw: pytest.fail('verification must be offline'))
    result = verify_model(tmp_model_file, pubkey=tmp_keypair['public'], require_timestamp=True, tsa_ca=tsa['ca'])
    assert result.verified and result.timestamp['verified']
    assert result.timestamp['gen_time']


@pytest.mark.parametrize('mode', ['nonce', 'imprint', 'garbage', 'oversized'])
def test_bad_response_preserves_existing_signature(tmp_model_file, tmp_keypair, tsa, mode):
    sign_model(tmp_model_file, name='old', key=tmp_keypair['private'])
    path = default_sig_path(tmp_model_file); before = path.read_bytes()
    tsa['mode'] = mode
    from modelsign.timestamps import TimestampError
    with pytest.raises(TimestampError): signed(tmp_model_file, tmp_keypair, tsa)
    assert path.read_bytes() == before


def test_untrusted_tsa_and_tampered_token_rejected(tmp_model_file, tmp_keypair, tsa, tmp_path):
    sig = signed(tmp_model_file, tmp_keypair, tsa)
    bad = tmp_path/'bad-ca.pem'; bad.write_text('not a CA')
    assert not verify_model(tmp_model_file, pubkey=tmp_keypair['public'], require_timestamp=True, tsa_ca=bad)
    token = bytearray(base64.b64decode(sig.timestamp['token'])); token[-1] ^= 1
    sig.timestamp['token'] = base64.b64encode(token).decode()
    write_sig(sig, default_sig_path(tmp_model_file))
    assert not verify_model(tmp_model_file, pubkey=tmp_keypair['public'], require_timestamp=True, tsa_ca=tsa['ca'])
    with pytest.raises(LoadBlocked): require_verified(tmp_model_file, pubkey=tmp_keypair['public'], require_timestamp=True, tsa_ca=tsa['ca'])


def test_approval_timestamp_binds_chain(tmp_model_file, tmp_keypair, tsa):
    signed(tmp_model_file, tmp_keypair, tsa)
    before = sig_digest(read_sig(default_sig_path(tmp_model_file)))
    approve(tmp_model_file, key=tmp_keypair['private'], role='release', timestamp=tsa['url'], tsa_ca=tsa['ca'])
    sig = read_sig(default_sig_path(tmp_model_file))
    assert sig_digest(sig) == before
    assert read_approvals(sig, pubkeys=[tmp_keypair['public']])[0].ok
    assert verify_model(tmp_model_file, pubkey=tmp_keypair['public'], require_timestamp=True, tsa_ca=tsa['ca'])
    sig.approvals = []
    write_sig(sig, default_sig_path(tmp_model_file))
    assert not verify_model(tmp_model_file, pubkey=tmp_keypair['public'], require_timestamp=True, tsa_ca=tsa['ca'])


def test_approve_without_timestamp_clears_stale_token(tmp_model_file, tmp_keypair, tsa):
    signed(tmp_model_file, tmp_keypair, tsa)
    approve(tmp_model_file, key=tmp_keypair['private'], role='release')
    assert read_sig(default_sig_path(tmp_model_file)).timestamp is None
    assert verify_model(tmp_model_file, pubkey=tmp_keypair['public'])


def test_cli_sign_approve_verify(tmp_model_file, tmp_keypair, tsa):
    runner = CliRunner()
    result = runner.invoke(main, ['sign', str(tmp_model_file), '--name', 'CLI', '--key', str(tmp_keypair['private']), '--timestamp', tsa['url'], '--tsa-ca', str(tsa['ca'])])
    assert result.exit_code == 0, result.output
    result = runner.invoke(main, ['approve', str(tmp_model_file), '--role', 'release', '--key', str(tmp_keypair['private']), '--timestamp', tsa['url'], '--tsa-ca', str(tsa['ca'])])
    assert result.exit_code == 0, result.output
    result = runner.invoke(main, ['verify', str(tmp_model_file), '--pubkey', str(tmp_keypair['public']), '--require-timestamp', '--tsa-ca', str(tsa['ca']), '--json'])
    assert result.exit_code == 0, result.output
    assert json.loads(result.output)['timestamp']['verified']


def test_guard_no_unsigned_bypass(tmp_path):
    guard = _HubGuard(require_timestamp=True, allow_unsigned=True)
    with pytest.raises(LoadBlocked): guard._unsigned(tmp_path)


def test_timestamp_cannot_be_transplanted(tmp_model_file, tmp_keypair, tsa, tmp_path):
    sig = signed(tmp_model_file, tmp_keypair, tsa)
    other = tmp_path/'other.safetensors'; other.write_bytes(b'other model')
    target = sign_model(other, name='other', key=tmp_keypair['private'])
    target.timestamp = sig.timestamp
    write_sig(target, default_sig_path(other))
    assert not verify_model(other, pubkey=tmp_keypair['public'], require_timestamp=True, tsa_ca=tsa['ca'])


def test_wrong_but_valid_ca_rejected(tmp_model_file, tmp_keypair, tsa, tmp_path, monkeypatch):
    signed(tmp_model_file, tmp_keypair, tsa)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Test timestamp root')])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(100)
            .not_valid_before(now-dt.timedelta(days=1)).not_valid_after(now+dt.timedelta(days=10))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    wrong = tmp_path/'unrelated.pem'; wrong.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    monkeypatch.setenv('SSL_CERT_FILE', str(tsa['ca']))
    result = verify_model(tmp_model_file, pubkey=tmp_keypair['public'], require_timestamp=True, tsa_ca=wrong)
    assert not result and 'OpenSSL rejected' in result.detail


def test_failed_timestamp_approval_is_not_written(tmp_model_file, tmp_keypair, tsa):
    signed(tmp_model_file, tmp_keypair, tsa)
    path = default_sig_path(tmp_model_file); before = path.read_bytes()
    tsa['mode'] = 'nonce'
    from modelsign.timestamps import TimestampError
    with pytest.raises(TimestampError, match='nonce'):
        approve(tmp_model_file, key=tmp_keypair['private'], role='release', timestamp=tsa['url'], tsa_ca=tsa['ca'])
    assert path.read_bytes() == before


@pytest.mark.parametrize('record', [None, {}, {'type': 'unknown'}, {'type': 'rfc3161', 'token': '!'}, {'type': 'rfc3161', 'token': 'eA=='}])
def test_malformed_timestamp_fails_policy(tmp_model_file, tmp_keypair, tsa, record):
    sig = sign_model(tmp_model_file, name='bad timestamp', key=tmp_keypair['private'])
    sig.timestamp = record; write_sig(sig, default_sig_path(tmp_model_file))
    assert not verify_model(tmp_model_file, pubkey=tmp_keypair['public'], require_timestamp=True, tsa_ca=tsa['ca'])
    # Compatibility: a token is never implicitly trusted by the default verifier.
    result = verify_model(tmp_model_file, pubkey=tmp_keypair['public'])
    assert result and result.timestamp is None


def test_installed_guard_enforces_timestamp(tmp_model_file, tmp_keypair, tsa):
    from modelsign import guard
    sign_model(tmp_model_file, name='no timestamp', key=tmp_keypair['private'])
    guard.install(pubkey=tmp_keypair['public'], require_timestamp=True, tsa_ca=tsa['ca'], cover_local=False)
    try:
        with pytest.raises(LoadBlocked): guard._active._check(tmp_model_file)
        with pytest.raises(LoadBlocked): guard._active._check_oms(tmp_model_file, tmp_model_file)
        signed(tmp_model_file, tmp_keypair, tsa)
        guard._active._check(tmp_model_file)
    finally:
        guard.uninstall()


def test_missing_openssl_is_fail_closed(tmp_model_file, tmp_keypair, tsa, monkeypatch):
    signed(tmp_model_file, tmp_keypair, tsa)
    monkeypatch.setenv('MODELSIGN_OPENSSL', '/does/not/exist')
    assert not verify_model(tmp_model_file, pubkey=tmp_keypair['public'], require_timestamp=True, tsa_ca=tsa['ca'])


def test_missing_optional_dependency_does_not_break_default_verification(tmp_model_file, tmp_keypair, tsa, monkeypatch):
    import sys
    signed(tmp_model_file, tmp_keypair, tsa)
    monkeypatch.setitem(sys.modules, 'asn1crypto', None)
    assert verify_model(tmp_model_file, pubkey=tmp_keypair['public'])
    result = verify_model(tmp_model_file, pubkey=tmp_keypair['public'], require_timestamp=True, tsa_ca=tsa['ca'])
    assert not result and 'modelsign[timestamp]' in result.detail


@pytest.mark.parametrize('mode, message', [('future', 'future'), ('before_cert', 'not valid'), ('wrong_eku', 'OpenSSL rejected'), ('redirect', 'redirect'), ('content_type', 'content type'), ('ess', 'OpenSSL rejected'), ('critical', 'critical')])
def test_tsa_protocol_and_certificate_boundaries(tmp_model_file, tmp_keypair, tsa, mode, message):
    from modelsign.timestamps import TimestampError
    tsa['mode'] = mode
    with pytest.raises(TimestampError, match=message): signed(tmp_model_file, tmp_keypair, tsa)
    assert not default_sig_path(tmp_model_file).exists()


def test_total_network_deadline_preserves_signature(tmp_model_file, tmp_keypair, tsa, monkeypatch):
    import time
    from modelsign import timestamps
    from modelsign.timestamps import TimestampError
    sign_model(tmp_model_file, name='old', key=tmp_keypair['private'])
    path = default_sig_path(tmp_model_file); original = path.read_bytes()
    class SlowHandler(BaseHTTPRequestHandler):
        def log_message(self, *args): pass
        def do_POST(self):
            self.rfile.read(int(self.headers['Content-Length']))
            self.send_response(200); self.send_header('Content-Type', 'application/timestamp-reply'); self.end_headers()
            try:
                for _ in range(30):
                    self.wfile.write(b'x'); self.wfile.flush(); time.sleep(0.08)
            except (BrokenPipeError, ConnectionResetError): pass
    server = HTTPServer(('127.0.0.1', 0), SlowHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
    monkeypatch.setattr(timestamps, 'TIMEOUT', 0.3)
    try:
        start = time.monotonic()
        with pytest.raises(TimestampError, match='timed out'):
            sign_model(tmp_model_file, name='new', key=tmp_keypair['private'], timestamp=f'http://127.0.0.1:{server.server_port}', tsa_ca=tsa['ca'])
        assert time.monotonic()-start < 1.5
        assert path.read_bytes() == original
    finally:
        server.shutdown(); server.server_close(); thread.join()


def test_aws_signer_composes_with_timestamp_policy(tmp_model_file,tmp_keypair,tsa):
    import boto3
    from botocore.stub import Stubber
    from modelsign.crypto.aws_kms import AwsKmsSigner
    from modelsign.api import _message_for
    from modelsign.formats.single import hash_file
    from modelsign.identity.canonical import canonical_json
    from modelsign.approvals import build_approval_message
    arn='arn:aws:kms:us-east-1:123456789012:key/12345678-1234-1234-1234-123456789012'
    algorithm='ED25519_SHA_512'
    client=boto3.client('kms',region_name='us-east-1',aws_access_key_id='testing',aws_secret_access_key='testing')
    key=tmp_keypair['key']
    with Stubber(client) as stub:
        stub.add_response('get_public_key',{'KeyId':arn,'PublicKey':key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo),'KeySpec':'ECC_NIST_EDWARDS25519','KeyUsage':'SIGN_VERIFY','SigningAlgorithms':[algorithm]},{'KeyId':arn})
        signer=AwsKmsSigner(arn,client=client)
        message=_message_for(tmp_model_file,hash_file(tmp_model_file),canonical_json({'name':'KMS timestamp'}),name=tmp_model_file.name)
        stub.add_response('sign',{'KeyId':arn,'Signature':key.sign(message),'SigningAlgorithm':algorithm},{'KeyId':arn,'Message':message,'MessageType':'RAW','SigningAlgorithm':algorithm})
        sig=sign_model(tmp_model_file,name='KMS timestamp',signer=signer,timestamp=tsa['url'],tsa_ca=tsa['ca'])
        assert require_verified(tmp_model_file,pubkey=tmp_keypair['public'],require_timestamp=True,tsa_ca=tsa['ca'])
        when='2026-12-03T00:00:00Z'
        message=build_approval_message(role='release',approver='',signature_digest=sig_digest(sig),approved_at=when,index=0,prev_digest='')
        stub.add_response('sign',{'KeyId':arn,'Signature':key.sign(message),'SigningAlgorithm':algorithm},{'KeyId':arn,'Message':message,'MessageType':'RAW','SigningAlgorithm':algorithm})
        approve(tmp_model_file,role='release',signer=signer,when=when,timestamp=tsa['url'],tsa_ca=tsa['ca'])
        assert require_verified(tmp_model_file,pubkey=tmp_keypair['public'],require_timestamp=True,tsa_ca=tsa['ca'])
        assert read_approvals(default_sig_path(tmp_model_file),pubkeys=[tmp_keypair['public']])[0].ok
        # Exercise the complete serving flow after KMS signing and approval.
        from modelsign.attest import Attestor, verify_attestation
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        verified = verify_model(tmp_model_file, pubkey=tmp_keypair['public'],
                                require_timestamp=True, tsa_ca=tsa['ca'])
        serving_key = Ed25519PrivateKey.generate()
        statement = Attestor(verified, serving_key).attest(b'output', request=b'request')
        checks = dict(pubkey=serving_key.public_key(), output=b'output', request=b'request',
                      model_sig=default_sig_path(tmp_model_file), model_pubkey=key.public_key())
        result = verify_attestation(statement, **checks)
        assert result and result.output_checked and result.request_checked
        assert result.model_checked and result.signer_checked
        assert not verify_attestation(statement, **dict(checks, output=b'altered'))
        assert not verify_attestation(statement, **dict(checks, request=b'other'))
        assert not verify_attestation(statement, **dict(checks, model_pubkey=Ed25519PrivateKey.generate().public_key()))
        assert not verify_attestation(statement, **dict(checks, pubkey=Ed25519PrivateKey.generate().public_key()))
        stub.assert_no_pending_responses()
