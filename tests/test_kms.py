"""AWS SDK boundary tests with real Ed25519 signatures, no cloud calls."""
import base64
import importlib.util
import json
from pathlib import Path

import pytest
from click.testing import CliRunner
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from modelsign.api import sign_model, verify_model, default_sig_path, _message_for
from modelsign.approvals import approve, read_approvals, build_approval_message
from modelsign.crypto.sign import sign_bytes
from modelsign.formats.single import hash_file
from modelsign.identity.canonical import canonical_json
from modelsign.sig import read_sig, sig_digest
from modelsign.cli import main

ARN = 'arn:aws:kms:us-east-1:123456789012:key/12345678-1234-1234-1234-123456789012'
ALGORITHM = 'ED25519_SHA_512'


@pytest.fixture
def aws(tmp_keypair):
    import boto3
    from botocore.stub import Stubber
    client = boto3.client('kms', region_name='us-east-1', aws_access_key_id='testing', aws_secret_access_key='testing')
    stub = Stubber(client)
    key = tmp_keypair['key']
    der = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    response = {'KeyId': ARN, 'PublicKey': der, 'KeySpec': 'ECC_NIST_EDWARDS25519', 'KeyUsage': 'SIGN_VERIFY', 'SigningAlgorithms': [ALGORITHM]}
    with stub:
        yield client, stub, key, response
        stub.assert_no_pending_responses()


def queue_sign(stub, key, message, **overrides):
    response = {'KeyId': ARN, 'Signature': key.sign(message), 'SigningAlgorithm': ALGORITHM}
    response.update(overrides)
    stub.add_response('sign', response, {'KeyId': ARN, 'Message': message, 'MessageType': 'RAW', 'SigningAlgorithm': ALGORITHM})


def test_remote_signer_api_and_offline_verification(tmp_model_file, tmp_keypair, aws):
    from modelsign.crypto.aws_kms import AwsKmsSigner
    client, stub, key, response = aws
    stub.add_response('get_public_key', response, {'KeyId': 'alias/modelsign'})
    signer = AwsKmsSigner('alias/modelsign', client=client)
    message = _message_for(tmp_model_file, hash_file(tmp_model_file), canonical_json({'name': 'KMS test'}), name=tmp_model_file.name)
    queue_sign(stub, key, message)
    sig = sign_model(tmp_model_file, name='KMS test', signer=signer)
    assert base64.b64decode(sig.signature) == key.sign(message)
    assert verify_model(tmp_model_file, pubkey=tmp_keypair['public'])
    assert 'kms' not in json.dumps(sig.identity).lower() or sig.identity == {'name': 'KMS test'}


def test_signer_interface_and_conflicting_key(tmp_model_file, tmp_keypair):
    class ExternalSigner:
        def public_key(self): return tmp_keypair['key'].public_key()
        def sign(self, message): return tmp_keypair['key'].sign(message)
    sign_model(tmp_model_file, name='remote', signer=ExternalSigner())
    assert verify_model(tmp_model_file, pubkey=tmp_keypair['public'])
    with pytest.raises(Exception, match='mutually exclusive'):
        sign_model(tmp_model_file, name='bad', key=tmp_keypair['private'], signer=ExternalSigner())


@pytest.mark.parametrize('field,value', [('KeySpec','RSA_2048'), ('KeyUsage','ENCRYPT_DECRYPT'), ('SigningAlgorithms',['ED25519_PH_SHA_512'])])
def test_unsupported_kms_key_rejected(aws, field, value):
    from modelsign.crypto.aws_kms import AwsKmsSigner
    client, stub, key, response = aws
    response[field] = value
    stub.add_response('get_public_key', response, {'KeyId': ARN})
    with pytest.raises(ValueError): AwsKmsSigner(ARN, client=client)


def test_oversize_is_not_silently_prehashed(aws):
    from modelsign.crypto.aws_kms import AwsKmsSigner
    client, stub, key, response = aws
    stub.add_response('get_public_key', response, {'KeyId': ARN})
    signer = AwsKmsSigner(ARN, client=client)
    queue_sign(stub,key,b'x'*4096)
    assert signer.sign(b'x'*4096) == key.sign(b'x'*4096)
    with pytest.raises(ValueError, match='4096'): signer.sign(b'x'*4097)


@pytest.mark.parametrize('bad', ['signature','key','algorithm'])
def test_unexpected_kms_response_fails_without_overwrite(tmp_model_file, tmp_keypair, aws, bad):
    from modelsign.crypto.aws_kms import AwsKmsSigner
    client, stub, key, response = aws
    sign_model(tmp_model_file, name='original', key=key)
    path=default_sig_path(tmp_model_file); original=path.read_bytes()
    stub.add_response('get_public_key', response, {'KeyId': ARN})
    signer=AwsKmsSigner(ARN,client=client)
    message=_message_for(tmp_model_file,hash_file(tmp_model_file),canonical_json({'name':'new'}),name=tmp_model_file.name)
    overrides = {'signature': {'Signature': b'x'*64}, 'key': {'KeyId': ARN+'x'}, 'algorithm': {'SigningAlgorithm':'ED25519_PH_SHA_512'}}[bad]
    queue_sign(stub,key,message,**overrides)
    with pytest.raises(ValueError): sign_model(tmp_model_file,name='new',signer=signer)
    assert path.read_bytes()==original


def test_kms_approval(tmp_model_file,tmp_keypair,aws):
    from modelsign.crypto.aws_kms import AwsKmsSigner
    client,stub,key,response=aws
    original=sign_model(tmp_model_file,name='model',key=key)
    stub.add_response('get_public_key',response,{'KeyId':ARN})
    signer=AwsKmsSigner(ARN,client=client)
    when='2026-12-03T00:00:00Z'
    msg=build_approval_message(role='release',approver='tester',signature_digest=sig_digest(original),approved_at=when,index=0,prev_digest='')
    queue_sign(stub,key,msg)
    approve(tmp_model_file,signer=signer,role='release',approver='tester',when=when)
    assert read_approvals(default_sig_path(tmp_model_file),pubkeys=[tmp_keypair['public']])[0].ok


def test_cli_key_selection_rejects_ambiguity(tmp_model_file,tmp_keypair):
    runner=CliRunner()
    for cmd,args in [('sign',['--name','m']),('approve',['--role','release'])]:
        result=runner.invoke(main,[cmd,str(tmp_model_file),*args,'--key',str(tmp_keypair['private']),'--kms-key-id',ARN])
        assert result.exit_code != 0
        assert 'mutually exclusive' in result.output


def test_cli_kms_sign(tmp_model_file,tmp_keypair,aws,monkeypatch):
    import boto3
    client,stub,key,response=aws
    monkeypatch.setattr(boto3,'client',lambda *a,**kw:client)
    stub.add_response('get_public_key',response,{'KeyId':ARN})
    message=_message_for(tmp_model_file,hash_file(tmp_model_file),canonical_json({'name':'CLI'}),name=tmp_model_file.name)
    queue_sign(stub,key,message)
    result=CliRunner().invoke(main,['sign',str(tmp_model_file),'--name','CLI','--kms-key-id',ARN,'--aws-region','us-east-1'])
    assert result.exit_code == 0,result.output
    assert verify_model(tmp_model_file,pubkey=tmp_keypair['public'])


def test_kms_service_denial_preserves_approval(tmp_model_file,tmp_keypair,aws):
    from modelsign.crypto.aws_kms import AwsKmsSigner
    client,stub,key,response=aws
    sign_model(tmp_model_file,name='existing',key=key)
    path=default_sig_path(tmp_model_file); original=path.read_bytes()
    stub.add_response('get_public_key',response,{'KeyId':ARN})
    signer=AwsKmsSigner(ARN,client=client)
    stub.add_client_error('sign',service_error_code='AccessDeniedException',service_message='Denied')
    with pytest.raises(ValueError,match='signing failed'):
        approve(tmp_model_file,signer=signer,role='release')
    assert path.read_bytes()==original


def test_invalid_spki_rejected(aws):
    from modelsign.crypto.aws_kms import AwsKmsSigner
    client,stub,key,response=aws
    response['PublicKey']=b'not a public key'
    stub.add_response('get_public_key',response,{'KeyId':ARN})
    with pytest.raises(ValueError,match='resolve'): AwsKmsSigner(ARN,client=client)


def test_explicit_key_arn_cannot_resolve_to_another_key(aws):
    from modelsign.crypto.aws_kms import AwsKmsSigner
    client,stub,key,response=aws
    response['KeyId']=ARN+'-other'
    stub.add_response('get_public_key',response,{'KeyId':ARN})
    with pytest.raises(ValueError,match='requested'): AwsKmsSigner(ARN,client=client)


def test_missing_sdk_has_no_effect_on_local_signing(tmp_model_file,tmp_keypair,monkeypatch):
    import sys
    from modelsign.crypto.aws_kms import AwsKmsSigner
    monkeypatch.setitem(sys.modules,'boto3',None)
    sign_model(tmp_model_file,name='local',key=tmp_keypair['private'])
    assert verify_model(tmp_model_file,pubkey=tmp_keypair['public'])
    with pytest.raises(ValueError,match=r'modelsign\[aws-kms\]'): AwsKmsSigner(ARN)


def test_untrusted_remote_result_does_not_get_written(tmp_model_file,tmp_keypair):
    class BadSigner:
        def public_key(self): return tmp_keypair['key'].public_key()
        def sign(self,message): return Ed25519PrivateKey.generate().sign(message)
    with pytest.raises(ValueError,match='local verification'):
        sign_model(tmp_model_file,name='bad',signer=BadSigner())
    assert not default_sig_path(tmp_model_file).exists()


def test_oversized_identity_preserves_file(tmp_model_file,tmp_keypair,aws):
    from modelsign.crypto.aws_kms import AwsKmsSigner
    client,stub,key,response=aws
    sign_model(tmp_model_file,name='existing',key=key)
    path=default_sig_path(tmp_model_file);original=path.read_bytes()
    stub.add_response('get_public_key',response,{'KeyId':ARN})
    signer=AwsKmsSigner(ARN,client=client)
    with pytest.raises(ValueError,match='4096'):
        sign_model(tmp_model_file,card={'name':'oversized','extra':{'large':'x'*5000}},signer=signer)
    assert path.read_bytes()==original


def test_cli_region_without_kms_is_rejected(tmp_model_file,tmp_keypair):
    r=CliRunner().invoke(main,['sign',str(tmp_model_file),'--name','x','--key',str(tmp_keypair['private']),'--aws-region','us-east-1'])
    assert r.exit_code != 0 and '--aws-region requires' in r.output


def test_signer_key_change_cannot_write_unverifiable_signature(tmp_model_file,tmp_keypair):
    second=Ed25519PrivateKey.generate()
    class ChangingSigner:
        def __init__(self): self.reads=0
        def public_key(self):
            self.reads+=1
            return (tmp_keypair['key'] if self.reads<=2 else second).public_key()
        def sign(self,message): return second.sign(message)
    with pytest.raises(ValueError,match='local verification'):
        sign_model(tmp_model_file,name='rotation',signer=ChangingSigner())
    assert not default_sig_path(tmp_model_file).exists()


def test_cli_kms_approval(tmp_model_file,tmp_keypair,aws,monkeypatch):
    import boto3
    import modelsign.approvals as approvals_module
    client,stub,key,response=aws
    original=sign_model(tmp_model_file,name='model',key=key)
    when='2026-12-03T00:00:00Z'
    monkeypatch.setattr(boto3,'client',lambda *a,**kw:client)
    monkeypatch.setattr(approvals_module.time,'strftime',lambda *a,**kw:when)
    stub.add_response('get_public_key',response,{'KeyId':ARN})
    message=build_approval_message(role='release',approver='CLI',signature_digest=sig_digest(original),approved_at=when,index=0,prev_digest='')
    queue_sign(stub,key,message)
    result=CliRunner().invoke(main,['approve',str(tmp_model_file),'--role','release','--approver','CLI','--kms-key-id',ARN,'--aws-region','us-east-1'])
    assert result.exit_code==0,result.output
    assert read_approvals(default_sig_path(tmp_model_file),pubkeys=[tmp_keypair['public']])[0].ok
