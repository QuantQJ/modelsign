"""Regression checks for mutable envelope metadata versus signed references."""
from modelsign.api import default_sig_path, sign_model, verify_model
from modelsign.approvals import approve, read_approvals
from modelsign.lineage import verify_lineage
from modelsign.sig import read_sig, write_sig


def test_metadata_edit_invalidates_existing_approval(tmp_path, tmp_keypair):
    model = tmp_path / 'model.bin'
    model.write_bytes(b'weights')
    sign_model(model, name='Model', key=tmp_keypair['private'])
    approve(model, key=tmp_keypair['private'], role='release')
    path = default_sig_path(model)
    assert read_approvals(path, pubkeys=[tmp_keypair['public']])[0].ok
    sig = read_sig(path)
    sig.signed_at = '2000-01-01T00:00:00Z'
    write_sig(sig, path)
    assert verify_model(model, pubkey=tmp_keypair['public']).verified
    approval = read_approvals(path, pubkeys=[tmp_keypair['public']])[0]
    assert not approval.ok
    assert approval.error == 'signed over a different signature'


def test_metadata_edit_cannot_satisfy_complete_lineage(tmp_path, tmp_keypair):
    parent = tmp_path / 'parent.bin'
    child = tmp_path / 'child.bin'
    parent.write_bytes(b'parent')
    child.write_bytes(b'child')
    sign_model(parent, name='Parent', key=tmp_keypair['private'])
    sign_model(child, name='Child', key=tmp_keypair['private'],
               parent=default_sig_path(parent))
    options = dict(search=[default_sig_path(parent)], pubkey=tmp_keypair['public'])
    assert verify_lineage(child, require_complete=True, **options).verified
    sig = read_sig(default_sig_path(parent))
    sig.signed_at = '2000-01-01T00:00:00Z'
    write_sig(sig, default_sig_path(parent))
    assert verify_model(parent, pubkey=tmp_keypair['public']).verified
    strict = verify_lineage(child, require_complete=True, **options)
    assert not strict.verified and not strict.complete
    partial = verify_lineage(child, **options)
    assert partial.verified and not partial.complete
    assert partial.chain[-1].error == 'parent signature not found'
