# Trust bundles and rollback policy (v1.4)

These optional controls extend verification. Existing signatures still verify
without policy. No online lookup is performed during a model load.

## Signed model identity

Sign with a card containing `model_id` and `security_version`, for example:

```python
from modelsign import sign_model
sign_model('model.bin', key='publisher.pem', card={
    'name': 'Example', 'model_id': 'example.org/model', 'security_version': 12,
})
```

Versions are nonnegative safe integers, not SemVer or clock times. Increase the
security version whenever content or signed identity changes. A deployment chooses
the expected model ID; the artifact cannot choose a new namespace to evade policy.

## Deployment policy

```json
{
  "trust_bundle": "trust-bundle.json",
  "root_pubkey": "root-public.pem",
  "issuer": "example.org/security",
  "audience": "production",
  "expected_model_id": "example.org/model",
  "min_security_version": 12,
  "min_bundle_sequence": 7,
  "max_trust_age_seconds": 86400,
  "state_path": "state.json"
}
```

Paths resolve relative to the policy JSON file. Provision the root key, issuer,
audience, model identity, initial floors and policy through a trusted deployment
channel. A bundle's embedded keys are never roots of trust. See the exact bundle
format in the [design](superpowers/specs/2026-12-03-trust-rollback-design.md).

Issue a new bundle on a machine holding the offline root key:

```bash
modelsign trust-bundle sign payload.json --key root-private.pem --out trust-bundle.json
modelsign policy-state init --policy policy.json
modelsign verify model.bin --policy policy.json
```

The signing command refuses to overwrite an existing output. The state directory
must already exist. Initialization also refuses existing state; verification never
creates or resets missing state implicitly. Omit state_path for stateless policy.

For a version floor without a bundle:

```bash
modelsign verify model.bin --pubkey publisher-public.pem \
  --model-id example.org/model --min-security-version 12
```

With a bundle, verification uses an authorized model key; an additional --pubkey
must agree. CLI values conflicting with a policy file fail instead of silently
overriding it. --allow-embedded-key cannot weaken an enabled policy.

## Python and loading guards

```python
from modelsign.policy import load_policy
from modelsign.guard import require_verified, install
policy = load_policy('policy.json')
result = require_verified('model.bin', policy=policy)
# Or, before loading models through supported Hub/Transformers entry points:
install(policy=policy)
```

Required timestamp arguments remain available and compose with this policy.
Approval requirements can be included in policy as required_approval_roles,
min_approvals, approver_pubkeys and approver_keyring_dir. Approver trust is separate
from bundle model_signer grants. All required approvals and timestamps must pass
before model state advances. Legacy CLI approval flags now use this same pipeline.

Enabled policy blocks unsigned fallbacks. Installed policy requires local
coverage and whole-artifact verification; allow_per_file and cover_local=False
are rejected with policy. OMS P-256 policy is available in 1.5 development; see [the control-plane guide](control-plane.md). Unsupported native approval/timestamp requirements still reject for OMS.

## Current authorization, not historical acceptance

Bundles must be current under the verifier's trusted wall clock, meet configured
age/sequence floors, and name the configured issuer/audience. The publisher must
be currently authorized for the exact model ID and within its validity interval.
Any revoked publisher is rejected, including previously timestamped artifacts.
`issued_at <= now < expires_at` and `valid_from <= now < valid_until`; there is no
implicit grace interval. A TSA timestamp does not override revocation or expiry.

## Persistent state and recovery

Persistent state currently requires POSIX flock (Linux/macOS), a writable local
filesystem supporting atomic replacement/fsync, and a stable trusted state path.
Unsupported locking fails closed; it never silently falls back to stateless mode.
Do not use distributed or snapshot-restored filesystems as a consensus mechanism.

All model policies under the same root/issuer/audience must use one state file.
A newer verified bundle advances shared trust state even if the model is rejected;
this remembers revocation. Model state advances only after every required check
succeeds. Equal bundle sequence with a different payload is rejected. Equal model
version with different content or signed identity is rejected. Authorized leaf-key
rotation preserves model floors under the stable root scope.

Missing, corrupt, wrong-scope or unwritable state blocks loading. Concurrent
verifiers recheck the bundle/model records while locked before committing; a
superseded bundle causes a retryable policy failure, not success with stale trust.
Keep the lock file with the state file and never remove it while verifiers run.

An explicit administrative reset is available, not a per-load bypass:

```bash
modelsign policy-state reset --policy policy.json \
  --backup previous-state.audit.json --reason 'approved recovery ticket 123' \
  --confirm-reset
```

This resets the ENTIRE shared state's observations to that policy's configured
floors, including observations for other models. The exclusive audit backup records
the previous state and reason; it is not cryptographically authenticated. Stop all
verifiers before recovery. For root migration, initialize a new scoped state file
with independently reviewed floors, distribute the new policy/root explicitly,
and preserve the old state for audit. Never automatically lower floors on errors.

Local state cannot resist a privileged actor replacing it, a restored machine
snapshot, or rollback on another host. First-use protection needs configured
floors. An unexpired older bundle can be replayed on a fresh host without a
sequence floor. Models already loaded into memory are not retroactively unloaded.

CLI exit statuses: `verify` returns 0 for acceptance, 1 for a rejected artifact or
policy check, and 2 when verification cannot be configured or attempted. With
`--json`, malformed policy configuration returns a structured failure object.
The runnable `examples/trust_policy_demo.py` exercises these CLI acceptance and
rejection statuses rather than merely inspecting a result in Python.
