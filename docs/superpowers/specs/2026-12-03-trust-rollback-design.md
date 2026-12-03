# ModelSign v1.4.0: signed trust bundles and rollback policy

Status: implemented on the v1.4 development branch; not published to PyPI. Baseline: published v1.3.0.
This document records the accepted direction and implementation choices proposed
by Codex. It is not a claim that v1.3.0 provides these protections.

## Purpose and scope

A deployment should reject an otherwise valid model signature when its publisher
is no longer authorized, its trust metadata is stale, or its signed security
version is below deployment policy. Keep verification offline and backwards
compatible unless the caller explicitly enables the new policy.

Deliver v1.4 in two increments: signed bundles plus explicit version/sequence
floors first; optional persistent rollback state second. Both must use the same
policy evaluator in the API, CLI, direct guard and installed loader guard.
No separate policy interpretation in each entry point.

## Approaches

1. Explicit floors and a root-signed local bundle: auditable, reproducible and
   stateless, but operators must advance floors and refresh metadata.
2. The same policy plus local high-water marks: catches rollback after observation,
   but introduces locking, persistence, recovery and first-use limitations.
3. A complete secure update client such as TUF: broader role separation and update
   distribution, with substantially more integration scope.

Use (1), then optional (2). This is not a TUF implementation or replacement.
Do not add a custom online transparency service, KMS provisioning, C2PA, or a
commercial hosting promise. v2 is reserved for intentional compatibility changes,
not for renaming optional functionality.

## Existing code and integration points

- `identity/card.py`: ModelCard preserves unknown fields in `extra`, flattened by
  to_dict. Add explicit optional model_id/security_version fields and reject extra
  collisions with reserved fields; do not silently reinterpret conflicting values.
- `api.py`: verify_model returns the actual verified signer_key and content hash.
  Evaluate policy against those values, never the embedded key or display fingerprint.
- `guard.py`: require_verified and installed guards must accept the same policy.
  Required policy must not be bypassed by allow_unsigned, OMS fallback, or exceptions.
- `timestamps.py`: RFC 3161 authenticates an envelope existence bound, not the
  model-signing key's authorization. v1.4 current-authorization policy is independent.
- `attest.py`: statements remain serving-key claims; no implicit policy proof is
  added to them. Callers obtain the VerifyResult through the policy-enforcing path.

## Trust anchors and wire format

Deployments provision one Ed25519 root public key, expected issuer and audience
out of band. Never accept an embedded root as authority. Root rotation is an
explicit deployment change in v1.4; it must preserve or deliberately migrate state.

`trust-bundle.json` is a strict JSON object with `signed` and `signature` fields:

```json
{
  "signed": {
    "type": "modelsign-trust-bundle",
    "schema_version": 1,
    "issuer": "example.org/model-security",
    "audience": "production",
    "sequence": 12,
    "issued_at": "2026-12-03T00:00:00Z",
    "expires_at": "2026-12-04T00:00:00Z",
    "keys": [{
      "key_id": "sha256:<64 lowercase hex of raw public key>",
      "public_key": "<canonical base64 of 32-byte Ed25519 key>",
      "valid_from": "2026-12-01T00:00:00Z",
      "valid_until": "2027-01-01T00:00:00Z",
      "revoked_at": null,
      "revocation_reason": null,
      "model_ids": ["example.org/finsense-v5"],
      "roles": ["model_signer"]
    }]
  },
  "signature": "<canonical base64 of 64-byte Ed25519 signature>"
}
```

Sign `b"modelsign-trust-bundle-v1\x00" + canonical_json(signed)` with the pinned
root. The signature field is outside its signed payload. Key IDs are lookup
identifiers; authorization uses full decoded key bytes and validates the key ID.
Model IDs are exact matches: no wildcard, prefix, or case-fold matching in v1.4.
A key may authorize multiple exact model IDs; key rotation does not reset a
model's floor. A missing key or missing model authorization means reject.

Parsing rejects duplicate JSON keys, unknown schema fields, invalid Unicode,
NaN/infinities, malformed base64, duplicate key IDs and contradictory records.
Optional revocation fields must both be null or both present. Allowed reasons:
key_compromise, superseded, administrative. Unknown reasons fail closed.
Only model_signer is defined in v1.4; approval and TSA trust remain separately
configured and must not be inferred from these grants.

Proposed limits: bundle <=1 MiB; <=1024 key entries; <=1024 model IDs per entry;
identifiers <=256 ASCII characters, nonempty; safe integers in [0, 2^53-1], bool
and float rejected. Timestamps are real UTC calendar instants in YYYY-MM-DDTHH:MM:SSZ.
These limits are implementation choices, not upstream protocol requirements.

## Signed model fields

```json
{"name":"FinSense v5","model_id":"example.org/finsense-v5","security_version":12}
```

These fields are inside the signed identity. `security_version` is an integer,
not SemVer or a date; never order using signed_at. Validate on signing when
present, and independently after signature verification under required policy.
Legacy cards continue to work without new policy; required rollback policy rejects
missing model_id/version. The deployment supplies expected_model_id; the artifact
cannot select a different identity to escape an existing floor.

## v1.4 authorization semantics

Capture one trusted wall-clock instant `now` for the verification attempt.
Require issued_at <= now < expires_at, issued_at < expires_at, and optional
max_trust_age with now-issued_at <= configured age. No implicit grace period.
The root signer and verifier must use synchronized clocks; wrong local time can
invalidate these guarantees. Validate key intervals valid_from < valid_until.

Require key.valid_from <= now < key.valid_until. Any non-null revoked_at rejects
the key immediately for model acceptance, regardless of timestamp or reason.
Future scheduled revocations are not represented as revoked records; use
valid_until for planned cessation. A revoked_at after bundle issued_at is invalid.

This is deliberately CURRENT authorization, not historical acceptance. It rejects
artifacts signed by expired, retired or compromised keys even if their timestamps
predate retirement. An RFC 3161 timestamp cannot prove the actual signing instant
or that signing occurred after valid_from. Do not market this policy as proof
that the key was valid at signing. Historical policy is deferred and would need
separate semantics, TSA accuracy handling and explicit opt-in.

## Proposed API and commands (not available in v1.3.0)

Create an immutable VerificationPolicy holding trust_bundle path, root_pubkey,
issuer, audience, expected_model_id, optional min_security_version,
min_bundle_sequence, max_trust_age_seconds and optional state_path. Include explicit
required_approval_roles, min_approvals, approver_pubkeys and approver_keyring_dir;
approver identities are full key bytes resolved through these separate trusted
inputs, not inferred from a bundle model_signer grant.
Pass `policy=` to verify_model, require_verified and install. Policy does not
replace required timestamp, trusted approval or name-binding checks.
Move required-approval enforcement into the shared verification pipeline before
its state commit. Today the CLI calls require_approval after verify_model returns;
that ordering must change. Translate existing CLI approval flags into the shared
verification request, preserving their current role/quorum semantics. API and
guards use the same request. No path may commit a high-water mark and then perform
required approval checks outside the verifier. Read/display-only approval reporting
may remain outside. Test the approval-rejected high-version artifact explicitly.

A CLI policy file supplies these settings; paths resolve relative to the policy
file, never relative to an untrusted model directory. Explicit CLI overrides must
be documented; conflicting values reject rather than silently weaken policy.

Proposed flags: --policy FILE, --min-security-version INT. Standalone version-floor
use requires --model-id ID and a trusted pubkey/keyring. A bundle can supply the
trusted signing key after authenticating the root and model grant; if --pubkey is
also supplied, both constraints must agree. An enabled policy never falls back to
an embedded-only key. Reject model-signer policy on OMS-only verification until an
explicit adapter exists. CLI errors and failed JSON results identify the policy
stage without exposing credentials.

Bundle issuance is a separate offline command that validates the payload before
root-signing it. Verification never fetches artifact-supplied URLs. Operators
refresh a local bundle independently (HTTPS may transport bytes; the signature is
the authority). Keep signing-root private keys off serving machines.

## Floors, state and transaction ordering

Effective model floor = max(configured floor, persisted high-water mark).
Scope model state by (pinned root fingerprint or explicit publisher-key identity,
issuer, audience, expected_model_id). For bundle-authorized rotations use the stable
root scope, not the rotating leaf key. State from a different scope cannot apply.

Bundle state is scoped ONLY by (root fingerprint, issuer, audience), never by
model ID. One configured state file holds that scope's bundle record plus a map of
model IDs to model-state records. All processes and all model policies that share
this trust scope must use that same state path and lock. Initialization pins the
scope in the file header; a scope mismatch rejects. A model-specific state file is
not a supported layout. Separate hosts/files do not share observations: operators
must distribute configured sequence floors or use a future coordinated service.
There is no claim of cross-machine revocation memory.

Bundle state stores highest accepted sequence plus canonical signed-payload digest.
Reject lower sequences. At an equal sequence, reject a different signed payload;
accept an identical payload without needlessly rewriting state. Model state stores
highest security_version and authenticated content/identity binding. For an equal
version, require the same content and canonical identity digest; a re-signing or
publisher rotation may be allowed if that binding is unchanged and current policy
accepts the key. Different artifact content requires a higher version.

Two distinct transactions are necessary:
1. After validating root signature, scope, schema, freshness and sequence, atomically
   record acceptance of the bundle BEFORE checking the candidate model. This ensures
   a freshly learned revocation is not forgotten just because that model is rejected.
2. Only after ALL model signature, identity, trust, timestamp, approval and rollback
   checks succeed, atomically commit the model high-water mark, then return success.

Do not advance model state for rejected signatures or unauthorized high-version
artifacts. Do not roll back accepted trust state on model failure. No signed_at
value participates in either version ordering.

Use an interprocess lock and read/check/write transaction for each state file;
write a mode-0600 temporary file, flush/fsync, atomically replace, and sync its
parent directory where supported. Re-read while locked before comparing values.
If a newer bundle was committed concurrently, fail with a retryable policy error
and refresh/reverify; never return success under superseded bundle state. If model
state advanced concurrently, reapply its floor and equal-version binding check.

An explicitly enabled state path fails closed on missing, corrupted, wrong-scope,
unwritable or unsupported-lock state. An explicit initialization command creates
it without overwriting existing state and records deployment floors. No silent
TOFU bootstrap or automatic reset on read errors. Provide migration/reset as an
explicit administrative operation with a backup and recorded reason, not a
per-load --force bypass. Crash recovery must not lower accepted state.

The guarantee is monotonic policy acceptance among cooperating processes using
this state. It cannot stop a privileged actor deleting/replacing state, a restored
VM snapshot, or a model already in memory. First deployment needs externally
provisioned floors; an old but unexpired bundle remains replayable on a fresh
machine without a sequence floor. This is not remote transparency or consensus.

## Acceptance tests and release gates

| Test | Required outcome |
|---|---|
| Altered bundle, wrong root, issuer or audience | Reject |
| Duplicate JSON keys/records, float/bool sequence, unknown schema/reason | Reject |
| Expired/future bundle, excessive age, clock boundary | Reject deterministically |
| Unknown/expired/revoked key, wrong model grant | Reject |
| Compromised key with old valid TSA token | Reject |
| Missing signed identity fields under required policy | Reject |
| Artifact chooses another model ID or huge unauthorized epoch | Reject; model state unchanged |
| Version 12 then 11, sequence 12 then 11 | Reject regression |
| Equal sequence with changed bundle payload | Reject |
| Equal model version with changed content or identity | Reject |
| Authorized key rotation, same model identity | Preserve floor |
| Fresh valid revocation bundle rejects model A; old bundle replay for model B in the same state scope follows | Reject old bundle |
| Bad bundle/model signature | Never advance the corresponding state |
| Concurrent writers accepting different epochs | Atomic monotonic state |
| Crash around replace/fsync; corrupt/missing/unwritable state | No silent reset or successful load |
| Timestamp/approval failure after bundle acceptance | Keep bundle state; do not advance model state |
| Guard unsigned/OMS fallback with policy enabled | Reject bypass |
| Existing v1.3 signatures without new policy | Still verify |
| Actual revoked-key and rollback CLI demo | Deterministic rejection, documented exit statuses |

Release requires supported-Python CI, independent review of policy/state ordering,
reproducible adversarial tests, and a runnable example. Do not ship local-state
claims until filesystem/process-race tests pass. This design does not establish
that these features have been built or audited.

## References

TUF's signed versions, expirations and persistent client state are relevant prior
art for rollback/freeze defenses; the small format here does not implement its
role structure or claim compatibility: https://theupdateframework.github.io/specification/latest/

RFC 3161 defines timestamp tokens and accuracy: https://www.rfc-editor.org/rfc/rfc3161
RFC 8785 defines the canonical JSON already used by ModelSign: https://www.rfc-editor.org/rfc/rfc8785
