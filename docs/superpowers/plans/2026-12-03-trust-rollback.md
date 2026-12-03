# Trust and rollback implementation plan

> **For agentic workers:** Use superpowers:executing-plans to implement task-by-task.

Goal: implement the reviewed v1.4 policy without changing legacy verification defaults.
Architecture: strict signed-bundle module; locked state store; one shared policy
wrapper around existing verification; CLI and guards delegate to that wrapper.
Tech stack: Python >=3.9, existing Ed25519/JCS, stdlib filesystem locks.
Spec: ../specs/2026-12-03-trust-rollback-design.md

## Global constraints

- Offline verification; independently pinned root; full key bytes for authorization.
- Safe integer range 0..2^53-1 (not bool/float); exact model/scope matching.
- Bundles <=1 MiB, <=1024 keys and model IDs per key; identifiers <=256 ASCII chars.
- Current authorization only; all revocations reject; expired bundles/keys reject.
- Accept trust state before model checks; commit model state after all required checks.
- Legacy no-policy verification remains compatible. No silent state initialization/reset.

## Review focus

- Invalid JSON types/duplicates must fail closed: bundle tests.
- A revoked model must not permit an older bundle next: policy integration tests.
- High versions with missing approvals must not poison state: policy tests.
- Racing verifiers must recheck bundle and model versions under one lock: state tests.
- Installed loader unsigned/OMS fallback must not escape policy: guard tests.

### Task 1: signed bundle and identity
Files: trust_bundle.py, identity/card.py, tests/test_trust_bundle.py.
Interface: issue_bundle(payload,key)->dict; verify_bundle(document,root,issuer,audience,now,min_sequence,max_age)->dict;
strict_load(path)->dict; key_id(raw)->str; PolicyError.
- [x] Write failing tests for signature/scope/revocation schema, time bounds, duplicate JSON and identity collisions.
- [x] Implement bounded strict parser, payload validation and domain-separated signing.
- [x] Run tests and commit.

### Task 2: persistent state
Files: policy_state.py, tests/test_policy_state.py.
Interface: initialize_state(path,scope,model_floors,bundle_floor); accept_bundle(path,scope,sequence,digest);
commit_model(path,scope,model_id,version,binding,bundle)->None.
- [x] Write failures for missing/corrupt state, rollback/equivocation and cross-model bundle memory.
- [x] Implement POSIX interprocess lock, atomic/fsynced state writes; fail closed on unsupported platforms.
- [x] Test process races, failure before replacement, equal-version identity binding and commit-time bundle recheck; commit.

### Task 3: shared policy API
Files: policy.py, api.py, guard.py, tests/test_policy.py.
Interface: frozen VerificationPolicy; load_policy(path); verify_model(...,policy=); policy enforcement accepts
trusted bundle keys, current authorization, version floors, approvals and state in documented order.
- [x] Write failing integration tests including revoked key/old replay, failed approval and timestamp, unsigned/OMS guard paths.
- [x] Add a policy wrapper around legacy verifier; preserve exact successful verification key/content results.
- [x] Thread policy through direct and installed guard; test and commit.

### Task 4: CLI and docs
Files: cli.py, docs/trust-policy.md, examples/trust_policy_demo.py, tests/test_policy_cli.py.
Commands: verify --policy/--model-id/--min-security-version; trust-bundle sign; policy-state init.
- [x] Test CLI floor and revocation failures, relative policy paths and option conflicts before implementation.
- [x] Translate approval requirements into shared policy before state commit; implement issuance/state initialization commands.
- [x] Run a reproducible offline demo and full test/mypy/build suite. Independent whole-branch review; fix findings.
- [x] Push reviewable branch/PR. No release claim until checks finish.

## Ledger

Execution authorized by user “implement”; no repeated planning confirmation needed.

Tasks 1–4 implemented. Independent whole-branch review completed; all important findings fixed and scoped re-review clear. Full validation and branch publication are recorded in the v1.4 development review.
