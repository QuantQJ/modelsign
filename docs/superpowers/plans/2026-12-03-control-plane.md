# Control Plane Implementation Plan
> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:executing-plans.
**Goal:** Central administration, authenticated automatic bundle retrieval and fleet
rollback enforcement for ModelSign and OMS.
**Architecture:** Optional FastAPI service, SQLite atomic admission, stdlib HTTPS
client, shared policy verifier. Signed bundles remain root-authenticated locally.
**Tech Stack:** Python, cryptography, SQLite, FastAPI/Uvicorn, plain HTML/JS.
**Spec:** docs/superpowers/specs/2026-12-03-control-plane.md

## Global Constraints
No private keys on server. Root pin required. 1 MiB bounds. No remote fallback.
Single local durable database; no distributed consensus claim. Preserve v1.4 APIs.

## Review Focus
- Concurrent revoked/stale bundle admission must fail atomically.
- Unauthenticated/worker credentials cannot administer policy or other models.
- Unsigned version metadata cannot poison a floor.
- Redirects, outages, malformed payloads and disk failures fail closed.
- OMS ignore lists and mixed formats must not weaken policy.

## Tasks
- [x] 1. Tests then algorithm-tagged trust keys and OMS policy adapter:
  trust_bundle.py, oms.py, policy.py, guard.py, cli.py; tests/test_oms_policy.py.
  Verify signed identity/version and local rollback on both formats.
- [x] 2. Tests then SQLite service store:
  control/store.py and tests/test_control_store.py. Atomic bundle/policy/admission,
  credential revocation and exact model scopes; concurrent clients and stale proof.
- [x] 3. Tests then transport/API and shared client integration:
  control/client.py, control/server.py, policy.py, tests/test_control_api.py.
  Exercise actual verifier against API, no silent downgrade, independent nodes.
- [x] 4. CLI/dashboard/deployment/demo:
  control/cli.py, control/static/*, docs/control-plane.md, examples/control_plane_demo.py,
  deploy/control-plane/*. Test CLI setup, dashboard access and end-to-end workflow.
- [x] 5. Full tests, mypy, build/package install, live localhost exercise, fresh review,
  fix findings, push reviewable PR and report exact deployment/release status.


## Execution record
Native execution in /Users/qj/modelsign-control, isolated from published main.
Tests were introduced before their corresponding implementations; review regressions
reproduced OMS path-binding, compatibility encoding and local-before-central issues.
Ruling: use a locked before_commit callback rather than an unlocked preflight;
this preserves local ordering across concurrent verifiers during admission.
Ruling: include canonical authenticated OMS statement digest in policy identity;
this binds resource names and ignore settings, while legacy bundles preserve
their original result shape.
Ruling: page dashboard/status and summarize large audit details instead of allowing
unbounded responses. Complete records remain in SQLite.
Fresh reviewer found no remaining critical/important issue in the corrected scope.
Docker Compose validates, but daemon is unavailable; container runtime/TLS rollout
is not claimed. Real native HTTP service, fresh wheel, browser and upstream OMS
verification were executed. No production fleet or public service was changed.
