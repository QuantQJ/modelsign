# ModelSign Control: central policy and fleet admission

This optional self-hosted service distributes root-signed trust bundles, manages
model version floors and disable controls, and serializes accepted model versions
across enrolled clients. Its dashboard manages bundles, policies and credentials
and displays fleet state and paged audit history.

**Status:** available in ModelSign 1.5.0.
Install with `pip install "modelsign[control]==1.5.0"`. Clients need only the base
package; FastAPI/Uvicorn are optional server dependencies.

## Trust model

The server holds public root material, hashed bearer credentials and policy state,
never root or publisher private keys. Administrators publish already root-signed
bundles. Clients independently verify the signature, root, issuer and audience.

Each enrolled load fetches the current bundle over authenticated HTTPS, verifies
artifact bytes and local requirements, checks local rollback state under a lock,
and requests atomic central admission. The server verifies the publisher's signed
claim and checks current bundle sequence/digest, revocation, exact credential/model
grants, disable/floor and shared high-water mark. Then the client commits local
state. A rejected local version/content check cannot mutate fleet state.

Central mode has **no offline fallback**. Authentication, network, signature,
state or policy failures block loading. Request/response bodies are limited to
1 MiB. Native proofs omit weights/manifests; OMS proofs include their signed
statement, so large OMS manifests may exceed this limit. Network timeout is
configurable from 1–30 seconds per request.

This is not proof of inference, model quality, client integrity, or continuing
authorization of a model already in memory. Workers possessing valid newer signed
artifacts can advance their permitted models' floors; protect their credentials.
Local approvals/timestamps are checked by the client, not attested by the service.
The service is trusted for availability and central floors. Local state helps
detect restored server state; restoring both sides is outside this protection.

## Bootstrap

Use an operator-controlled directory on a local durable filesystem:

~~~sh
mkdir -m 700 /var/lib/modelsign-control
modelsign control init \
  --db /var/lib/modelsign-control/control.db \
  --root-pubkey /etc/modelsign/policy-root-public.pem \
  --issuer example.org --audience production \
  --admin-token-out /var/lib/modelsign-control/bootstrap-admin.token
modelsign control serve --db /var/lib/modelsign-control/control.db
~~~

Open http://127.0.0.1:8787 locally and enter the bootstrap credential. It stays in
tab memory, is cleared on reload/disconnect, and is never placed in cookies,
browser storage or URLs. Do not expose this development HTTP address publicly.

The dashboard can publish root-signed bundles, enroll exact model IDs, raise
minimum versions, disable new admissions, create/revoke scoped workers and other
administrators, and inspect high-water marks and history. Create a second admin
before revoking an old one. It shows at most 50 records per category per page;
long grant lists/event details are explicitly summarized. Complete records remain
in the database. There is no SSO/MFA or multi-tenant organization boundary:
use one dedicated instance/database/root scope per authority.

Generate a scoped worker credential locally if preferred:

~~~sh
modelsign control token-create \
  --db /var/lib/modelsign-control/control.db \
  --admin-token-file /var/lib/modelsign-control/bootstrap-admin.token \
  --name serving-node-01 --model-id example.org/sentiment \
  --out /var/lib/modelsign-control/serving-node-01.token
~~~

Move credentials into a deployment secret store. Never put tokens or private
signing keys in model repositories or policy JSON.

## Enroll clients

Provision policy through a trusted deployment channel:

~~~json
{
  "control_url": "https://modelsign-control.example.org",
  "control_token_env": "MODELSIGN_CONTROL_TOKEN",
  "root_pubkey": "/etc/modelsign/policy-root-public.pem",
  "issuer": "example.org",
  "audience": "production",
  "expected_model_id": "example.org/sentiment",
  "min_security_version": 1,
  "min_bundle_sequence": 1,
  "max_trust_age_seconds": 86400,
  "state_path": "/var/lib/model-service/modelsign-state.json"
}
~~~

Initialize once with "modelsign policy-state init --policy policy.json".
Supply the worker token via MODELSIGN_CONTROL_TOKEN. Use the existing
"modelsign verify --policy ..." or load_policy/require_verified/guard.install APIs.
Each node keeps its own persistent state. On a node, models sharing a root,
issuer and audience share a state file.

Do not configure a local trust_bundle in central mode. Each verification retrieves
the latest signed bundle without modifying the model snapshot. Changes affect
subsequent loads, not models already running. Bundle renewal still requires a
new signature by the root-key operator; the server cannot forge renewed bundles.

For tests only, control_allow_loopback_http=true permits HTTP to literal
127.0.0.1 or ::1. Production requires HTTPS, normal TLS certificate validation,
no redirects and no credentials/query strings in the endpoint URL.

## OMS policy

OMS P-256 key-mode bundles use the same authorization, local state, central floors,
revocation and fleet admission:

~~~sh
modelsign oms export ./model --key publisher-ec-private.pem \
  --model-id example.org/sentiment --security-version 4
modelsign oms verify ./model --pubkey publisher-ec-public.pem --policy policy.json
~~~

Use modelsign.oms.verify_bundle(..., pubkey=..., policy=...) in Python or
guard.install(oms_pubkey=..., policy=...) for supported loading paths.

Identity/version are authenticated in the DSSE statement under predicate.modelsign.
Generic OMS bundles lacking that metadata fail identity/version policy. A canonical
full-statement digest enters the rollback binding, covering resource paths and
serialization rules. Policy permits only standard OMS ignore paths and the bundle
itself, never arbitrary unsigned model files.

Root-signed trust schema 2 supports algorithm-tagged publisher entries:
"ed25519" uses base64 raw 32-byte public keys; "ecdsa-p256" uses base64 canonical
SPKI DER. key_id is "sha256:" plus the canonical key bytes' digest. Root signatures
remain Ed25519; schema 1 remains supported. Version 1.4 clients reject schema 2,
so upgrade before distribution.

This does not add Sigstore keyless certificate/transparency validation. The
existing P-256 key-mode verifier is retained, including legacy PAE compatibility.
Native approval-chain and RFC 3161 requirements are not silently mapped to OMS;
unsupported requirements reject explicitly. Identity-only policy can use a pinned
P-256 key; persistent OMS policy requires a root-signed trust bundle.

## Operations and limitations

Deploy behind a TLS reverse proxy on a private application network. Included
Docker/Compose files use Caddy and a persistent local volume. The app does not
trust forwarded identity headers. Bearer authentication remains required.
Set proxy rate, connection and timeout limits appropriate to your environment.

SQLite BEGIN IMMEDIATE serializes bundle, credential, policy and admission changes.
Multiple processes may share the same database on one host. Do not use independent
database replicas as writers or put the database on NFS. This is shared fleet
state through one authority, not distributed consensus or automatic HA.

Use SQLite's online backup API, or stop the service and back up the database and
WAL/SHM consistently. Test restores. No API silently resets high-water marks;
recovery needs an operator process and preserved client state. Expired bundles
fail closed even during outages.

History records administrative changes and accepted admissions, without raw
credentials, weights or request bodies. It is not an independently witnessed
transparency log. Retain operator backups as required.

## Reproduce

~~~sh
python examples/control_plane_demo.py
python examples/control_plane_demo.py --keep /tmp/modelsign-control-demo --serve
~~~

The demo starts a real loopback service, configures it through authenticated APIs,
verifies native and OMS packages from two independent node states, exercises
rollback/disable and publishes revocation. All keys are disposable. Ctrl-C stops
the optional persistent dashboard demo.

Authenticated endpoints: GET/PUT /v1/bundle, PUT /v1/rules, POST /v1/admit,
GET /v1/status?offset=0&limit=25, POST /v1/credentials, POST /v1/credentials/revoke.
Use the Authorization bearer header. No CORS is enabled. Nonce-bound admission
receipts are not reusable authorization tickets.

Control clients connect directly: environment and system proxy settings are ignored to keep bearer credentials on the configured route. The local state lock remains held during admission. Policies may set `state_lock_timeout_seconds` (default 120, range 1–3600); in central mode it must exceed `control_timeout_seconds` by at least 10 seconds. Both bundle acceptance and model commits use this wait. Size the wait for expected concurrent loads; sustained contention still fails closed on timeout.
