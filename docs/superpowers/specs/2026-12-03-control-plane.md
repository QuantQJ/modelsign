# ModelSign control plane and OMS policy
User authorized implementation, including OMS, without further design handoffs.

Build a self-hosted single-authority administration service with a browser dashboard,
root-signed bundle publication, per-model minimum version/disable controls, scoped
worker credentials, audit history, and serialized fleet-wide model high-water marks.
Root/publisher private keys never enter the service. SQLite transactions serialize
bundle updates and admissions across workers/processes on one host/local volume.
This is shared fleet state, not distributed consensus or a managed SaaS promise.

Clients opt in via control_url, control_token_env and an independently pinned root,
issuer/audience/model ID. Each load fetches the current signed bundle, verifies it,
checks artifact bytes/identity/approvals locally, then submits authenticated artifact
proof for a transactional fleet admission. No offline fallback in central mode.
Local state is also required and protects against a replayed server database.
Commit central state after local checks; then local model state. Concurrent bundle
changes reject/retry rather than admitting under stale authorization.

Service checks publisher signature, bundle sequence/digest, model grant, key validity,
model policy and shared version/content binding; credential grants restrict model IDs.
Service admission is not proof of execution, local checks, or continuous authorization.
TLS is mandatory except explicitly allowed loopback development. No redirects.
Tokens have admin or worker roles, high entropy, server-side hashes, revocation,
and no URL/log storage. Dashboard keeps bearer token in memory, uses same-origin
requests, strict CSP, no external assets and no HTML rendering of untrusted values.
Request/response bodies bounded to 1 MiB. Remote errors fail closed.

OMS P-256 key-mode bundles receive the same policy enforcement. Trust bundle schema 2
adds algorithm-tagged publisher entries (ed25519 raw or ecdsa-p256 SPKI DER), retaining
schema 1 behavior. Model identity/version must be authenticated in the DSSE predicate
under "modelsign"; generic OMS files without that metadata cannot claim an identity.
Policy-enabled OMS forbids arbitrary ignored paths and unsigned files. Unsupported
native approvals/timestamp requirements on OMS reject explicitly. Keyless Sigstore
certificate/transparency validation is not implemented or implied.

Server deployment artifacts, CLI setup and token administration, end-to-end demo,
security tests, source docs and CI are part of delivery. Use a development version;
do not silently replace the released 1.4.0 or expose an unauthenticated public service.
