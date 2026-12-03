# Changelog

## v1.5.0 (2026-12-03)

- Direct control connections ignore proxy environment settings; configurable state lock waits accommodate slow admissions.
- Optional self-hosted dashboard, bundle distribution, scoped credentials, audit history and fleet rollback state.
- Online verifier/guard policy with root pinning, local state, HTTPS and fail-closed admissions.
- OMS P-256 deployment policy and signed identity/version metadata; schema-2 mixed publisher algorithms.
- OMS rollback binds the full signed statement, including paths and serialization policy.


## v1.4.0 (2026-12-03)

- Optional signed trust bundles with pinned roots, exact model grants and current-key revocation policy.
- Signed model IDs/security versions and deployment floors.
- Explicitly initialized POSIX rollback state with locking, atomic updates and cross-model trust sequence memory.
- Shared API/CLI/guard policy enforcement, including approvals before model-state commits.
- Offline bundle issuance and explicit state initialization/reset with audit backup.
- Identity-only policies do not require a security version; version floors and state still do.
- Preserve operational verification errors (CLI exit 2) and explicit embedded-key verification for approval-only checks.

## v1.3.0 (2026-12-03)

- Optional AWS KMS Ed25519 signing for models and approvals; pinned key/algorithm,
  local verification of responses, offline verification, optional SDK dependency.
  Experimental: tested through the SDK boundary, not against a live AWS key.
- Reject malformed attestation schemas and handle invalid Unicode as a controlled error.
- Malformed signature metadata fails verification instead of raising during digest generation.
- Key generation refuses incomplete or mismatched pairs, uses exclusive creation,
  and restricts private-key permissions from the moment of creation.
- Keyring aliases cannot escape their directory; writes validate keys, reject symlink
  destinations, and atomically replace entries without modifying hardlinked files.

- Runtime attestations (`modelsign.attest`): a serving process signs, per output,
  a statement naming the verified model's signature digest and the output's hash.
- `VerifyResult.signature_digest` and `signer_key` (the key that verified), set on success.
- Attestations bind the verifying key, computed hash and identity hash; the
  signature digest is carried as a label only, since it spans unauthenticated fields.
- `modelsign verify-attestation` for checking one against an output and a `.sig`.
- An attestation is a claim by the attestor key's holder, not proof of computation.

## v1.2.0 (2026-12-03)

- Optional RFC 3161 timestamps binding a model signature and its current approval chain.
- `sign`/`approve --timestamp URL --tsa-ca FILE`; failures preserve the existing signature.
- Offline `verify --require-timestamp` and matching direct/installed guard policy.
- Explicit TSA roots, OpenSSL 3 verification, optional `timestamp` extra.
- Bounded HTTP responses and a hard total network deadline.
- Existing model signatures and lineage digests remain compatible.
- Tested with local test authorities and the external FreeTSA service.
- Timestamps do not implement revocation, archival validation or rollback prevention.

## v1.0.0 (2026-03-25)

Initial release.

### Features

- **Ed25519 model signing** with domain-prefixed messages (`modelsign-v1:`)
- **Model Identity Card** — structured, signed metadata (architecture, base model, training, eval metrics, provenance)
- **RFC 8785 canonical JSON** for deterministic, cross-platform signature verification
- **Streaming SHA-256** for large model files (1MB chunks, no full-file memory load)
- **Directory support** — sign multi-file models with recursive manifests
- **TOFU keyring** — trust-on-first-use with persistent trusted key store
- **CLI commands**: `sign`, `verify`, `inspect`, `keygen`, `keyring`, `version`
- **Python SDK** — all modules independently importable
- **Response signing middleware** (optional) for API endpoint authenticity
- **Version migration policy** — forward-compatible .sig format with semver checks
