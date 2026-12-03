# RFC 3161 envelope timestamps

Available in ModelSign 1.2.0. Install with `pip install "modelsign[timestamp]==1.2.0"`.
It requires OpenSSL 3 on PATH; on macOS with Homebrew, for example:

```bash
export MODELSIGN_OPENSSL=/opt/homebrew/opt/openssl@3/bin/openssl
```

Obtain a TSA CA bundle independently and choose an RFC 3161 endpoint you trust.
No public TSA is contacted by default. The request sends a SHA-256 message imprint
and random nonce, not model bytes, identity-card contents or private keys.

```bash
modelsign sign model.safetensors --name Example --key publisher.pem \
  --timestamp https://tsa.example/timestamp --tsa-ca trusted-tsa-roots.pem
modelsign approve model.safetensors --role release --key approver.pem \
  --timestamp https://tsa.example/timestamp --tsa-ca trusted-tsa-roots.pem
modelsign verify model.safetensors --pubkey publisher-public.pem \
  --require-timestamp --tsa-ca trusted-tsa-roots.pem --json
```

```python
from modelsign.guard import require_verified, install
require_verified("model.safetensors", pubkey="publisher-public.pem",
                 require_timestamp=True, tsa_ca="trusted-tsa-roots.pem")
# Or apply the same policy to the existing Hub/local-loader integrations:
install(pubkey="publisher-public.pem", require_timestamp=True,
        tsa_ca="trusted-tsa-roots.pem")
```

Timestamp policy does not replace publisher trust or approval/quorum policies.
`--require-timestamp` fails without a valid token and explicitly supplied TSA CA
bundle. Supplying `--tsa-ca` without requiring a token validates one if present.
With neither option, timestamps are unchecked and the result's `timestamp` is
null. Old signatures remain readable. Old ModelSign versions cannot enforce this
policy. OMS and unsigned fallback paths are blocked when timestamps are required.

## Exact binding

The optional field appended to the `.sig` JSON is:

```json
{"timestamp": {"type": "rfc3161", "token": "<base64 DER CMS ContentInfo>"}}
```

The RFC 3161 SHA-256 message imprint is the hash of:

```
b"modelsign-rfc3161-envelope-v1\x00" + canonical_json({
    "signature_digest": sig_digest(sig),
    "approvals": sig.approvals or []
})
```

`canonical_json` is RFC 8785. `sig_digest` retains its existing definition except
that it excludes the new timestamp field, as it already excludes approvals.
The original model signature, existing approval signatures, and lineage digests
therefore do not change. The exact approval records, including order and their
signatures, are bound by the timestamp.

Approving with `--timestamp` obtains a new token for the updated chain. Approving
without it clears the stale envelope token. Archive older envelopes separately
if their earlier timestamps matter. A failed TSA request or verification leaves
the existing `.sig` untouched; the approval/signing operation reports failure.

## What a successful check establishes

The trusted TSA asserts that the envelope existed by `gen_time`, subject to the
reported TSA accuracy and your trust in that authority. `signed_at` and
`approved_at` remain self-reported metadata; the timestamp does not turn either
into an authenticated event time. It also does not validate approval identities.

The verifier checks the SHA-256 imprint, CMS/ESS signature and certificate binding,
time-stamping EKU, explicit CA chain, signer certificate validity at `gen_time`,
and rejects timestamps more than five minutes into the future. Acquisition also
checks the random nonce. OpenSSL validates the certificate chain at the current
verification time. Verification makes no network requests and does not retrieve
OCSP/CRLs/intermediate certificates. Include required intermediates in the token
or an appropriately managed trust bundle; only supply CA certificates you trust.
Expired chains fail: this is not archival validation or a revocation system.

A remaining token detects edits to or truncation of its bound approval chain.
It cannot detect replacement with an older valid timestamped envelope. Removing
the token is detected only if the deployment requires one. An external release
floor, authenticated state or witnessed transparency checkpoint is separate policy.

HTTP(S) is supported; HTTP relies on the signed TSA response for authenticity.
Redirects are rejected, HTTP response bodies are limited to 1 MiB, and network
acquisition has a 15-second total deadline enforced by an isolated, killable
HTTP worker. OpenSSL subprocesses also have 15-second timeouts. No TLS verification is
disabled. Use an approved endpoint rather than one supplied by an untrusted model.

## Development checks

Install `pip install '.[dev,timestamp]'`, ensure OpenSSL 3 is selected, then run
`pytest` and `mypy`. The timestamp suite runs a local TSA with generated test
certificates; it needs no external service or production credentials.

## External interoperability check

On 2026-12-03 the release was tested against `https://freetsa.org/tsr` using
the CA certificate obtained from `https://freetsa.org/files/cacert.pem`, whose
SHA-256 matched the authority's published fingerprint:
`2151b61137ffa86bf664691ba67e7da0b19f98c758e3d228d5d8ebf27e044438`.
Both model-signing and approval timestamps verified; removing the approval from
the timestamped envelope was rejected. This interoperability check is not a
guarantee of the service's future availability or an endorsement for every policy.
