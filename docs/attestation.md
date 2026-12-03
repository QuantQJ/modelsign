# Runtime attestations

`modelsign.attest` binds a served output to the signed model behind it.

## Making one

```python
from modelsign.guard import require_verified
from modelsign.attest import Attestor

result = require_verified("./model", pubkey="vendor.pem")
attestor = Attestor(result, key="serving.pem")
attestation = attestor.attest(response_body, request=request_body)
```

`Attestor` is built from a `VerifyResult` and refuses one that did not verify,
one that verified only against its own embedded key (`allow_untrusted=True`
opts out, and the statement then records `"trust": "embedded"`), and one with
no modelsign signature digest, such as an OMS bundle. Use a serving key that
is not the model-signing key: the two make different claims.

## Format

```json
{
  "statement": {
    "type": "modelsign-attestation",
    "version": 1,
    "model": {
      "signer_key": "<base64 raw Ed25519 key the model verified under>",
      "sha256": "sha256:<model or manifest hash, as computed>",
      "identity_sha256": "sha256:<canonical JSON of the signed identity card>",
      "name": "<name from the signed identity card>",
      "trust": "pubkey | keyring | embedded",
      "signature_digest": "sha256:<sig_digest of the model's .sig>"
    },
    "output_sha256": "sha256:<hex>",
    "request_sha256": "sha256:<hex>",
    "issued_at": "2026-12-03T17:00:00Z",
    "nonce": "<32 hex chars>",
    "attestor_key": "<base64 raw Ed25519 public key>"
  },
  "signature": "<base64 Ed25519 signature>"
}
```

The signature is over `b"modelsign-attestation-v1\x00" + canonical_json(statement)`,
with RFC 8785 canonical JSON. `request_sha256` is present only when a request
was given.

`signer_key`, `sha256` and `identity_sha256` are the values verification
established: the key that did the verifying (not the one embedded in the
`.sig`), the hash computed from the bytes on disk, and the identity card the
signature covers. `signature_digest` is the digest lineage and approvals use.
It locates the `.sig`, but it also spans fields the model signature does not
authenticate (`signed_at`, the embedded public key, the `file` label, the
manifest listing), so someone able to edit the `.sig` can change it without
breaking verification. Treat it as a label, not as the binding.

Content is hashed as follows: `bytes` as they are, `str` as UTF-8, and any
other JSON value as its canonical encoding. The verifier must supply the same
form the server hashed.

## Checking one

```python
from modelsign.attest import verify_attestation

r = verify_attestation(attestation, pubkey="serving_pub.pem",
                       output=response_body, request=request_body,
                       model_sig="model.sig", model_pubkey="vendor.pem")
r.verified, r.output_checked, r.request_checked, r.model_checked, r.signer_checked
```

```bash
modelsign verify-attestation att.json --pubkey serving_pub.pem \
    --output response.bin --request request.bin \
    --model-sig model.sig --model-pubkey vendor.pem --json
```

The key inside the attestation is never used to verify it; it must equal the
key you supply, compared on whole key bytes, and a non-canonical base64
encoding is refused. A bad attestation is a falsy result rather than an
exception. The signature alone shows the attestor made *some* statement, so
the result records which of output, request, model and signer were actually
compared. `model_sig` alone is compared as a label; with `model_pubkey` the
attested signer must be that key and the `.sig` must verify under it.
The CLI reads `--output` and `--request` as raw bytes.

## What it does and does not establish

Established, given trust in the attestor key: its holder stated that this
output (and request) came from the model with this signature digest, and
neither the statement nor the hashed content has changed since.

Not established:

- that the computation happened as claimed. Whoever holds the serving key can
  sign any statement; this format supplies no independent proof of execution.
- when it happened. `issued_at` is the attestor's own clock.
- that the model's signature is itself trustworthy. Check the `.sig` with
  `modelsign verify` under your own key and approval policy.
- uniqueness. The nonce makes two attestations of one output distinct; it does
  not stop an attestation from being presented twice.

Verification validates required v1 fields, digest encodings, nonce shape, and
the UTC timestamp syntax even for a signature-only check. Timestamp syntax
validation does not establish freshness or trust in the serving clock.
