# modelsign

[![CI](https://github.com/QuantQJ/modelsign/actions/workflows/ci.yml/badge.svg)](https://github.com/QuantQJ/modelsign/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Python 3.9+](https://img.shields.io/badge/python-3.9+-blue.svg)](https://www.python.org/downloads/)
[![Buy Me a Coffee](https://img.shields.io/badge/Buy%20me%20a%20coffee-%E2%98%95-FFDD00?logo=buy-me-a-coffee&logoColor=black)](https://buymeacoffee.com/qjkerr1)
[![GitHub Sponsors](https://img.shields.io/badge/Sponsor-%E2%9D%A4-ea4aaa?logo=github)](https://github.com/sponsors/QuantQJ)

**Unsigned model weights fail to load.**

A signature nothing checks protects nothing. `modelsign` puts the check in the place every Python ML stack passes through — the Hugging Face Hub download path — so weights that are unsigned, modified, or signed by a key you don't trust raise an exception instead of loading.

It reads and writes [OpenSSF Model Signing](https://github.com/google/model-transparency) bundles, so it works in projects that have already standardized on OMS.

```bash
pip install modelsign
```

## Fail closed at load time

```python
import modelsign.guard as guard

guard.install(pubkey="~/keys/vendor.pem")          # or set MODELSIGN_PUBKEY

from transformers import AutoModel
AutoModel.from_pretrained("acme/llama-8b")         # LoadBlocked unless it verifies
```

One hook covers `transformers`, `sentence-transformers`, `diffusers` and vLLM, because they all download through `huggingface_hub`. The guard:

- fetches `MODEL.sig` from the same repo as the weights rather than hoping it is already on disk;
- refuses a download with **no** signature (`allow_unsigned=True` if you must);
- requires a signature over the **whole snapshot** — a directory signature at `modelsign.sig` inside the repo (or `<dir>.sig` beside it), or an OMS bundle at `model.sig` — because per-file signatures cannot say where in a repository a file belongs (`allow_per_file=True` opts into them, and then every file must carry one, so an unsigned `pytorch_model.bin` cannot ride along beside a signed `model.safetensors`);
- requires a key you already trust, not merely the one embedded in the signature (`allow_embedded=True` opts out);
- also guards `PreTrainedModel.from_pretrained` for a **local path**, which downloads nothing and so never reaches the Hub hooks (`cover_local=False` opts out);
- rejects a modelsign 1.x signature of a single file, whose filename is not covered by the signature (`allow_unbound_names=True` opts out);
- accepts an OMS bundle on equal footing when you pass `oms_pubkey=` (or `MODELSIGN_OMS_PUBKEY`).

To check a path yourself:

```python
from modelsign.guard import require_verified, LoadBlocked

try:
    result = require_verified("./model.safetensors", pubkey="vendor.pem")
except LoadBlocked as e:
    ...
```

## Sign and verify

```bash
modelsign keygen                                   # Ed25519 keypair
modelsign sign model.safetensors --name "My-Llama-8B-v1"
modelsign verify model.safetensors --pubkey public.pem
modelsign inspect model.safetensors.sig
```

Signing a directory produces one signature over a manifest of every file, so an added or swapped file breaks verification. That is the form to prefer for a multi-file model.

A signature is checked against a key you supply or one already in your keyring. The key embedded in the signature proves the bytes are unchanged and nothing about who signed them, so it is **not** accepted by default:

```bash
modelsign verify ./model --pubkey vendor.pem       # identity + integrity
modelsign verify ./model --allow-embedded-key      # integrity only, and says so
```

A directory signature may be stored inside the directory it signs — the
conventional name is `modelsign.sig`, which travels with a published repo. It
is left out of its own manifest, the way OMS leaves out its bundle.

### Signature format

New signatures are **modelsign 2.0**, which puts the file's name inside the
signed message. In 1.x the name lived in an unauthenticated `file` field, so
two separately-signed files could be presented under each other's names by
editing that field. A directory signature does not need this — its manifest
hash already covers every relative path, which is also why a snapshot
verifies under whatever directory name it lands in.

A single-file signature authenticates the file's **basename**, not the path it
sits at — a publisher signing one file cannot know where a consumer will place
it. So prefer a directory signature for a multi-file model: the guard refuses
a snapshot whose per-file signatures share a basename across directories,
because those files would be interchangeable.

`VerifyResult.name_bound` says whether the model's own name is signed, and
`paths_bound` whether its internal layout is — a single file has the first, a
directory the second, and they are not the same property.
Rejecting 1.x is the **default** in `verify_model`, in `modelsign verify` and
in the guard; `require_name_binding=False` or `--allow-unbound-name` opts out,
for old signatures you cannot re-sign.

## Python API

```python
from modelsign import sign_model, verify_model

sign_model("model.safetensors", name="My-Llama-8B-v1", key="private.pem")

result = verify_model("model.safetensors", pubkey="public.pem")
result.verified      # the signature is valid and the bytes are unchanged
result.trusted       # ...and the signer was checked against a key you already had
result.identity      # the signed identity card
```

`verify_model` returns a falsy `VerifyResult` for a failed check and raises `VerifyError` only when the check cannot be attempted. Nothing prints; nothing calls `sys.exit`.

## Lineage

A signed card can record `parent_signature`, the digest of the signature of
the model this one came from. That turns a pile of signatures into a chain,
and every link is checked rather than taken on trust:

```bash
modelsign sign sft.safetensors --name "Llama-3.1-8B-SFT" --parent base.safetensors.sig
modelsign lineage dpo.safetensors --search ./registry --pubkey vendor.pem --require-complete
```

```
LINEAGE VERIFIED dpo.safetensors  (3 link(s))
  [ok ] Llama-3.1-8B-DPO
        key ed25519:31d87c0f (bytes + signature)
    [ok ] Llama-3.1-8B-SFT
          key ed25519:31d87c0f (signature only)
      [ok ] Llama-3.1-8B-Base
            key ed25519:31d87c0f (signature only)
```

An ancestor's weights are usually long gone, and that is fine — a signature
records the hash it was made over, so the signature verifies from the `.sig`
alone. Be precise about what that proves: the ancestor's card and digest are
authentic and unmodified, **not** that any file on this machine is that
ancestor. The digest is taken over canonical JSON, so reformatting a `.sig`
cannot break a chain pointing at it.

Without `--require-complete`, a chain that runs out of findable ancestors is
reported as verified but incomplete rather than failed.

## Approvals

A signature says who built a model. Deployment usually needs a second claim —
that someone signed off on releasing it:

```bash
modelsign approve ./model --key rm.pem --role release-manager --approver "J. Kerr"
modelsign verify ./model --pubkey vendor.pem \
    --require-approval release-manager --approver-key rm_pub.pem
```

```
VERIFIED model.safetensors
  Name:         Llama-8B-rc1
  Key:          ed25519:743322af (TRUSTED (--pubkey))
  Approved:     release-manager — J. Kerr (2026-10-31T14:51:25Z)
```

An approval is a separate signature over the digest of the model's signature,
its own fields, its position in the sequence, and **the digest of the approval
before it**. That chain is what makes tampering visible:

| | detected |
|---|---|
| Editing any approval | yes — that approval stops verifying |
| Removing or reordering one that has another after it | yes — every later approval committed to its exact bytes and to its own index |
| Removing a **trailing** approval, or all of them | **no** |

The last row is irreducible from inside the file: nothing in a `.sig` counts
how many approvals belong there, and the model's own signature cannot help
because approvals are appended after it was made. The answer is policy at
verification time — `--require-approval`, `--min-approvals` — or an external
anchor such as a transparency log, not a cleverer signature.

Identity is compared on **whole key bytes** throughout — never the
8-character display fingerprint (32 bits is cheap to collide), and never the
base64 string, since base64 leaves unused bits and one key has four encodings
that all decode alike. A non-canonical encoding is refused rather than counted.

Every role passed to `--require-approval` must be satisfied, not merely one of
them, and `--min-approvals` counts **distinct** approvers: one person in two
roles is one person. Pinning specific approvers (`require_approval(keys=...)`)
takes public key PEM paths or key bytes, not fingerprints.

## Runtime attestations

A model signature says what the weights are, not which weights answered a
request. A serving process can close that gap by signing, for each output, a
statement that names the model it verified at load:

```python
from modelsign.guard import require_verified
from modelsign.attest import Attestor, verify_attestation

result = require_verified("./model", pubkey="vendor.pem")
attestor = Attestor(result, key="serving.pem")       # refuses an unverified model

attestation = attestor.attest(response_body, request=request_body)   # log it, or return it
```

```bash
modelsign verify-attestation att.json --pubkey serving_pub.pem \
    --output response.bin --model-sig model.sig --model-pubkey vendor.pem
```

The statement carries what verification established about the model — the key
it verified under, the weights' hash and the hash of the identity card — plus
the SHA-256 of the output and optionally of the request, a nonce and the
attestor's key. `--model-pubkey` is what ties the attested model to a signer
you trust; `--model-sig` alone compares a label. It holds hashes
only, never the content. See [docs/attestation.md](docs/attestation.md) for
the exact format.

Be precise about what this proves: an attestation is a signed **claim by
whoever holds the serving key** that this output came from that model, and
evidence that neither was altered afterwards. It is not proof the computation
happened, which needs trusted hardware, and `issued_at` is the server's own
clock.

## OpenSSF Model Signing interoperability

```bash
modelsign oms keygen                               # ECDSA P-256 (OMS rejects Ed25519)
modelsign oms export ./model --key oms_private.pem --out ./model/model.sig
modelsign oms verify ./model --pubkey oms_public.pem
```

Bundles written by `modelsign oms export` verify with the `model-signing` CLI, and bundles written by `model-signing sign key` verify here. Both directions are covered by tests, including golden digests captured from `model-signing`'s own output.

`modelsign`'s OMS verification is stricter in one respect: a file on disk that is **not** in the signed manifest fails the check, rather than being ignored.

A directory signature covers every file in the directory, so writing an OMS
bundle into a directory you have already signed with `modelsign sign` will
invalidate that signature. Either keep the bundle outside the directory, or
sign the directory after writing it.

## Identity cards

A signature covers an identity card as well as the bytes, so changing a claim invalidates the signature:

```json
{
  "name": "Llama-3.1-8B-Chat-QJ",
  "base_model": "meta-llama/Llama-3.1-8B-Instruct",
  "architecture": "LlamaForCausalLM",
  "creator": "ConstantQJ",
  "license": "Llama 3.1 Community",
  "intended_use": "Chat assistant",
  "training": {"dataset": "custom-chat-v2", "epochs": 3, "hardware": "DGX Spark GB10"},
  "eval_metrics": {"mmlu": 0.68, "humaneval": 0.53}
}
```

```bash
modelsign sign model.safetensors --identity card.json
```

| Field | Required | Description |
|---|---|---|
| `name` | Yes | Model name |
| `architecture` | No | Model class (e.g. `LlamaForCausalLM`) |
| `base_model` | No | Parent model name or path |
| `parent_signature` | No | Hash of the parent's `.sig` (provenance chain) |
| `version` | No | Semantic version |
| `creator` | No | Person or organization |
| `license` | No | SPDX identifier or name |
| `intended_use` | No | What the model is for |
| `restrictions` | No | What it should not be used for |
| `training` | No | `{dataset, dataset_hash, epochs, hardware}` |
| `quantization` | No | Method (e.g. `GPTQ-4bit`) |
| `eval_metrics` | No | Benchmark results (`{mmlu: 0.68}`) |
| `extra` | No | Any additional metadata |

## Use it in CI

Signing earns its keep where a build refuses to proceed. The bundled action
installs `modelsign` and fails the job on an unverified model:

```yaml
- uses: QuantQJ/modelsign@v1
  with:
    model: ./model
    pubkey: ./keys/vendor.pem
```

For a repository signed with OpenSSF Model Signing:

```yaml
- uses: QuantQJ/modelsign@v1
  with:
    model: ./model
    oms-pubkey: ./keys/oms_public.pem
```

If `modelsign` is already on `PATH` and no `version` is pinned, the action uses
it rather than installing another copy.

## How it compares

OMS is the OpenSSF specification and the thing to standardize on. `modelsign` reads and writes it; the differences are in what else each one does.

| | modelsign | OpenSSF Model Signing |
|---|---|---|
| Format | own `.sig`, plus OMS bundles both ways | OMS sigstore bundle |
| Signing methods | Ed25519 key; ECDSA P-256 for OMS output | Sigstore (default), private key, certificate, PKCS #11 |
| Transparency log | no | optional — used by Sigstore signing, not by key signing |
| Works offline | yes | yes, with `sign key` |
| Signed payload | file manifest **and** an identity card (base model, license, eval metrics) | file manifest; model-card fields are listed as future work |
| Verification at model load | yes, via `guard.install()` | not provided |
| Kubernetes admission | no | yes, via the sigstore Model Validation Operator |
| CI identity | no | yes — GitHub Actions, GitLab CI, GCP, Buildkite workload identity |

Use OMS when you need keyless signing tied to a CI identity, a transparency log, or cluster admission control. Use `modelsign` when you need load-time enforcement, a signed identity card, or signing in a place that cannot reach Sigstore.

## What it protects against

- Post-signing **tampering** with model weights
- **Substitution** of one model for another
- **Metadata swap** — changing an identity claim invalidates the signature
- **Smuggling** — an unsigned file added beside signed ones

## What it does not cover

- Key compromise — your key, your responsibility
- Model safety, fairness, or legal compliance
- Revocation and historical archive validation; `signed_at` remains metadata. Optional RFC 3161 envelope timestamps are described below.
- Pickle and deserialization attacks inside a correctly signed file

## Feedback

- Bug reports: please [open an issue](https://github.com/QuantQJ/modelsign/issues/new) with the package version, the command and the model file format.
- Requests for other model formats or key types are welcome as issues.
- Pull requests are welcome; for anything larger than a fix, open an issue first.

## License

Apache 2.0

## RFC 3161 timestamps (v1.2.0)

Optional timestamps bind the model signature and current approval chain to a
trusted TSA time. See [the timestamp guide](docs/timestamps.md) for installation,
`--timestamp`, `--require-timestamp`, explicit CA trust and offline verification.
Install with `pip install "modelsign[timestamp]==1.3.0"` and OpenSSL 3. `signed_at` remains
self-reported; timestamps do not implement key revocation or prevent replay of
older valid releases.

## AWS KMS signing (experimental, v1.3.0)

An optional AWS KMS backend signs through an existing pure-Ed25519 key while
keeping verification offline. See [the KMS guide](docs/aws-kms.md) for the signer
interface, optional SDK extra, IAM requirements and 4,096-byte signing-message
limit. This backend has SDK-contract tests, not live AWS validation, and is
available through `pip install "modelsign[aws-kms]==1.3.0"`.

## Deployment trust and rollback policy (v1.4)

Version 1.4 adds optional root-signed trust bundles and signed model
security versions. See [the policy guide](docs/trust-policy.md) for offline bundle
issuance, API/CLI/guard enforcement, explicit state initialization, shared sequence
tracking and administrative recovery. Persistent state requires POSIX flock
and local atomic writes.

Run `python examples/trust_policy_demo.py` from a checkout with modelsign 1.4 installed
to see valid loading, version rollback rejection, publisher revocation and old
bundle replay rejection using disposable keys and files.


## Central administration and OMS policy (v1.5)

An optional self-hosted control plane adds a dashboard, authenticated root-signed
bundle distribution, model policies, scoped credentials, audit history and
transactional fleet high-water marks. Both native signatures and OMS P-256 bundles
can use deployment policy. Clients verify pinned roots locally and fail closed.
See [the control-plane guide](docs/control-plane.md) for TLS, state, OMS identity
requirements and the two-node demonstration. Available in 1.5.0 as a self-hosted service; this is not a hosted SaaS.
