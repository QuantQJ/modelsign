# ModelSign 1.3.0: engineering review packet

Status: draft for sharing. No outreach has been sent by preparing this packet.
Audience: engineers responsible for model artifact verification, ML deployment
pipelines, inference services, or software supply-chain security.

## Short message

I released ModelSign 1.3.0, an Apache-2.0 Python library/CLI for signing model
artifacts and enforcing verification before loading them. It supports timestamped
approval chains and serving-key attestations that bind response/request hashes to
the verified model's content, identity card and signer.

I've published a FinSense v5 example with a timestamped signature and a pre-load
verification gate. There is also a small offline demo that rejects changed model
bytes, changed outputs/requests and incorrect keys. The offline demo uses synthetic
bytes and does not run inference.

I'd value a technical review: can you reproduce the failure cases, find a trust or
policy bypass, or identify friction in putting this into an MLOps pipeline?

Runtime attestations are signed claims by a serving key, not proof of execution.
AWS KMS support is experimental and tested at the SDK boundary, not with a live
AWS key. Revocation feeds and rollback floors are design work for v1.4, not shipped
features.

- Release: https://pypi.org/project/modelsign/1.3.0/
- Source and notes: https://github.com/QuantQJ/modelsign/releases/tag/v1.3.0
- FinSense: https://huggingface.co/ConstantQJ/finsense-v5
- Review scope: https://github.com/QuantQJ/modelsign/blob/v1.3.0/docs/reviews/2026-12-03-v1.3.0.md

James Kerr / Constant Systems

## Reproduce the offline demonstration

Use a fresh environment with Python 3.9 or later. This demo requires neither
OpenSSL, an external TSA, AWS, nor ML frameworks:

```bash
python3 -m venv .venv-modelsign-review
.venv-modelsign-review/bin/python -m pip install 'modelsign==1.3.0'
.venv-modelsign-review/bin/python examples/security_review_demo.py
```

The script accompanies this packet in the repository branch/PR containing the
packet; it was added after the v1.3.0 tag, so do not expect it in that tag's tree.
Run the commands from a checkout containing it. It uses temporary keys and files,
cleans them up, and exits nonzero if an expected security check fails. On Windows
use the environment's Scripts/python.exe instead of bin/python.

Expected: modelsign_version is 1.3.0, synthetic_demo is true, and all eight checks
are true. This shows integrity/policy behavior with known fixtures; it is not an
independent security audit or an ML accuracy benchmark.

## Reproduce the real FinSense artifact gate

Use the pinned public revision:
https://huggingface.co/ConstantQJ/finsense-v5/tree/822405c196aa16b6c3cb2030f8e231fc88a31ca1

Follow that revision's SIGNING.md snapshot download instructions. Fetch all actual
LFS objects, not just Git pointer files. Download into a clean directory, keep
keys/CA outside the snapshot, and do not add files before verifying its manifest.
The signed guide pins ModelSign 1.2.0; v1.3.0 was separately tested against this
unchanged artifact. Install the timestamp extra when evaluating v1.3.0:

```bash
python -m pip install 'modelsign[timestamp]==1.3.0'
modelsign verify /path/to/clean-snapshot \
  --sig /path/to/clean-snapshot/modelsign.sig \
  --pubkey /path/to/independently-trusted-publisher.pem \
  --require-timestamp --tsa-ca /path/to/independently-trusted-tsa-ca.pem --json
```

OpenSSL 3 must be available; on macOS with Homebrew set MODELSIGN_OPENSSL to the
installed OpenSSL 3 executable if the system command is LibreSSL.

Confirm the publisher key independently. Its full SHA-256 fingerprint of the raw
32-byte public key is:
`fac28faad5cb425998539313db2ba0e26ea42320c3ca620c39e11be22eaed1d5`.
This packet is a reference, not an independent trust channel for someone obtaining
all their files from one untrusted source. Do not use the short display fingerprint
as an authorization identifier. The TSA CA also requires independent trust.

For the changed-file case, run TAMPER_DEMO.md from the pinned revision using this
v1.3 environment. It modifies only a temporary copy. Model verification does not
validate sentiment accuracy or the provenance of training data. Review the model
card's evaluation limitations separately. FinSense does not automatically publish
per-response runtime attestations; those are demonstrated by the separate script.

## Reviewer questions

1. Can altered bytes, identity fields, approvals or serving statements be accepted
   under pinned keys and the explicitly required policy?
2. Are the actual checked properties clear in API and CLI results? Can a caller
   confuse signature-only verification with output/model/signer verification?
3. Does the pre-load gate fit artifact caching, container builds and inference
   startup? What concrete integration would remove the most friction?
4. For the proposed v1.4 policy, are bundle scope, revocation behavior and state
   transitions sufficiently explicit? The design is separate from this release.

## How to share without overstating it

Send the short message and demo to a small number of engineers who own the relevant
pipeline, or use a community's designated project/showcase channel after checking
its current rules. Ask for reproducible findings rather than endorsements. A useful
bug report contains version, OS/Python version, command, expected/actual outcome and
minimal non-sensitive fixture. Never ask reviewers to share private keys or cloud
credentials. Do not describe ModelSign as proof of AI execution, regulatory
compliance, prevention of every supply-chain attack, or validation of FinSense's
financial performance.

Recipient selection and sending remain separate actions; this packet is ready for
review and has not been emailed, posted, or sent as a direct message.
