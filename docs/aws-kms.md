# AWS KMS signing (experimental)

Install with `pip install 'modelsign[aws-kms]==1.3.0'`. This backend has
SDK-contract tests but has not been validated against a live AWS key.
It uses an **existing** AWS KMS
`ECC_NIST_EDWARDS25519` / `SIGN_VERIFY` key and the `ED25519_SHA_512` algorithm.
It does not create keys, alter IAM, upload PEM keys, or fall back to a local key.

Authentication follows boto3's normal credential chain (for example a configured
profile, environment, or workload role). Use an approved account and region.
The principal needs `kms:GetPublicKey` and `kms:Sign` on the selected key.
AWS charges and regional algorithm availability are governed by your AWS account.

```bash
modelsign sign model.safetensors --name Example \
  --kms-key-id arn:aws:kms:REGION:ACCOUNT:key/KEY-ID --aws-region REGION
modelsign approve model.safetensors --role release \
  --kms-key-id arn:aws:kms:REGION:ACCOUNT:key/APPROVER-KEY-ID --aws-region REGION
```

`--key` and `--kms-key-id` are mutually exclusive. `--aws-region` requires the KMS
option; otherwise the SDK can choose a region from your configuration. Aliases
are accepted, but resolved once to a key ARN: each signer instance pins that ARN
and its exported public key, so alias retargeting does not change the instance.

The existing timestamp flags can be combined with KMS signing; install both
extras with `pip install 'modelsign[aws-kms,timestamp]==1.3.0'` and provide the TSA CA bundle.

```python
from modelsign.api import sign_model
from modelsign.approvals import approve
from modelsign.crypto.aws_kms import AwsKmsSigner

signer = AwsKmsSigner("alias/modelsign", region_name="us-east-1")
sign_model("model.safetensors", name="Example", signer=signer)
approve("model.safetensors", role="release", signer=signer)
```

## Public key and verification

Obtain and authenticate the public key through your deployment's trusted channel.
For example, an administrator using their authenticated AWS account can export it:

```python
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from modelsign.crypto.aws_kms import AwsKmsSigner

signer = AwsKmsSigner("YOUR_KEY_ARN", region_name="YOUR_REGION")
Path("publisher-public.pem").write_bytes(signer.public_key().public_bytes(
    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
```

Distribute that public key through an independently trusted channel. Verifiers
use the existing command, offline and without boto3 or AWS credentials:

```bash
modelsign verify model.safetensors --pubkey publisher-public.pem
```

An ARN is not a cryptographic trust anchor. Neither the ARN nor credentials are
automatically added to the identity card. KMS signs the exact ModelSign message:
the model hash and identity-card contents (or approval fields) go to AWS; model
weights and the signing private key do not leave their respective locations.

## Compatibility and failure behavior

The signer interface exposes `public_key()` and `sign(message)` using pure Ed25519.
Local PEM keys and loaded Ed25519 keys remain supported. Model signature format,
approval messages, lineage, timestamp binding and offline verification stay the
same. Each returned signature is checked locally against the key embedded in the
result before a file is written.

AWS accepts at most **4,096 bytes** in RAW mode. That limit applies to the full
ModelSign signing message, including the identity card, not the model file.
Large cards are rejected with a clear error. This backend never substitutes a
prehashed message or Ed25519ph, which would break existing verification.

Unsupported keys, unexpected response key/algorithm, invalid returned signatures,
and service failures fail closed. Existing signature files are preserved on
signing or timestamp-request failure. SDK clients created by this backend use
5-second connect and 15-second read timeouts with at most two attempts; caller-
supplied SDK clients retain their own configuration.

## Test status

The implementation is tested using botocore Stubber with exact request parameters
and real local Ed25519 signatures returned at the SDK boundary. This exercises
local verification and policy, but **is not a live AWS KMS interoperability test**.
No production AWS account or key has been provisioned or used for this branch.

References: [AWS Sign](https://docs.aws.amazon.com/kms/latest/APIReference/API_Sign.html),
[AWS GetPublicKey](https://docs.aws.amazon.com/kms/latest/APIReference/API_GetPublicKey.html).
