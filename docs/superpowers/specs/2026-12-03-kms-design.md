# KMS signing design

Scope: provider-neutral Ed25519 signer interface plus an optional AWS KMS backend,
on a separate branch after RFC 3161. No cloud key creation, IAM changes, automatic
PEM upload, remote verification dependency, KMS encryption or new signature format.
AWS is the default selected by Codex after asking for a provider preference.

A signer exposes `public_key() -> Ed25519PublicKey` and `sign(message: bytes) -> bytes`.
Existing loaded Ed25519 keys satisfy this interface; PEM paths keep working. The
API accepts an explicit `signer` argument mutually exclusive with `key`. The CLI
exposes `--kms-key-id` and optional `--aws-region` on sign and approve, mutually
exclusive with local --key. boto3 is an optional `aws-kms` extra, imported only when
creating an AWS client. Authentication uses the SDK's normal credential chain.

AWS backend: GetPublicKey must describe SIGN_VERIFY / ECC_NIST_EDWARDS25519 with
ED25519_SHA_512 support and valid Ed25519 SPKI. Resolve aliases once, pin the returned
key ARN, and use that ARN for every Sign call. Sign with MessageType RAW and
ED25519_SHA_512 only. Never prehash or use Ed25519ph as a workaround for the 4096-byte
AWS limit: reject oversized ModelSign messages. Require matching response ARN and
algorithm, then verify the returned signature locally against the pinned key before
accepting it. Network errors fail closed; no fallback to a local key.

Publish only the existing public key/signature fields. A KMS ARN is not a trust
anchor and is not automatically embedded in the signed identity. Verification stays
offline with existing trusted public-key policy; it needs neither AWS credentials
nor boto3. Keep approval messages and timestamp integration identical.

Validation: native keys and remote signer agree on messages; real cryptographic
signatures returned via botocore Stubber, with exact AWS request parameters; API,
CLI, approve and timestamp composition; alias resolution, wrong key/algorithm/SPKI,
service denial, missing SDK, invalid returned signature, message size boundary,
mutually exclusive key selection and preservation of files on failure. A stubbed
SDK test is not a live AWS integration test. No live account/key is configured or
created without explicit authorization.

References: https://docs.aws.amazon.com/kms/latest/APIReference/API_Sign.html and
https://docs.aws.amazon.com/kms/latest/APIReference/API_GetPublicKey.html
