"""Optional AWS KMS pure-Ed25519 signer. Verification remains offline."""
from __future__ import annotations

from typing import Any
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from modelsign.crypto.signers import SignerError

ALGORITHM = 'ED25519_SHA_512'
KEY_SPEC = 'ECC_NIST_EDWARDS25519'
MAX_MESSAGE = 4096


class AwsKmsSigner:
    """Pin an existing KMS key's ARN and public key, then sign exact bytes.

    No key creation, IAM changes, private-key export, or local-key fallback.
    ``client`` allows an already-configured SDK client; otherwise boto3 uses its
    normal credential chain. Aliases are resolved once through GetPublicKey.
    """

    def __init__(self, key_id: str, *, region_name: str | None = None, client: Any = None):
        if not isinstance(key_id, str) or not key_id.strip():
            raise SignerError("a KMS key ID or alias is required")
        if client is None:
            try:
                import boto3
            except ImportError as e:
                raise SignerError("install modelsign[aws-kms] to use AWS KMS") from e
            try:
                from botocore.config import Config
                client = boto3.client('kms', region_name=region_name,
                                      config=Config(connect_timeout=5, read_timeout=15,
                                                    retries={'mode': 'standard', 'total_max_attempts': 2}))
            except Exception as e:
                raise SignerError(f"could not initialize AWS KMS: {e}") from e
        self._client = client
        try:
            data = client.get_public_key(KeyId=key_id)
            if data.get('KeySpec') != KEY_SPEC or data.get('KeyUsage') != 'SIGN_VERIFY' or ALGORITHM not in data.get('SigningAlgorithms', []):
                raise SignerError(f"KMS key must be SIGN_VERIFY / {KEY_SPEC} and support {ALGORITHM}")
            arn = data['KeyId']
            if not isinstance(arn, str) or not arn.startswith('arn:') or ':kms:' not in arn or ':key/' not in arn:
                raise SignerError("KMS did not return a canonical key ARN")
            if key_id.startswith('arn:') and ':key/' in key_id and arn != key_id:
                raise SignerError("KMS returned a key other than the requested ARN")
            key = serialization.load_der_public_key(data['PublicKey'])
            if not isinstance(key, Ed25519PublicKey):
                raise SignerError("KMS public key is not Ed25519")
            self.key_id = arn
            self._public_key = key
        except SignerError:
            raise
        except Exception as e:
            raise SignerError(f"could not resolve AWS KMS signing key: {e}") from e

    def public_key(self) -> Ed25519PublicKey:
        return self._public_key

    def sign(self, message: bytes) -> bytes:
        if not isinstance(message, bytes) or not 1 <= len(message) <= MAX_MESSAGE:
            raise SignerError("AWS KMS pure Ed25519 requires a 1..4096-byte message; reduce identity-card size (prehashing is not compatible)")
        try:
            response = self._client.sign(KeyId=self.key_id, Message=message,
                                         MessageType='RAW', SigningAlgorithm=ALGORITHM)
            if response.get('KeyId') != self.key_id or response.get('SigningAlgorithm') != ALGORITHM:
                raise SignerError("KMS signing response does not match the pinned key and algorithm")
            signature = response['Signature']
            if not isinstance(signature, bytes) or len(signature) != 64:
                raise SignerError("KMS returned a malformed Ed25519 signature")
            self._public_key.verify(signature, message)
            return signature
        except SignerError:
            raise
        except InvalidSignature as e:
            raise SignerError("KMS returned a signature that fails local verification") from e
        except Exception as e:
            raise SignerError(f"AWS KMS signing failed: {e}") from e
