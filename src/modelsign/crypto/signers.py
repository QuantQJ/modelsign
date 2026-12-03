"""Provider-neutral Ed25519 signing contract; no cloud SDK imports."""
from __future__ import annotations

from typing import Protocol, runtime_checkable
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


class SignerError(ValueError):
    """A signing backend could not safely produce the requested signature."""


@runtime_checkable
class Ed25519Signer(Protocol):
    def public_key(self) -> Ed25519PublicKey:
        """Return the stable public key used by this signer."""
        ...

    def sign(self, message: bytes) -> bytes:
        """Sign the exact message in pure Ed25519 mode, without prehashing."""
        ...


def validate_signer(signer: Ed25519Signer) -> Ed25519Signer:
    if not isinstance(signer, Ed25519Signer):
        raise SignerError("signer must implement sign(message) and public_key()")
    if not isinstance(signer.public_key(), Ed25519PublicKey):
        raise SignerError("signer must use an Ed25519 public key")
    return signer
