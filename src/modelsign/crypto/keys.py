"""Ed25519 key generation, loading, fingerprints, and keyring management."""

import hashlib
import os
import re
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives import serialization

# Display-only fingerprint length. 8 hex chars = 32 bits.
# NOT collision-resistant. Use full public key bytes for registry lookups (v2).
FINGERPRINT_HEX_CHARS = 8


def generate_keypair(key_dir: Path) -> tuple[Path, Path]:
    """Generate Ed25519 keypair. Returns (priv_path, pub_path).

    If keys already exist, returns existing paths without overwriting.
    """
    key_dir = Path(key_dir)
    key_dir.mkdir(parents=True, exist_ok=True)
    priv_path = key_dir / "private.pem"
    pub_path = key_dir / "public.pem"

    if priv_path.is_symlink() or pub_path.is_symlink():
        raise ValueError("key paths must not be symlinks")
    if priv_path.exists() != pub_path.exists():
        raise ValueError("incomplete key pair exists; refusing to overwrite key material")
    if priv_path.exists() and pub_path.exists():
        private_public = public_key_to_bytes(load_private_key(priv_path).public_key())
        if private_public != public_key_to_bytes(load_public_key(pub_path)):
            raise ValueError("existing public and private keys do not match")
        return priv_path, pub_path

    private_key = Ed25519PrivateKey.generate()

    private_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    # Exclusive creation prevents overwrites and mode 0600 applies from creation.
    fd = os.open(priv_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(private_bytes)

    public_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    with pub_path.open("xb") as stream:
        stream.write(public_bytes)

    return priv_path, pub_path


def load_private_key(path: Path) -> Ed25519PrivateKey:
    """Load Ed25519 private key from PEM file. ``~`` is expanded."""
    key = serialization.load_pem_private_key(
        Path(path).expanduser().read_bytes(), password=None
    )
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError(f"Expected Ed25519 private key, got {type(key).__name__}")
    return key


def load_public_key(path: Path) -> Ed25519PublicKey:
    """Load Ed25519 public key from PEM file. ``~`` is expanded."""
    key = serialization.load_pem_public_key(Path(path).expanduser().read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError(f"Expected Ed25519 public key, got {type(key).__name__}")
    return key


def public_key_to_bytes(key: Ed25519PublicKey) -> bytes:
    """Extract raw 32-byte public key."""
    return key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def compute_fingerprint(key: Ed25519PublicKey) -> str:
    """Compute display fingerprint: ed25519:<first 8 hex of SHA-256(raw_pubkey)>.

    This is display-only (32 bits), NOT collision-resistant.
    """
    raw = public_key_to_bytes(key)
    digest = hashlib.sha256(raw).hexdigest()
    return f"ed25519:{digest[:FINGERPRINT_HEX_CHARS]}"


def _validate_alias(alias: str) -> None:
    if not isinstance(alias, str) or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", alias) is None:
        raise ValueError("alias must start with a letter or digit and contain only letters, digits, _, . or -")


def keyring_add(keyring_dir: Path, pubkey_path: Path, alias: str) -> None:
    """Add a public key to the trusted keyring."""
    _validate_alias(alias)
    keyring_dir = Path(keyring_dir)
    keyring_dir.mkdir(parents=True, exist_ok=True)
    dest = keyring_dir / f"{alias}.pem"
    if dest.is_symlink():
        raise ValueError("keyring destination must not be a symlink")
    # Validate the key before changing trust state.
    key = load_public_key(pubkey_path)
    encoded = key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    # Atomic replacement also avoids writing through a hardlink and leaves
    # the existing key intact if serialization or writing fails.
    fd, temporary = tempfile.mkstemp(prefix=".key-", dir=keyring_dir)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(encoded)
        os.replace(temporary, dest)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def keyring_list(keyring_dir: Path) -> list[dict]:
    """List trusted keys in the keyring.

    An entry that will not load is skipped rather than fatal: the keyring is a
    directory anyone can drop a file into, and one unreadable or non-Ed25519
    key must not stop every model from verifying.
    """
    keyring_dir = Path(keyring_dir)
    if not keyring_dir.exists():
        return []

    entries = []
    for pem in sorted(keyring_dir.glob("*.pem")):
        try:
            key = load_public_key(pem)
        except Exception:
            continue
        entries.append({
            "alias": pem.stem,
            "path": str(pem),
            "fingerprint": compute_fingerprint(key),
        })
    return entries


def keyring_remove(keyring_dir: Path, alias: str) -> None:
    """Remove a key from the trusted keyring by alias."""
    _validate_alias(alias)
    target = Path(keyring_dir) / f"{alias}.pem"
    if target.exists():
        target.unlink()
