"""Sig file I/O — reading, writing, and version management for .sig files."""

import hashlib
import json
import sys
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Optional


CURRENT_VERSION = "2.0"
SUPPORTED_MAJOR = 2


class SigVersionError(Exception):
    """Raised when .sig file version is incompatible."""
    pass


@dataclass
class SigFile:
    """In-memory representation of a .sig file."""

    modelsign_version: str
    file: str
    sha256: str
    signature: str
    algorithm: str
    signed_at: str
    public_key: str
    key_fingerprint: str
    identity: dict
    manifest: Optional[dict] = None
    approvals: Optional[list] = None
    timestamp: Optional[dict] = None


def write_sig(sig: SigFile, path: Path) -> None:
    """Write a SigFile to disk as human-readable JSON."""
    path = Path(path)
    data = asdict(sig)
    data = {k: v for k, v in data.items() if v is not None}
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n")


def read_sig(path: Path, validate_fingerprint: bool = False) -> SigFile:
    """Read a .sig file and validate version.

    Version policy:
    - Supported major versions (1 and 2): load normally
    - Higher minor of current major (2.x): warn to stderr, load
    - Higher major (3+): raise SigVersionError
    - Missing/malformed: raise SigVersionError
    """
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"Signature file not found: {path}")

    data = json.loads(path.read_text())

    if not isinstance(data, dict):
        raise ValueError("invalid sig file: expected a JSON object")
    version = data.get("modelsign_version")
    if not version or not isinstance(version, str):
        raise SigVersionError("invalid sig file: missing or malformed modelsign_version")

    try:
        parts = version.split(".")
        major = int(parts[0])
        minor = int(parts[1]) if len(parts) > 1 else 0
    except (ValueError, IndexError):
        raise SigVersionError(f"invalid sig file: cannot parse version '{version}'")

    if major > SUPPORTED_MAJOR:
        raise SigVersionError(
            f"this sig requires modelsign v{major}+, please upgrade "
            f"(current: v{CURRENT_VERSION})"
        )

    if major == SUPPORTED_MAJOR and minor > 0:
        print(
            f"Warning: sig created with newer modelsign {version}, "
            f"some fields may be unrecognized",
            file=sys.stderr,
        )

    for field in ("file", "sha256", "signature", "algorithm", "signed_at", "public_key", "key_fingerprint"):
        if not isinstance(data.get(field), str):
            raise ValueError(f"invalid sig file: {field} must be a string")
    if not isinstance(data.get("identity"), dict):
        raise ValueError("invalid sig file: identity must be an object")
    for field in ("manifest", "timestamp"):
        if data.get(field) is not None and not isinstance(data[field], dict):
            raise ValueError(f"invalid sig file: {field} must be an object")
    if data.get("approvals") is not None and (
        not isinstance(data["approvals"], list)
        or any(not isinstance(item, dict) for item in data["approvals"])
    ):
        raise ValueError("invalid sig file: approvals must be a list of objects")

    sig = SigFile(
        modelsign_version=data["modelsign_version"],
        file=data["file"],
        sha256=data["sha256"],
        signature=data["signature"],
        algorithm=data["algorithm"],
        signed_at=data["signed_at"],
        public_key=data["public_key"],
        key_fingerprint=data["key_fingerprint"],
        identity=data["identity"],
        manifest=data.get("manifest"),
        approvals=data.get("approvals"),
        timestamp=data.get("timestamp"),
    )

    if validate_fingerprint:
        _check_fingerprint(sig)

    return sig


def _check_fingerprint(sig: SigFile) -> None:
    """Validate that key_fingerprint matches public_key."""
    import base64
    import hashlib
    from modelsign.crypto.keys import FINGERPRINT_HEX_CHARS

    try:
        raw_key = base64.b64decode(sig.public_key)
        expected_fp = "ed25519:" + hashlib.sha256(raw_key).hexdigest()[:FINGERPRINT_HEX_CHARS]
        if sig.key_fingerprint != expected_fp:
            raise ValueError(
                f"fingerprint mismatch: sig says {sig.key_fingerprint}, "
                f"computed {expected_fp} from embedded public key"
            )
    except Exception as e:
        if "fingerprint mismatch" in str(e):
            raise
        raise ValueError(f"fingerprint validation failed: {e}")


def sig_digest(sig: "SigFile | Path | str") -> str:
    """The digest a derived model records as its ``parent_signature``.

    Taken over the signature's canonical JSON rather than the file's bytes, so
    reformatting a .sig does not break a chain that points at it.
    """
    from modelsign.identity.canonical import canonical_json

    if not isinstance(sig, SigFile):
        sig = read_sig(Path(sig))

    # Everything the signature is, except approvals and timestamps appended later —
    # those must not change a digest that children already recorded. The full
    # public key is included rather than the 8-hex display fingerprint, which
    # is 32 bits and not collision-resistant.
    payload = {
        k: v
        for k, v in asdict(sig).items()
        if k not in ("approvals", "timestamp") and v is not None
    }
    return "sha256:" + hashlib.sha256(canonical_json(payload)).hexdigest()
