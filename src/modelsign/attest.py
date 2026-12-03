"""Runtime attestations: bind a served output to the signed model behind it.

A model signature says what the weights are. It says nothing about which
weights answered a given request. An attestation closes that gap as far as a
signature can: the serving process verifies its model at load, and then signs,
for each output, a statement naming that model's signature digest and the
hash of the output.

Be precise about what that proves. An attestation is a signed *claim by the
holder of the attestor key* that this output came from that model. It is
evidence of who said so and that neither the output nor the claim was altered
afterwards. It is not proof that the computation happened; no execution-proof mechanism
is provided here, and ``issued_at`` is the attestor's own clock.
"""

from __future__ import annotations

import base64
import hashlib
import secrets
import re
from datetime import datetime
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from modelsign.api import VerifyResult
from modelsign.crypto.keys import load_private_key, load_public_key, public_key_to_bytes
from modelsign.crypto.verify import verify_bytes
from modelsign.identity.canonical import canonical_json
from modelsign.sig import SigFile, read_sig, sig_digest

__all__ = [
    "ATTESTATION_TYPE",
    "ATTESTATION_VERSION",
    "AttestationError",
    "AttestationResult",
    "Attestor",
    "content_digest",
    "verify_attestation",
]

ATTESTATION_TYPE = "modelsign-attestation"
ATTESTATION_VERSION = 1
# The NUL keeps this domain from being a prefix of any other modelsign message.
_PREFIX = b"modelsign-attestation-v1\x00"
_UNSET: Any = object()


class AttestationError(ValueError):
    """An attestation could not be made."""


def content_digest(content: Any) -> str:
    """``sha256:<hex>`` of an output or request.

    ``bytes`` are hashed as they are and ``str`` as UTF-8. Anything else must
    be JSON and is hashed as its RFC 8785 canonical encoding, so key order
    and whitespace do not matter — and the canonical text of an object hashes
    the same as the object. A verifier holding raw bytes must hold the bytes
    the server hashed: ``'{"a": 1}'`` with a space is different content from
    the object ``{"a": 1}``.
    """
    if isinstance(content, (bytes, bytearray, memoryview)):
        raw = bytes(content)
    elif isinstance(content, str):
        try:
            raw = content.encode("utf-8")
        except UnicodeError as e:
            raise AttestationError("content is not valid UTF-8 text") from e
    else:
        try:
            raw = canonical_json(content)
        except Exception as e:
            raise AttestationError(f"content is not bytes, str or JSON: {e}") from e
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def _identity_digest(identity: dict) -> str:
    return "sha256:" + hashlib.sha256(canonical_json(identity)).hexdigest()


def _message(statement: dict) -> bytes:
    return _PREFIX + canonical_json(statement)


class Attestor:
    """Signs per-output statements on behalf of one verified model.

    Built from the :class:`~modelsign.api.VerifyResult` of the model actually
    loaded — the return value of ``verify_model`` or
    ``guard.require_verified`` — so there is nothing to attest with until a
    verification has succeeded::

        result = require_verified("./model", pubkey="vendor.pem")
        attestor = Attestor(result, key="serving.pem")
        attestation = attestor.attest(response_body, request=request_body)

    The attestor key is the serving process's own, and should not be the key
    that signs models: the two make different claims.
    """

    def __init__(
        self,
        model: VerifyResult,
        key: Ed25519PrivateKey | Path | str,
        *,
        allow_untrusted: bool = False,
    ):
        if not isinstance(model, VerifyResult) or not model.verified:
            raise AttestationError("cannot attest for a model that did not verify")
        if not model.trusted and not allow_untrusted:
            raise AttestationError(
                "the model verified only against its own embedded key; "
                "pass allow_untrusted=True to attest for it anyway"
            )
        if not model.signature_digest or not model.sha256 or not model.signer_key:
            raise AttestationError(
                "this verification carries no modelsign signature digest "
                "(an OMS bundle, or a result from an older modelsign)"
            )
        if isinstance(key, Ed25519PrivateKey):
            self._key = key
        else:
            try:
                self._key = load_private_key(Path(key))
            except Exception as e:
                raise AttestationError(f"could not load the attestor key {key}: {e}") from e
        self._attestor_key = base64.b64encode(
            public_key_to_bytes(self._key.public_key())
        ).decode("ascii")
        # signer_key, sha256 and identity_sha256 are what verification
        # actually established. signature_digest only locates the .sig: it
        # also spans fields the signature does not authenticate.
        self._model = {
            "signer_key": model.signer_key,
            "sha256": model.sha256,
            "identity_sha256": _identity_digest(model.identity),
            "name": model.identity.get("name"),
            "trust": model.trust,
            "signature_digest": model.signature_digest,
        }

    @property
    def model(self) -> dict:
        """The model block every attestation from this attestor carries."""
        return dict(self._model)

    def attest(self, output: Any, *, request: Any = _UNSET) -> dict:
        """Sign a statement that ``output`` came from this attestor's model.

        ``request``, when given, is hashed into the statement too, so the
        output cannot be presented as the answer to a different request.
        Only hashes are recorded; the attestation holds neither.
        """
        statement: dict = {
            "type": ATTESTATION_TYPE,
            "version": ATTESTATION_VERSION,
            "model": dict(self._model),
            "output_sha256": content_digest(output),
            "issued_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "nonce": secrets.token_hex(16),
            "attestor_key": self._attestor_key,
        }
        if request is not _UNSET:
            statement["request_sha256"] = content_digest(request)
        signature = self._key.sign(_message(statement))
        return {
            "statement": statement,
            "signature": base64.b64encode(signature).decode("ascii"),
        }


@dataclass
class AttestationResult:
    """Outcome of checking one attestation. Falsy when it did not verify."""

    verified: bool
    error: Optional[str] = None
    detail: Optional[str] = None
    statement: dict = field(default_factory=dict)
    output_checked: bool = False
    """Whether the output was supplied and matched the attested hash."""
    request_checked: bool = False
    model_checked: bool = False
    """Whether the attested model was compared with one the caller named."""
    signer_checked: bool = False
    """Whether the model's signer was compared with a key the caller trusts."""

    def __bool__(self) -> bool:
        return self.verified


def _fail(error: str, detail: str, statement: dict | None = None) -> AttestationResult:
    return AttestationResult(False, error=error, detail=detail, statement=statement or {})


def _strict_b64(value: Any, length: int) -> bytes:
    """Decode base64, refusing any encoding but the canonical one."""
    if not isinstance(value, str):
        raise ValueError("not a string")
    raw = base64.b64decode(value, validate=True)
    if len(raw) != length or base64.b64encode(raw).decode("ascii") != value:
        raise ValueError("non-canonical or wrong-length encoding")
    return raw


def _require_digest(value: Any, field: str) -> None:
    if not isinstance(value, str) or re.fullmatch(r"sha256:[0-9a-f]{64}", value) is None:
        raise ValueError(f"invalid {field}")


def verify_attestation(
    attestation: dict,
    *,
    pubkey: Ed25519PublicKey | Path | str,
    output: Any = _UNSET,
    request: Any = _UNSET,
    model_sig: SigFile | Path | str | None = None,
    signature_digest: str | None = None,
    model_pubkey: Ed25519PublicKey | Path | str | None = None,
) -> AttestationResult:
    """Check an attestation against an attestor key you already trust.

    The key inside the attestation is never used to verify it; it must equal
    ``pubkey`` byte for byte. A bad attestation is a falsy result, not an
    exception; :class:`AttestationError` is raised only for a ``pubkey`` or
    ``model_sig`` of the caller's that cannot be loaded.

    The signature alone shows that the attestor made *some* statement. Pass
    what you are actually asking about, and each is compared:

    - ``output`` (and ``request``) — the content you hold, hashed as
      :func:`content_digest` does;
    - ``model_sig`` — the ``.sig`` of the model the output should have come
      from, or ``signature_digest`` if you hold only its digest;
    - ``model_pubkey`` — the model signer's key, which you already trust.
      The attested signer must be that key, and a ``model_sig`` given with
      it must carry a signature that verifies under it.

    A ``.sig`` or digest given without ``model_pubkey`` is compared as a
    label only: its digest spans fields the model signature does not
    authenticate, and nothing here has checked who made it. ``model_pubkey``
    is what ties the attested model to a signer.

    ``output_checked``, ``request_checked``, ``model_checked`` and
    ``signer_checked`` on the result record which comparisons were made, so a
    caller cannot mistake "signature valid" for "this output, from this
    model".
    """
    if isinstance(pubkey, Ed25519PublicKey):
        key = pubkey
    else:
        try:
            key = load_public_key(Path(pubkey))
        except Exception as e:
            raise AttestationError(f"could not load public key {pubkey}: {e}") from e

    signer: Ed25519PublicKey | None = None
    if model_pubkey is not None:
        if isinstance(model_pubkey, Ed25519PublicKey):
            signer = model_pubkey
        else:
            try:
                signer = load_public_key(Path(model_pubkey))
            except Exception as e:
                raise AttestationError(f"could not load model public key {model_pubkey}: {e}") from e

    expected_digest = signature_digest
    expected_sig: SigFile | None = None
    if model_sig is not None:
        try:
            expected_sig = model_sig if isinstance(model_sig, SigFile) else read_sig(Path(model_sig))
            from_sig = sig_digest(expected_sig)
        except Exception as e:
            raise AttestationError(f"could not read model signature {model_sig}: {e}") from e
        if expected_digest is not None and expected_digest != from_sig:
            raise AttestationError("model_sig and signature_digest name different models")
        expected_digest = from_sig

    # Everything below reads attacker-supplied input.
    try:
        statement = attestation["statement"]
        if not isinstance(statement, dict):
            raise ValueError("statement is not an object")
        if statement.get("type") != ATTESTATION_TYPE:
            raise ValueError(f"not a {ATTESTATION_TYPE}")
        if type(statement.get("version")) is not int or statement["version"] != ATTESTATION_VERSION:
            raise ValueError(f"unsupported attestation version {statement.get('version')!r}")
        model = statement["model"]
        if not isinstance(model, dict) or not isinstance(model.get("signature_digest"), str):
            raise ValueError("no model signature digest")
        for field in ("sha256", "identity_sha256", "signature_digest"):
            _require_digest(model.get(field), field)
        if model.get("trust") not in ("pubkey", "keyring", "embedded"):
            raise ValueError("invalid model trust")
        if model.get("name") is not None and not isinstance(model["name"], str):
            raise ValueError("invalid model name")
        nonce = statement.get("nonce")
        if not isinstance(nonce, str) or re.fullmatch(r"[0-9a-f]{32}", nonce) is None:
            raise ValueError("invalid nonce")
        issued_at = statement.get("issued_at")
        if not isinstance(issued_at, str) or re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", issued_at) is None:
            raise ValueError("invalid issued_at")
        datetime.strptime(issued_at, "%Y-%m-%dT%H:%M:%SZ")
        _require_digest(statement.get("output_sha256"), "output_sha256")
        if "request_sha256" in statement:
            _require_digest(statement["request_sha256"], "request_sha256")
        attested_signer = _strict_b64(model.get("signer_key"), 32)
        if not isinstance(statement.get("output_sha256"), str):
            raise ValueError("no output hash")
        claimed_key = _strict_b64(statement.get("attestor_key"), 32)
        signature = _strict_b64(attestation.get("signature"), 64)
        message = _message(statement)
    except Exception as e:
        return _fail("malformed attestation", f"{type(e).__name__}: {e}")

    if claimed_key != public_key_to_bytes(key):
        return _fail(
            "untrusted attestor",
            "the attestation names a different attestor key than the one supplied",
            statement,
        )
    if not verify_bytes(message, signature, key):
        return _fail("invalid signature", "the attestation has been altered", statement)

    output_checked = request_checked = model_checked = signer_checked = False
    try:
        if output is not _UNSET:
            if content_digest(output) != statement["output_sha256"]:
                return _fail("output mismatch", "this is not the output that was attested", statement)
            output_checked = True
        if request is not _UNSET:
            if "request_sha256" not in statement:
                return _fail("request mismatch", "the attestation does not cover a request", statement)
            if content_digest(request) != statement["request_sha256"]:
                return _fail("request mismatch", "this is not the request that was attested", statement)
            request_checked = True
    except AttestationError as e:
        return _fail("unhashable content", str(e), statement)

    if expected_digest is not None:
        if model["signature_digest"] != expected_digest:
            return _fail(
                "model mismatch",
                f"attested model is {model['signature_digest']}, expected {expected_digest}",
                statement,
            )
        if expected_sig is not None and (
            model.get("sha256") != expected_sig.sha256
            or model.get("identity_sha256") != _identity_digest(expected_sig.identity)
            or model.get("name") != expected_sig.identity.get("name")
        ):
            return _fail(
                "model mismatch",
                "attested hash or identity disagrees with the signature it names",
                statement,
            )
        model_checked = True

    if signer is not None:
        if attested_signer != public_key_to_bytes(signer):
            return _fail(
                "signer mismatch",
                "the attested model was verified under a different key than the one supplied",
                statement,
            )
        if expected_sig is not None:
            from modelsign.lineage import verify_signature_only

            if not verify_signature_only(expected_sig, signer):
                return _fail(
                    "signer mismatch",
                    "the model signature supplied does not verify under that key",
                    statement,
                )
        signer_checked = True

    return AttestationResult(
        True,
        statement=statement,
        output_checked=output_checked,
        request_checked=request_checked,
        model_checked=model_checked,
        signer_checked=signer_checked,
    )
