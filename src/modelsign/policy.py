"""Shared trust, approval and rollback enforcement for API, CLI and guards."""

from __future__ import annotations
import base64
from dataclasses import dataclass, fields as dataclass_fields
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from modelsign.crypto.keys import load_public_key, public_key_to_bytes
from modelsign.identity.canonical import canonical_json
from modelsign.sig import read_sig
from modelsign.trust_bundle import (
    PolicyError,
    strict_load,
    verify_bundle,
    key_id,
    integer,
    identifier,
    instant,
    decode,
    publisher_bytes,
    publisher_key,
)
from modelsign.policy_state import initialize_state, accept_bundle, commit_model


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


@dataclass(frozen=True)
class VerificationPolicy:
    trust_bundle: Path | str | None = None
    root_pubkey: Path | str | None = None
    issuer: str | None = None
    audience: str | None = None
    expected_model_id: str | None = None
    min_security_version: int | None = None
    min_bundle_sequence: int = 0
    max_trust_age_seconds: int | None = None
    state_path: Path | str | None = None
    required_approval_roles: tuple[str, ...] = ()
    min_approvals: int = 0
    approver_pubkeys: tuple[Path | str, ...] = ()
    approver_keyring_dir: Path | str | None = None
    control_url: str | None = None
    control_token_env: str = "MODELSIGN_CONTROL_TOKEN"
    control_allow_loopback_http: bool = False
    control_timeout_seconds: int = 5
    state_lock_timeout_seconds: int = 120

    def __post_init__(self):
        for name in (
            "trust_bundle",
            "root_pubkey",
            "state_path",
            "approver_keyring_dir",
        ):
            value = getattr(self, name)
            if value is not None:
                if not isinstance(value, (str, Path)) or not str(value):
                    raise PolicyError(f"invalid {name}")
                object.__setattr__(self, name, Path(value).expanduser().absolute())
        for name in ("required_approval_roles", "approver_pubkeys"):
            value = getattr(self, name)
            if not isinstance(value, (tuple, list)):
                raise PolicyError(f"{name} must be a list")
            object.__setattr__(self, name, tuple(value))
        for role in self.required_approval_roles:
            identifier(role, "approval role")
        for key in self.approver_pubkeys:
            if not isinstance(key, (str, Path)) or not str(key):
                raise PolicyError("invalid approver key path")
        integer(self.min_bundle_sequence, "minimum bundle sequence")
        integer(self.min_approvals, "minimum approvals")
        if self.min_security_version is not None:
            integer(self.min_security_version, "minimum security version")
        if self.max_trust_age_seconds is not None:
            integer(self.max_trust_age_seconds, "maximum trust age")
        if self.expected_model_id is not None:
            identifier(self.expected_model_id, "expected model ID")
        if self.control_url is not None:
            from modelsign.control.client import validate_url

            validate_url(self.control_url, self.control_allow_loopback_http)
            if self.trust_bundle is not None or self.state_path is None:
                raise PolicyError(
                    "control mode requires local state and no local trust_bundle"
                )
            if (
                not isinstance(self.control_token_env, str)
                or not self.control_token_env.isidentifier()
            ):
                raise PolicyError("invalid control token environment name")
        if type(self.control_allow_loopback_http) is not bool:
            raise PolicyError("invalid loopback option")
        integer(self.control_timeout_seconds, "control timeout")
        integer(self.state_lock_timeout_seconds, "state lock timeout")
        if not 1 <= self.state_lock_timeout_seconds <= 3600:
            raise PolicyError("state lock timeout must be between 1 and 3600 seconds")
        if (
            self.control_url is not None
            and self.state_lock_timeout_seconds < self.control_timeout_seconds + 10
        ):
            raise PolicyError(
                "state lock timeout must exceed control timeout by at least 10 seconds"
            )
        integer(self.control_timeout_seconds, "control timeout")
        if not 1 <= self.control_timeout_seconds <= 30:
            raise PolicyError("control timeout must be between 1 and 30 seconds")
        if self.trust_bundle is not None or self.control_url is not None:
            if self.root_pubkey is None or self.issuer is None or self.audience is None:
                raise PolicyError("bundle requires root, issuer and audience")
            identifier(self.issuer, "issuer")
            identifier(self.audience, "audience")
        elif (
            any(
                x is not None
                for x in (
                    self.root_pubkey,
                    self.issuer,
                    self.audience,
                    self.max_trust_age_seconds,
                )
            )
            or self.min_bundle_sequence
        ):
            raise PolicyError("bundle settings require a trust bundle")
        if (
            self.trust_bundle is not None
            or self.state_path is not None
            or self.min_security_version is not None
        ) and self.expected_model_id is None:
            raise PolicyError("model policy requires expected_model_id")


def load_policy(path: Path | str) -> VerificationPolicy:
    source = Path(path).expanduser().absolute()
    data = strict_load(source)
    if set(data) - {f.name for f in dataclass_fields(VerificationPolicy)}:
        raise PolicyError("unknown policy fields")

    def relative(value):
        if not isinstance(value, str) or not value:
            raise PolicyError("invalid policy path")
        target = Path(value).expanduser()
        return target if target.is_absolute() else source.parent / target

    for name in ("trust_bundle", "root_pubkey", "state_path", "approver_keyring_dir"):
        if data.get(name) is not None:
            data[name] = relative(data[name])
    if "approver_pubkeys" in data:
        if not isinstance(data["approver_pubkeys"], list):
            raise PolicyError("approver_pubkeys must be a list")
        data["approver_pubkeys"] = tuple(relative(x) for x in data["approver_pubkeys"])
    return VerificationPolicy(**data)


def _key(key) -> Ed25519PublicKey:
    return key if isinstance(key, Ed25519PublicKey) else load_public_key(Path(key))


def state_scope(policy: VerificationPolicy, publisher=None) -> dict:
    root = policy.root_pubkey if policy.root_pubkey is not None else publisher
    if root is None:
        raise PolicyError(
            "standalone state initialization requires a pinned publisher key"
        )
    return {
        "authority": key_id(public_key_to_bytes(_key(root))),
        "issuer": policy.issuer or "pinned-publisher",
        "audience": policy.audience or "local",
    }


def initialize_policy_state(policy: VerificationPolicy, *, pubkey=None) -> None:
    if policy.state_path is None:
        raise PolicyError("policy has no state_path")
    floors = {}
    if policy.min_security_version is not None and policy.expected_model_id is not None:
        floors[policy.expected_model_id] = policy.min_security_version
    initialize_state(
        policy.state_path,
        state_scope(policy, pubkey),
        floors,
        policy.min_bundle_sequence,
    )


def verify_with_policy(model_path, *, policy: VerificationPolicy, **kwargs):
    from modelsign.api import (
        _verify_model,
        VerifyResult,
        VerifyError,
        default_sig_path,
        _resolve_public_key,
    )
    from modelsign.approvals import require_approval, ApprovalError

    def failed(e):
        return VerifyResult(False, str(model_path), error="policy", detail=str(e))

    try:
        sig: Any
        oms_path = kwargs.pop("oms_bundle_path", None)
        if not isinstance(policy, VerificationPolicy):
            raise PolicyError("invalid verification policy")
        now = utcnow()
        payload = None
        bundle_token = None
        scope = None
        if policy.trust_bundle is not None or policy.control_url is not None:
            if (
                policy.root_pubkey is None
                or policy.issuer is None
                or policy.audience is None
            ):
                raise PolicyError("missing bundle scope")
            if policy.control_url is not None:
                from modelsign.control.client import request

                document = request(policy, "GET", "/v1/bundle")
            else:
                assert policy.trust_bundle is not None
                document = strict_load(policy.trust_bundle)
            payload = verify_bundle(
                document,
                policy.root_pubkey,
                policy.issuer,
                policy.audience,
                now=now,
                min_sequence=policy.min_bundle_sequence,
                max_age=policy.max_trust_age_seconds,
            )
            scope = state_scope(policy)
            bundle_token = (payload["sequence"], key_id(canonical_json(payload)))
            if policy.state_path is not None:
                accept_bundle(
                    policy.state_path,
                    scope,
                    *bundle_token,
                    lock_timeout=policy.state_lock_timeout_seconds,
                )
        if oms_path is not None:
            from modelsign.oms import (
                load_ec_public_key,
                _statement_from,
                DEFAULT_IGNORE_PATHS,
            )
            from pathlib import PurePosixPath

            sig = strict_load(oms_path)
            statement, _ = _statement_from(sig)
            info = statement["predicate"].get("serialization") or {}
            allowed = set(DEFAULT_IGNORE_PATHS)
            try:
                allowed.add(
                    Path(oms_path)
                    .resolve()
                    .relative_to(Path(model_path).resolve())
                    .as_posix()
                )
            except ValueError:
                pass
            ignores = info.get("ignore_paths", list(DEFAULT_IGNORE_PATHS))
            if not isinstance(ignores, list) or any(x not in allowed for x in ignores):
                raise PolicyError("OMS policy forbids arbitrary ignored paths")
            resources = statement["predicate"]["resources"]
            names = [r["name"] for r in resources]
            if len(set(names)) != len(names) or any(
                not isinstance(n, str)
                or not n
                or PurePosixPath(n).is_absolute()
                or ".." in PurePosixPath(n).parts
                or "\\" in n
                for n in names
            ):
                raise PolicyError("invalid OMS resource paths")
            if not isinstance(statement["predicate"].get("modelsign", {}), dict):
                raise PolicyError("invalid signed OMS identity")
        else:
            sig_path = Path(
                kwargs.get("sig_path")
                or default_sig_path(Path(model_path).expanduser())
            ).expanduser()
            try:
                sig = read_sig(sig_path, validate_fingerprint=True)
            except OSError:
                raise
            except Exception as e:
                return VerifyResult(
                    False,
                    str(model_path),
                    error="malformed sig",
                    detail=f"{type(e).__name__}: {e}",
                )
        if payload is not None:
            supplied = kwargs.get("pubkey")
            if supplied is not None:
                public = (
                    load_ec_public_key(supplied)
                    if oms_path is not None and not hasattr(supplied, "verify")
                    else _key(supplied) if oms_path is None else supplied
                )
            elif kwargs.get("keyring_dir") is not None:
                public, trust, _ = _resolve_public_key(sig, None, kwargs["keyring_dir"])
                if trust == "embedded":
                    raise PolicyError("key not found in required keyring")
            else:
                public = Ed25519PublicKey.from_public_bytes(decode(sig.public_key, 32))
            raw = publisher_bytes(public)
            entry = next(
                (
                    e
                    for e in payload["keys"]
                    if publisher_bytes(publisher_key(e)) == raw
                ),
                None,
            )
            if entry is None or policy.expected_model_id not in entry["model_ids"]:
                raise PolicyError("signer not authorized for model")
            if entry["revoked_at"] is not None:
                raise PolicyError("model signer is revoked")
            if not instant(entry["valid_from"]) <= now < instant(entry["valid_until"]):
                raise PolicyError("model signer is outside its validity interval")
            kwargs["pubkey"] = public
        # Approval-only checks retain the caller's legacy trust choice.
        if policy.expected_model_id is not None:
            kwargs["require_trusted"] = True
        if oms_path is not None:
            from modelsign.oms import verify_bundle as verify_oms

            if policy.required_approval_roles or policy.min_approvals:
                raise PolicyError("native approval policy is not supported for OMS")
            result = verify_oms(
                model_path, oms_path, pubkey=kwargs["pubkey"], _bundle_snapshot=sig
            )
        else:
            result = _verify_model(model_path, _sig_snapshot=sig, **kwargs)
        if not result.verified:
            return result
        if policy.expected_model_id is not None:
            if result.identity.get("model_id") != policy.expected_model_id:
                raise PolicyError("model ID mismatch")
        if policy.min_security_version is not None or policy.state_path is not None:
            version = integer(
                result.identity.get("security_version"), "signed security version"
            )
            if version < (policy.min_security_version or 0):
                raise PolicyError("model below security version floor")
        if policy.required_approval_roles or policy.min_approvals:
            result.policy_approvals = require_approval(
                sig,
                roles=policy.required_approval_roles,
                count=max(1, policy.min_approvals),
                pubkeys=policy.approver_pubkeys,
                keyring_dir=policy.approver_keyring_dir,
            )
        if policy.state_path is not None:
            if policy.expected_model_id is None:
                raise PolicyError("missing state model ID")
            if scope is None:
                if oms_path is not None:
                    raise PolicyError(
                        "OMS persistent state requires a rooted trust bundle"
                    )
                public = Ed25519PublicKey.from_public_bytes(
                    decode(result.signer_key, 32)
                )
                scope = state_scope(policy, public)
            binding = key_id(
                canonical_json({"sha256": result.sha256, "identity": result.identity})
            )
            if policy.control_url is not None:
                from modelsign.control.client import admit

                before_commit = lambda: admit(
                    policy,
                    model_path,
                    sig,
                    result,
                    bundle_token,
                    oms=oms_path is not None,
                )
            else:
                before_commit = None
            commit_model(
                policy.state_path,
                scope,
                policy.expected_model_id,
                version,
                binding,
                bundle_token,
                before_commit=before_commit,
                lock_timeout=policy.state_lock_timeout_seconds,
            )
        return result
    except (PolicyError, ApprovalError) as e:
        return failed(e)
    except OSError as e:
        raise VerifyError(str(e)) from e
