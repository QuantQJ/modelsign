"""Bounded HTTPS transport; online policies never silently fall back."""

from __future__ import annotations
import json
import os
import re
import secrets
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener
from modelsign.identity.canonical import canonical_json
from modelsign.trust_bundle import MAX_BYTES, PolicyError, _pairs, key_id


def parse_document(raw):
    if len(raw) > MAX_BYTES:
        raise PolicyError("control response exceeds 1 MiB")
    try:
        value = json.loads(raw, object_pairs_hook=_pairs)
        if not isinstance(value, dict):
            raise PolicyError("expected JSON object")
        canonical_json(value)
        return value
    except (ValueError, TypeError, UnicodeError) as exc:
        raise PolicyError("invalid control JSON") from exc


def validate_url(url, allow_loopback=False):
    if not isinstance(url, str) or any(ord(c) <= 32 for c in url):
        raise PolicyError("invalid control URL")
    parsed = urlsplit(url)
    local = (
        allow_loopback
        and parsed.scheme == "http"
        and parsed.hostname in ("127.0.0.1", "::1")
    )
    if (
        (parsed.scheme != "https" and not local)
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        raise PolicyError(
            "control URL requires HTTPS without credentials/query/fragment"
        )
    try:
        parsed.port
    except ValueError as exc:
        raise PolicyError("invalid control port") from exc
    return url.rstrip("/")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise PolicyError("control redirects are forbidden")


def request(policy, method, path, data=None):
    url = validate_url(policy.control_url, policy.control_allow_loopback_http)
    token = os.environ.get(policy.control_token_env, "")
    if not re.fullmatch(r"[A-Za-z0-9_-]{32,256}", token):
        raise PolicyError("missing or invalid control credential environment variable")
    encoded = None if data is None else canonical_json(data)
    if encoded is not None and len(encoded) > MAX_BYTES:
        raise PolicyError("control proof exceeds 1 MiB")
    req = Request(
        url + path,
        data=encoded,
        method=method,
        headers={
            "Authorization": "Bearer " + token,
            "Content-Type": "application/json",
            "Cache-Control": "no-store",
        },
    )
    try:
        with build_opener(ProxyHandler({}), NoRedirect()).open(
            req, timeout=policy.control_timeout_seconds
        ) as response:
            return parse_document(response.read(MAX_BYTES + 1))
    except HTTPError as exc:
        try:
            detail = parse_document(exc.read(MAX_BYTES + 1)).get(
                "detail", "request rejected"
            )
        except PolicyError:
            detail = "request rejected"
        raise PolicyError(
            f"control service rejected request ({exc.code}): {detail}"
        ) from exc
    except (URLError, OSError, TimeoutError) as exc:
        raise PolicyError(
            "control service unavailable; online policy fails closed"
        ) from exc


def admit(policy, model_path, sig, result, bundle_token, *, oms=False):
    nonce = secrets.token_hex(24)
    proof = {
        "sequence": bundle_token[0],
        "bundle_digest": bundle_token[1],
        "public_key": result.signer_key,
        "nonce": nonce,
    }
    if oms:
        proof.update(format="oms", bundle=sig)
    else:
        proof.update(
            format="modelsign",
            kind="directory" if Path(model_path).is_dir() else "file",
            name=Path(model_path).name,
            sha256=result.sha256,
            identity=result.identity,
            signature=sig.signature,
        )
    receipt = request(policy, "POST", "/v1/admit", proof)
    expected = {
        "accepted": True,
        "model_id": result.identity["model_id"],
        "security_version": result.identity["security_version"],
        "binding": key_id(
            canonical_json({"sha256": result.sha256, "identity": result.identity})
        ),
        "sequence": bundle_token[0],
        "bundle_digest": bundle_token[1],
        "nonce": nonce,
    }
    if receipt != expected:
        raise PolicyError("control admission receipt mismatch")
