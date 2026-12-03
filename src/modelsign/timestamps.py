"""Optional RFC 3161 envelope timestamps; verification never uses the network.

asn1crypto parses wire structures; OpenSSL 3 verifies CMS/ESS and the TSA
certificate chain. Trust anchors must come from the caller, not the token.
"""
from __future__ import annotations

import base64
import hashlib
import json
import sys
import os
import secrets
import subprocess
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone, timedelta
from pathlib import Path

from modelsign.identity.canonical import canonical_json
from modelsign.sig import SigFile, sig_digest

MAX_RESPONSE = 1024 * 1024
TIMEOUT = 15


class TimestampError(ValueError):
    """Timestamp acquisition or validation failed."""


def _asn1():
    try:
        from asn1crypto import cms, tsp
    except ImportError as e:
        raise TimestampError("install modelsign[timestamp] to use RFC 3161 timestamps") from e
    return cms, tsp


def envelope_digest(sig: SigFile) -> str:
    """SHA-256 over signature identity and the exact current approval chain."""
    return hashlib.sha256(
        b"modelsign-rfc3161-envelope-v1\x00" + canonical_json({
            "signature_digest": sig_digest(sig),
            "approvals": sig.approvals or [],
        })
    ).hexdigest()


def _run_openssl(args: list[str], *, env: dict | None = None) -> bytes:
    binary = os.environ.get("MODELSIGN_OPENSSL", "openssl")
    try:
        version = subprocess.run([binary, "version"], capture_output=True, timeout=TIMEOUT, check=True)
        if not version.stdout.startswith(b"OpenSSL 3."):
            raise TimestampError("RFC 3161 requires OpenSSL 3 on PATH or MODELSIGN_OPENSSL")
        result = subprocess.run([binary, *args], capture_output=True, timeout=TIMEOUT, env=env)
    except (OSError, subprocess.SubprocessError) as e:
        raise TimestampError(f"OpenSSL timestamp verification unavailable: {e}") from e
    if result.returncode:
        raise TimestampError("OpenSSL rejected timestamp: " + result.stderr.decode(errors="replace")[-2000:])
    return result.stdout


def _token_info(token: bytes, digest: str):
    cms, _ = _asn1()
    try:
        content = cms.ContentInfo.load(token, strict=True)
        if content['content_type'].native != 'signed_data':
            raise TimestampError("timestamp is not CMS SignedData")
        data = content['content']
        if data['encap_content_info']['content_type'].native != 'tst_info':
            raise TimestampError("timestamp content is not TSTInfo")
        info = data['encap_content_info']['content'].parsed
        if info['version'].native != 'v1':
            raise TimestampError("unsupported timestamp version")
        imprint = info['message_imprint']
        if imprint['hash_algorithm']['algorithm'].native != 'sha256' or imprint['hashed_message'].native != bytes.fromhex(digest):
            raise TimestampError("timestamp message imprint mismatch")
        for ext in info['extensions']:
            if ext['critical'].native:
                raise TimestampError("unsupported critical timestamp extension")
        signers = data['signer_infos']
        if len(signers) != 1:
            raise TimestampError("expected exactly one TSA signer")
        if signers[0]['digest_algorithm']['algorithm'].native not in ('sha256', 'sha384', 'sha512'):
            raise TimestampError("weak or unsupported TSA digest algorithm")
        sid = signers[0]['sid']
        if sid.name != 'issuer_and_serial_number':
            raise TimestampError("unsupported TSA signer identifier")
        signer = None
        for item in data['certificates']:
            if item.name != 'certificate':
                continue
            cert = item.chosen
            if cert.serial_number == sid.chosen['serial_number'].native and cert.issuer.dump() == sid.chosen['issuer'].dump():
                signer = cert
                break
        if signer is None:
            raise TimestampError("TSA signer certificate missing from token")
        when = info['gen_time'].native
        if when > datetime.now(timezone.utc) + timedelta(minutes=5):
            raise TimestampError("timestamp is in the future")
        validity = signer['tbs_certificate']['validity']
        if not validity['not_before'].native <= when <= validity['not_after'].native:
            raise TimestampError("TSA certificate was not valid at timestamp time")
        return info
    except TimestampError:
        raise
    except Exception as e:
        raise TimestampError(f"malformed RFC 3161 token: {e}") from e


def verify_timestamp(sig: SigFile, *, tsa_ca: Path | str | None) -> dict:
    """Check the envelope's timestamp offline against explicitly trusted roots.

    Chain validity is checked NOW, not by backdating to the token's own time.
    No revocation or archive-validation claim is made.
    """
    if tsa_ca is None:
        raise TimestampError("timestamp verification requires an explicit tsa_ca trust bundle")
    ca = Path(tsa_ca).expanduser().resolve()
    if not ca.is_file():
        raise TimestampError("TSA CA bundle not found")
    record = sig.timestamp
    if not isinstance(record, dict) or record.get('type') != 'rfc3161':
        raise TimestampError("missing or unsupported RFC 3161 timestamp")
    try:
        encoded = record['token']
        if not isinstance(encoded, str) or len(encoded) > 4 * ((MAX_RESPONSE + 2) // 3):
            raise TimestampError("oversized timestamp token")
        token = base64.b64decode(encoded, validate=True)
        if len(token) > MAX_RESPONSE:
            raise TimestampError("oversized timestamp token")
    except (KeyError, ValueError, TypeError) as e:
        raise TimestampError(f"malformed timestamp encoding: {e}") from e
    digest = envelope_digest(sig)
    info = _token_info(token, digest)
    with tempfile.TemporaryDirectory(prefix='modelsign-ts-') as folder:
        path = Path(folder)
        token_file = path/'token.der'; token_file.write_bytes(token)
        empty = path/'ca-path'; empty.mkdir()
        env = dict(os.environ, SSL_CERT_FILE=str(ca), SSL_CERT_DIR=str(empty))
        _run_openssl(['ts', '-verify', '-token_in', '-in', str(token_file),
                      '-digest', digest, '-CAfile', str(ca), '-CApath', str(empty),
                      '-auth_level', '2'], env=env)
    return {
        'verified': True,
        'gen_time': info['gen_time'].native.isoformat(),
        'policy': info['policy'].dotted,
        'accuracy': info['accuracy'].native,
    }


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise TimestampError("TSA redirects are not allowed; use the final endpoint URL")


def request_timestamp(sig: SigFile, *, url: str, tsa_ca: Path | str | None) -> dict:
    """Obtain and validate a timestamp before a caller writes the signature."""
    if tsa_ca is None or not Path(tsa_ca).expanduser().is_file():
        raise TimestampError("--timestamp requires --tsa-ca with an explicit trusted CA bundle")
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ('http', 'https') or not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
        raise TimestampError("TSA URL must be HTTP(S), without credentials or fragment")
    _, tsp = _asn1()
    nonce = secrets.randbits(128) or 1
    query = tsp.TimeStampReq({
        'version': 'v1',
        'message_imprint': {'hash_algorithm': {'algorithm': 'sha256'},
                            'hashed_message': bytes.fromhex(envelope_digest(sig))},
        'nonce': nonce,
        'cert_req': True,
    }).dump()
    try:
        # A socket timeout is only inactivity. A killable worker bounds the
        # entire request, including DNS, headers and a slow-drip response.
        result = subprocess.run(
            [sys.executable, "-c", "from modelsign.timestamps import _transport_main; _transport_main()"],
            input=json.dumps({"url": url, "query": base64.b64encode(query).decode(),
                              "timeout": TIMEOUT}).encode(),
            capture_output=True, timeout=TIMEOUT,
        )
        if result.returncode:
            raise TimestampError(result.stderr.decode(errors="replace")[-2000:])
        raw = result.stdout
        if len(raw) > MAX_RESPONSE:
            raise TimestampError("TSA response exceeds 1 MiB")
        reply = tsp.TimeStampResp.load(raw, strict=True)
        if reply['status']['status'].native not in ('granted', 'granted_with_mods'):
            raise TimestampError("TSA did not grant the timestamp request")
        token = reply['time_stamp_token'].dump()
        info = _token_info(token, envelope_digest(sig))
        if info['nonce'].native != nonce:
            raise TimestampError("TSA nonce mismatch")
        record = {'type': 'rfc3161', 'token': base64.b64encode(token).decode('ascii')}
        # Do not mutate the envelope until both network and cryptographic checks pass.
        from dataclasses import replace
        verify_timestamp(replace(sig, timestamp=record), tsa_ca=tsa_ca)
        return record
    except TimestampError:
        raise
    except subprocess.TimeoutExpired as e:
        raise TimestampError("TSA request timed out (total network deadline)") from e
    except Exception as e:
        raise TimestampError(f"TSA request failed: {e}") from e


def _transport_main() -> None:
    """Internal bounded HTTP worker. No secrets, parsing or trust decisions."""
    try:
        config = json.loads(sys.stdin.buffer.read())
        request = urllib.request.Request(config['url'], data=base64.b64decode(config['query']), headers={
            'Content-Type': 'application/timestamp-query',
            'Accept': 'application/timestamp-reply',
        }, method='POST')
        with urllib.request.build_opener(_NoRedirect()).open(request, timeout=config['timeout']) as response:
            if response.status != 200 or response.headers.get_content_type() != 'application/timestamp-reply':
                raise TimestampError("invalid TSA HTTP status or content type")
            raw = response.read(MAX_RESPONSE + 1)
        if len(raw) > MAX_RESPONSE:
            raise TimestampError("TSA response exceeds 1 MiB")
        sys.stdout.buffer.write(raw)
    except Exception as e:
        print(str(e)[:2000], file=sys.stderr)
        raise SystemExit(1)
