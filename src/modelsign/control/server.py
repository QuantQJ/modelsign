"""Optional HTTP administration API; deploy behind TLS on a trusted local volume."""

from __future__ import annotations
from pathlib import Path
from typing import Optional
import sqlite3
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from modelsign.control.client import parse_document
from modelsign.control.store import Store
from modelsign.trust_bundle import MAX_BYTES, PolicyError, fields


async def body(request: Request):
    content = bytearray()
    async for chunk in request.stream():
        content.extend(chunk)
        if len(content) > MAX_BYTES:
            raise HTTPException(413, "request exceeds 1 MiB")
    return parse_document(bytes(content))


def bearer(authorization: Optional[str] = Header(default=None)):
    if authorization is None or not authorization.startswith("Bearer "):
        raise HTTPException(401, "bearer credential required")
    return authorization[7:]


def create_app(database):
    store = Store(database)
    app = FastAPI(
        title="ModelSign Control", docs_url=None, redoc_url=None, openapi_url=None
    )

    @app.middleware("http")
    async def headers(request, call_next):
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.exception_handler(PolicyError)
    async def policy_error(request, exc):
        status = 401 if "credential" in str(exc) else 409
        return JSONResponse({"detail": str(exc)}, status_code=status)

    @app.exception_handler(sqlite3.Error)
    async def storage_error(request, exc):
        return JSONResponse(
            {"detail": "control storage unavailable or conflicting update"},
            status_code=503,
        )

    @app.get("/health")
    def health():
        return {"status": "ok"}

    @app.get("/v1/bundle")
    def bundle(token=Depends(bearer)):
        return store.get_bundle(token)

    @app.put("/v1/bundle")
    def publish(data=Depends(body), token=Depends(bearer)):
        store.publish(token, data)
        return {"published": True}

    @app.put("/v1/rules")
    def rule(data=Depends(body), token=Depends(bearer)):
        fields(data, {"model_id", "min_security_version", "disabled"}, "model rule")
        store.set_rule(
            token, data["model_id"], data["min_security_version"], data["disabled"]
        )
        return {"updated": True}

    @app.post("/v1/admit")
    def admit(data=Depends(body), token=Depends(bearer)):
        return store.admit(token, data)

    @app.get("/v1/status")
    def status(offset: int = 0, limit: int = 25, token=Depends(bearer)):
        return store.status(token, offset, limit)

    @app.post("/v1/credentials")
    def credential(data=Depends(body), token=Depends(bearer)):
        fields(data, {"name", "models", "role"}, "credential")
        return {
            "token": store.add_token(token, data["name"], data["models"], data["role"])
        }

    @app.post("/v1/credentials/revoke")
    def revoke(data=Depends(body), token=Depends(bearer)):
        fields(data, {"name"}, "credential revocation")
        store.revoke_token(token, data["name"])
        return {"revoked": True}

    assets = Path(__file__).parent / "static"

    @app.get("/")
    def dashboard():
        return FileResponse(assets / "index.html")

    @app.get("/dashboard.js")
    def javascript():
        return FileResponse(
            assets / "dashboard.js", media_type="application/javascript"
        )

    @app.get("/dashboard.css")
    def css():
        return FileResponse(assets / "dashboard.css", media_type="text/css")

    return app
