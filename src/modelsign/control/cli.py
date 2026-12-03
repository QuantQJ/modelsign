"""Local bootstrap and service lifecycle; administrative mutations are authenticated."""

from __future__ import annotations
import os
from pathlib import Path
import sqlite3
import click
from modelsign.control.store import Store


def secret_file(path, secret):
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w") as output:
        output.write(secret + "\n")
        output.flush()
        os.fsync(output.fileno())


@click.group()
def control():
    """Self-hosted policy administration and fleet admission."""


@control.command("init")
@click.option("--db", required=True, type=click.Path(path_type=Path))
@click.option(
    "--root-pubkey", required=True, type=click.Path(exists=True, path_type=Path)
)
@click.option("--issuer", required=True)
@click.option("--audience", required=True)
@click.option("--admin-token-out", required=True, type=click.Path(path_type=Path))
def initialize(db, root_pubkey, issuer, audience, admin_token_out):
    """Initialize a new database; write bootstrap credential to a private file."""
    try:
        # Reserve the credential output first; never replace an existing secret.
        fd = os.open(admin_token_out, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        try:
            token = Store.initialize(db, root_pubkey, issuer, audience)
            with os.fdopen(fd, "w") as output:
                fd = None
                output.write(token + "\n")
                output.flush()
                os.fsync(output.fileno())
        finally:
            if fd is not None:
                os.close(fd)
    except (OSError, ValueError, sqlite3.Error) as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(f"Initialized {db}; bootstrap credential written to {admin_token_out}.")


@control.command("token-create")
@click.option("--db", required=True, type=click.Path(exists=True, path_type=Path))
@click.option(
    "--admin-token-file", required=True, type=click.Path(exists=True, path_type=Path)
)
@click.option("--name", required=True)
@click.option("--model-id", multiple=True)
@click.option("--role", type=click.Choice(["worker", "admin"]), default="worker")
@click.option("--out", required=True, type=click.Path(path_type=Path))
def create_token(db, admin_token_file, name, model_id, role, out):
    """Create a scoped credential; raw token is written once, never logged."""
    try:
        fd = os.open(out, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        try:
            token = Store(db).add_token(
                admin_token_file.read_text().strip(), name, list(model_id), role
            )
            with os.fdopen(fd, "w") as output:
                fd = None
                output.write(token + "\n")
                output.flush()
                os.fsync(output.fileno())
        finally:
            if fd is not None:
                os.close(fd)
    except (OSError, ValueError, sqlite3.Error) as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(f"Credential {name} written to {out}.")


@control.command("serve")
@click.option("--db", required=True, type=click.Path(exists=True, path_type=Path))
@click.option("--host", default="127.0.0.1", show_default=True)
@click.option("--port", default=8787, type=click.IntRange(1, 65535), show_default=True)
@click.option(
    "--behind-tls-proxy",
    is_flag=True,
    help="Explicitly allow a non-loopback bind behind a trusted TLS proxy.",
)
def serve(db, host, port, behind_tls_proxy):
    """Serve the dashboard/API. Public deployments require a TLS reverse proxy."""
    if host not in ("127.0.0.1", "::1") and not behind_tls_proxy:
        raise click.ClickException("non-loopback binding requires --behind-tls-proxy")
    try:
        import uvicorn
        from modelsign.control.server import create_app
    except ImportError as exc:
        raise click.ClickException(
            "install modelsign[control] to run the service"
        ) from exc
    uvicorn.run(
        create_app(db), host=host, port=port, access_log=False, proxy_headers=False
    )
