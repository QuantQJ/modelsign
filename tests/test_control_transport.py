import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread
from types import SimpleNamespace
import pytest
from modelsign.control.client import request
from modelsign.trust_bundle import PolicyError


@pytest.fixture
def endpoint(monkeypatch):
    paths = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            paths.append(self.path)
            if self.path == "/redirect":
                self.send_response(302)
                self.send_header("Location", "/leak")
                self.end_headers()
                return
            self.send_response(200)
            self.end_headers()
            self.wfile.write(
                b"x" * (1024 * 1024 + 1)
                if self.path == "/large"
                else b'{"a":1,"a":2}' if self.path == "/duplicate" else b'{"ok":true}'
            )

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    monkeypatch.setenv("CONTROL_TEST_TOKEN", "a" * 43)
    policy = SimpleNamespace(
        control_url=f"http://127.0.0.1:{server.server_port}",
        control_allow_loopback_http=True,
        control_token_env="CONTROL_TEST_TOKEN",
        control_timeout_seconds=1,
    )
    yield policy, paths
    server.shutdown()
    server.server_close()
    thread.join()


def test_transport_rejects_redirect_before_forwarding_token(endpoint):
    policy, paths = endpoint
    with pytest.raises(PolicyError, match="redirect"):
        request(policy, "GET", "/redirect")
    assert paths == ["/redirect"]


def test_transport_bounds_and_duplicate_json(endpoint):
    policy, _ = endpoint
    assert request(policy, "GET", "/ok") == {"ok": True}
    for path in ("/large", "/duplicate"):
        with pytest.raises(PolicyError):
            request(policy, "GET", path)


def test_transport_requires_credential(endpoint, monkeypatch):
    policy, paths = endpoint
    monkeypatch.delenv("CONTROL_TEST_TOKEN")
    with pytest.raises(PolicyError, match="credential"):
        request(policy, "GET", "/ok")
    assert paths == []


def test_transport_ignores_environment_proxy(endpoint, monkeypatch):
    policy, paths = endpoint
    monkeypatch.setenv("http_proxy", policy.control_url)
    monkeypatch.setenv("https_proxy", policy.control_url)
    monkeypatch.setenv("no_proxy", "")
    monkeypatch.setenv("NO_PROXY", "")
    monkeypatch.setattr("urllib.request.proxy_bypass", lambda host: False)
    assert request(policy, "GET", "/direct") == {"ok": True}
    # A proxy receives an absolute URL; a direct connection receives only the path.
    assert paths == ["/direct"]
