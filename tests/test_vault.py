"""Vault push against a fake KV v2 server (plain http on localhost)."""

import json
import os
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from types import SimpleNamespace

import pytest

from mu2e_certbot import vault
from mu2e_certbot.config import load
from conftest import PEM

FACTS = {"subject": "CN=gw01.example", "issuer": "CN=Test CA", "serial": "01", "not_after": "Jun 30 2027"}


class FakeVault:
    def __init__(self):
        self.store = {}
        self.versions = {}
        self.metadata = {}
        self.calls = []
        self.revoked = 0
        fake = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _reply(self, code, body=None):
                raw = json.dumps(body).encode() if body is not None else b""
                self.send_response(code)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                fake.calls.append(("GET", self.path, self.headers.get("X-Vault-Token")))
                key = self.path[len("/v1/"):]
                if key in fake.store:
                    self._reply(200, {"data": {"data": fake.store[key],
                                               "metadata": {"version": fake.versions[key]}}})
                else:
                    self._reply(404, {"errors": []})

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])) or b"{}")
                fake.calls.append(("POST", self.path, self.headers.get("X-Vault-Token")))
                p = self.path[len("/v1/"):]
                if p == "auth/approle/login":
                    if body == {"role_id": "rid", "secret_id": "sid"}:
                        return self._reply(200, {"auth": {"client_token": "tok"}})
                    return self._reply(400, {"errors": ["invalid role or secret ID"]})
                if self.headers.get("X-Vault-Token") != "tok":
                    return self._reply(403, {"errors": ["permission denied"]})
                if p == "auth/token/revoke-self":
                    fake.revoked += 1
                    return self._reply(204)
                if "/metadata/" in p:
                    fake.metadata[p] = body
                    return self._reply(204)
                fake.store[p] = body["data"]
                fake.versions[p] = fake.versions.get(p, 0) + 1
                return self._reply(200, {"data": {"version": fake.versions[p]}})

        self.server = HTTPServer(("127.0.0.1", 0), H)
        self.addr = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()


@pytest.fixture
def fake():
    f = FakeVault()
    yield f
    f.server.shutdown()


@pytest.fixture
def cfg(tmp_path, fake):
    for name, val in (("rid", "rid"), ("sid", "sid"), ("tok", "tok")):
        p = tmp_path / name
        p.write_text(val + "\n")
        os.chmod(p, 0o600)
    f = tmp_path / "c.yaml"
    f.write_text("{}\n")
    return load(str(f), [f"vault.addr={fake.addr}", f"vault.role_id_file={tmp_path / 'rid'}",
                         f"vault.secret_id_file={tmp_path / 'sid'}", f"vault.token_file={tmp_path / 'tok'}",
                         "vault.enabled=true"], environ={})


def entry():
    e = dict(PEM)
    e.update(FACTS)
    e["source_host"] = "gw01.example"
    return e


def test_push_writes_then_is_idempotent(cfg, fake):
    c = vault.login(cfg)
    msg = vault.push(cfg, "gw01.example", entry(), c)
    assert "wrote version 1" in msg
    assert fake.store["mu2e/data/daq/tls/gw01.example"]["privkey"] == PEM["privkey"]
    assert fake.metadata["mu2e/metadata/daq/tls/gw01.example"]["custom_metadata"]["managed_by"] == "mu2e-certbot"
    msg = vault.push(cfg, "gw01.example", entry(), c)
    assert "unchanged" in msg
    assert fake.versions["mu2e/data/daq/tls/gw01.example"] == 1


def test_push_new_cert_makes_new_version(cfg, fake):
    c = vault.login(cfg)
    vault.push(cfg, "gw01.example", entry(), c)
    e = entry()
    e["fullchain"] = e["fullchain"].replace("CERT", "CERT2")
    assert "wrote version 2" in vault.push(cfg, "gw01.example", e, c)


def test_dry_run_writes_nothing(cfg, fake):
    c = vault.login(cfg)
    assert "would write" in vault.push(cfg, "gw01.example", entry(), c, dry_run=True)
    assert fake.store == {}


def test_messages_never_contain_key_material(cfg, fake):
    c = vault.login(cfg)
    for dry in (True, False, False):
        assert "SECRETKEYMATERIAL" not in vault.push(cfg, "gw01.example", entry(), c, dry_run=dry)


def test_token_auth(cfg, fake):
    cfg2 = load(None, [f"vault.addr={fake.addr}", "vault.auth=token",
                       f"vault.token_file={cfg.get('vault.token_file')}"], environ={})
    c = vault.login(cfg2)
    assert c.token == "tok"
    assert "wrote" in vault.push(cfg2, "gw01.example", entry(), c)


def test_bad_approle_credentials(cfg, fake, tmp_path):
    (tmp_path / "sid").write_text("wrong")
    with pytest.raises(vault.VaultError, match="HTTP 400 invalid role"):
        vault.login(cfg)


def test_secret_file_must_be_private(cfg, tmp_path):
    os.chmod(tmp_path / "sid", 0o644)
    with pytest.raises(vault.VaultError, match="readable by others"):
        vault.login(cfg)


def test_unreachable_server(tmp_path, cfg):
    cfg2 = load(None, ["vault.addr=http://127.0.0.1:9", "vault.auth=token", "vault.timeout=2",
                       f"vault.token_file={cfg.get('vault.token_file')}"], environ={})
    c = vault.login(cfg2)
    with pytest.raises(vault.VaultError):
        vault.push(cfg2, "gw01.example", entry(), c)


def test_missing_ca_file():
    with pytest.raises(vault.VaultError, match="CA file not found"):
        vault.Client("https://x.example:8200", "/nonexistent/ca.pem", 3)


def test_cert_facts_parses_openssl_output(tmp_path):
    outputs = {"-subject": "subject=CN = gw01.example", "-issuer": "issuer=O = DigiCert",
               "-serial": "serial=0ABC", "-enddate": "notAfter=Jun 30 23:59:59 2027 GMT"}

    def run(cmd, **kw):
        return SimpleNamespace(returncode=0, stdout=outputs[cmd[-1]] + "\n", stderr="")

    facts = vault.cert_facts(tmp_path / "cert.pem", run=run)
    assert facts == {"subject": "CN = gw01.example", "issuer": "O = DigiCert",
                     "serial": "0ABC", "not_after": "Jun 30 23:59:59 2027 GMT"}


def test_build_entry(le):
    e = vault.build_entry(le / "live" / "gw01.example", "http://acme", FACTS)
    assert e["privkey"] == PEM["privkey"] and e["fullchain"] == PEM["fullchain"]
    assert e["acme_server"] == "http://acme" and e["pushed_by"] == "mu2e-certbot"
