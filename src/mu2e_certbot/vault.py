"""Copy a certificate lineage into OpenBao/Vault KV v2 (stdlib only: urllib + ssl).

Entry layout, one entry per certificate at <kv_mount>/<path_template.format(name=...)>:
  cert, chain, fullchain, privkey   PEM text of the files in live/<name>/
  subject, issuer, serial, not_after
  source_host, source_path, acme_server, pushed_at, pushed_by
Custom metadata on the entry: managed_by=mu2e-certbot, source_host=<host>.

The push is idempotent: when the stored fullchain and privkey already match the
files, nothing is written (no new KV version). PEM contents are never logged.
"""

import hashlib
import json
import socket
import ssl
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable, Dict, Optional

PEMS = ("cert", "chain", "fullchain", "privkey")


class VaultError(Exception):
    pass


def cert_facts(cert_pem: Path, run: Callable[..., Any] = subprocess.run) -> Dict[str, str]:
    """subject, issuer, serial, not_after of a PEM certificate, via openssl(1)."""
    facts = {}
    for key, flag in (("subject", "-subject"), ("issuer", "-issuer"),
                      ("serial", "-serial"), ("not_after", "-enddate")):
        r = run(["openssl", "x509", "-in", str(cert_pem), "-noout", flag],
                capture_output=True, text=True, check=False)
        if r.returncode != 0:
            raise VaultError(f"openssl x509 {flag} failed on {cert_pem}: {r.stderr.strip()}")
        facts[key] = r.stdout.strip().split("=", 1)[1].strip()
    return facts


def build_entry(live_dir: Path, acme_server: str, facts: Dict[str, str]) -> Dict[str, str]:
    entry = {k: (live_dir / f"{k}.pem").read_text() for k in PEMS}
    entry.update(facts)
    entry.update({
        "source_host": socket.getfqdn(),
        "source_path": str(live_dir) + "/",
        "acme_server": acme_server,
        "pushed_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "pushed_by": "mu2e-certbot",
    })
    return entry


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


class Client:
    def __init__(self, addr: str, ca_cert: Optional[str], timeout: int,
                 opener: Optional[Callable[..., Any]] = None):
        self.addr = addr.rstrip("/")
        self.timeout = timeout
        self.token: Optional[str] = None
        if addr.startswith("https://"):
            cafile = ca_cert if ca_cert and Path(ca_cert).is_file() else None
            if ca_cert and cafile is None:
                raise VaultError(f"vault CA file not found: {ca_cert}")
            self._ctx: Optional[ssl.SSLContext] = ssl.create_default_context(cafile=cafile)
        else:
            self._ctx = None
        self._open = opener or urllib.request.urlopen

    def request(self, method: str, path: str, body: Optional[Dict[str, Any]] = None,
                allow_404: bool = False) -> Optional[Dict[str, Any]]:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(f"{self.addr}/v1/{path}", data=data, method=method)
        req.add_header("Content-Type", "application/json")
        if self.token:
            req.add_header("X-Vault-Token", self.token)
        try:
            kwargs: Dict[str, Any] = {"timeout": self.timeout}
            if self._ctx is not None:
                kwargs["context"] = self._ctx
            with self._open(req, **kwargs) as resp:
                raw = resp.read()
        except urllib.error.HTTPError as e:
            if allow_404 and e.code == 404:
                return None
            detail = ""
            try:
                detail = "; ".join(json.loads(e.read() or b"{}").get("errors", []))
            except ValueError:
                pass
            raise VaultError(f"{method} /v1/{path}: HTTP {e.code} {detail}".rstrip()) from None
        except (urllib.error.URLError, OSError) as e:
            reason = getattr(e, "reason", e)
            raise VaultError(f"{method} {self.addr}/v1/{path}: {reason}") from None
        return json.loads(raw) if raw else {}

    def login_approle(self, mount: str, role_id: str, secret_id: str) -> None:
        r = self.request("POST", f"auth/{mount}/login", {"role_id": role_id, "secret_id": secret_id})
        try:
            self.token = r["auth"]["client_token"]  # type: ignore[index]
        except (KeyError, TypeError):
            raise VaultError("AppRole login returned no token") from None

    def revoke_self(self) -> None:
        try:
            self.request("POST", "auth/token/revoke-self", {})
        except VaultError:
            pass


def _read_secret_file(path: str, what: str) -> str:
    p = Path(path)
    try:
        st = p.stat()
    except FileNotFoundError:
        raise VaultError(f"{what} file not found: {p}") from None
    if st.st_mode & 0o077:
        raise VaultError(f"{what} file {p} is readable by others (mode {st.st_mode & 0o777:04o}); chmod 600")
    value = p.read_text().strip()
    if not value:
        raise VaultError(f"{what} file {p} is empty")
    return value


def login(cfg: Any, opener: Optional[Callable[..., Any]] = None) -> Client:
    c = Client(cfg.get("vault.addr"), cfg.get("vault.ca_cert"), int(cfg.get("vault.timeout")), opener)
    if cfg.get("vault.auth") == "approle":
        c.login_approle(cfg.get("vault.approle_mount"),
                        _read_secret_file(cfg.get("vault.role_id_file"), "role_id"),
                        _read_secret_file(cfg.get("vault.secret_id_file"), "secret_id"))
    else:
        c.token = _read_secret_file(cfg.get("vault.token_file"), "token")
    return c


def push(cfg: Any, name: str, entry: Dict[str, str], client: Client, dry_run: bool = False) -> str:
    """Write the entry unless Vault already holds the same fullchain and privkey.

    Returns a one-line description of what happened (never contains PEM text).
    """
    mount = cfg.get("vault.kv_mount")
    rel = cfg.get("vault.path_template").format(name=name)
    where = f"{mount}/{rel}"
    current = client.request("GET", f"{mount}/data/{rel}", allow_404=True)
    if current is not None:
        data = ((current.get("data") or {}).get("data")) or {}
        version = ((current.get("data") or {}).get("metadata") or {}).get("version")
        if (data.get("fullchain") and data.get("privkey")
                and _digest(data["fullchain"]) == _digest(entry["fullchain"])
                and _digest(data["privkey"]) == _digest(entry["privkey"])):
            return f"{where}: unchanged (version {version} already holds this certificate)"
    if dry_run:
        return f"{where}: would write a new version (serial {entry.get('serial', '?')})"
    r = client.request("POST", f"{mount}/data/{rel}", {"data": entry}) or {}
    version = (r.get("data") or {}).get("version")
    client.request("POST", f"{mount}/metadata/{rel}", {"custom_metadata": {
        "managed_by": "mu2e-certbot", "source_host": entry.get("source_host", "")}})
    return f"{where}: wrote version {version} (serial {entry.get('serial', '?')})"
