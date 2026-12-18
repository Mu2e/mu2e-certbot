"""Layered configuration: command line > environment > .env > YAML file > defaults.

Every leaf of DEFAULTS has exactly one environment variable,
MU2E_CERTBOT_<PATH>, where <PATH> is the dotted key upper-cased with "." -> "_"
(permissions.group -> MU2E_CERTBOT_PERMISSIONS_GROUP). Values from the
environment, .env and --set are strings and are converted to the type of the
default (bool, int, list = comma separated).
"""

import copy
import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml

ENV_PREFIX = "MU2E_CERTBOT_"
CONFIG_ENV = "MU2E_CERTBOT_CONFIG"
SEARCH_PATH = (
    Path("/etc/mu2e-certbot/mu2e-certbot.yaml"),
    Path(__file__).resolve().parents[2] / "config" / "mu2e-certbot.yaml",
)

DEFAULTS: Dict[str, Any] = {
    "letsencrypt_dir": "/etc/letsencrypt",
    "acme_server": "http://acme-proxy.fnal.gov",
    "permissions": {
        "enabled": True,
        "group": "mu2e",
        "dir_mode": "0750",
        "file_mode": "0640",
    },
    "vault": {
        "enabled": False,
        "addr": "https://mu2e-mgr-01.fnal.gov:8200",
        "ca_cert": "/etc/mu2e-certbot/mu2evault-ca.pem",
        "kv_mount": "mu2e",
        "path_template": "daq/tls/{name}",
        "auth": "approle",
        "approle_mount": "approle",
        "role_id_file": "/etc/mu2e-certbot/vault-role-id",
        "secret_id_file": "/etc/mu2e-certbot/vault-secret-id",
        "token_file": "/etc/mu2e-certbot/vault-token",
        "timeout": 10,
    },
    "services": {
        "restart": ["stunnel@*.service", "stunnel.service"],
    },
}


class ConfigError(Exception):
    pass


def _leaves(tree: Dict[str, Any], prefix: str = "") -> List[Tuple[str, Any]]:
    out = []
    for k, v in tree.items():
        key = f"{prefix}{k}"
        if isinstance(v, dict):
            out.extend(_leaves(v, key + "."))
        else:
            out.append((key, v))
    return out


def env_name(key: str) -> str:
    return ENV_PREFIX + key.replace(".", "_").upper()


def _convert(key: str, raw: str, default: Any) -> Any:
    if isinstance(default, bool):
        low = raw.strip().lower()
        if low in ("1", "true", "yes", "on"):
            return True
        if low in ("0", "false", "no", "off"):
            return False
        raise ConfigError(f"{key}: expected a boolean, got {raw!r}")
    if isinstance(default, int):
        try:
            return int(raw)
        except ValueError:
            raise ConfigError(f"{key}: expected an integer, got {raw!r}") from None
    if isinstance(default, list):
        return [p.strip() for p in raw.split(",") if p.strip()]
    return raw


def _get(tree: Dict[str, Any], key: str) -> Any:
    node: Any = tree
    for part in key.split("."):
        node = node[part]
    return node


def _set(tree: Dict[str, Any], key: str, value: Any) -> None:
    parts = key.split(".")
    node = tree
    for part in parts[:-1]:
        node = node.setdefault(part, {})
    node[parts[-1]] = value


def read_dotenv(path: Path) -> Dict[str, str]:
    """Minimal .env parser: KEY=VALUE lines, '#' comments, optional quotes, optional 'export'."""
    out: Dict[str, str] = {}
    if not path.is_file():
        return out
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[len("export "):].lstrip()
        k, v = line.split("=", 1)
        v = v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
            v = v[1:-1]
        out[k.strip()] = v
    return out


def find_config_file(explicit: Optional[str], environ: Dict[str, str]) -> Optional[Path]:
    if explicit:
        p = Path(explicit)
        if not p.is_file():
            raise ConfigError(f"config file not found: {p}")
        return p
    if environ.get(CONFIG_ENV):
        p = Path(environ[CONFIG_ENV])
        if not p.is_file():
            raise ConfigError(f"{CONFIG_ENV} names a missing file: {p}")
        return p
    for p in SEARCH_PATH:
        if p.is_file():
            return p
    return None


class Config:
    """Resolved configuration plus the source of every value."""

    def __init__(self, values: Dict[str, Any], sources: Dict[str, str], path: Optional[Path]):
        self.values = values
        self.sources = sources
        self.path = path

    def get(self, key: str) -> Any:
        return _get(self.values, key)

    def items(self) -> List[Tuple[str, Any, str]]:
        return [(k, _get(self.values, k), self.sources[k]) for k, _ in _leaves(DEFAULTS)]


def load(config_file: Optional[str] = None,
         overrides: Optional[List[str]] = None,
         environ: Optional[Dict[str, str]] = None) -> Config:
    environ = dict(os.environ) if environ is None else environ
    values = copy.deepcopy(DEFAULTS)
    sources = {k: "default" for k, _ in _leaves(DEFAULTS)}
    known = dict(_leaves(DEFAULTS))

    path = find_config_file(config_file, environ)
    if path is not None:
        try:
            data = yaml.safe_load(path.read_text()) or {}
        except yaml.YAMLError as e:
            raise ConfigError(f"{path}: {e}") from None
        if not isinstance(data, dict):
            raise ConfigError(f"{path}: top level must be a mapping")
        for key, value in _leaves(data):
            if key not in known:
                raise ConfigError(f"{path}: unknown key {key!r}")
            default = known[key]
            if isinstance(default, bool) and not isinstance(value, bool):
                raise ConfigError(f"{path}: {key} must be true or false")
            if isinstance(default, list) and not isinstance(value, list):
                raise ConfigError(f"{path}: {key} must be a list")
            if key.endswith("_mode") and isinstance(value, int) and not isinstance(value, bool):
                # unquoted 0640 is a YAML 1.1 octal literal: PyYAML already gave 416
                value = "0" + format(value, "o")
            elif isinstance(default, str) and not isinstance(value, str):
                value = str(value)
            _set(values, key, value)
            sources[key] = str(path)
        # an empty mapping in YAML (e.g. "services:") leaves the defaults below it
        dotenv = read_dotenv(path.parent / ".env")
    else:
        dotenv = {}

    for layer_name, layer in ((".env", dotenv), ("environment", environ)):
        for key, default in known.items():
            name = env_name(key)
            if name in layer:
                _set(values, key, _convert(key, layer[name], default))
                sources[key] = f"{layer_name} ({name})"

    for item in overrides or []:
        if "=" not in item:
            raise ConfigError(f"--set expects key=value, got {item!r}")
        key, raw = item.split("=", 1)
        key = key.strip()
        if key not in known:
            raise ConfigError(f"--set: unknown key {key!r}")
        _set(values, key, _convert(key, raw, known[key]))
        sources[key] = "command line (--set)"

    for key in ("permissions.dir_mode", "permissions.file_mode"):
        try:
            mode = int(str(_get(values, key)), 8)
        except ValueError:
            raise ConfigError(f"{key}: not an octal mode: {_get(values, key)!r}") from None
        if mode & 0o002:
            raise ConfigError(f"{key}: refusing a world-writable mode ({oct(mode)})")
    if _get(values, "vault.auth") not in ("approle", "token"):
        raise ConfigError("vault.auth must be 'approle' or 'token'")
    return Config(values, sources, path)
