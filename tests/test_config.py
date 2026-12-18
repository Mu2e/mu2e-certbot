import pytest

from mu2e_certbot.config import ConfigError, env_name, load, read_dotenv


def write(p, text):
    p.write_text(text)
    return p


def test_defaults_without_file(tmp_path):
    cfg = load(str(write(tmp_path / "c.yaml", "{}\n")), environ={})
    assert cfg.get("permissions.group") == "mu2e"
    assert cfg.get("vault.enabled") is False
    assert cfg.get("acme_server") == "http://acme-proxy.fnal.gov"
    assert cfg.sources["permissions.group"] == "default"


def test_precedence_cli_over_env_over_dotenv_over_file(tmp_path):
    f = write(tmp_path / "c.yaml", "permissions:\n  group: from-file\nvault:\n  timeout: 3\n")
    write(tmp_path / ".env", "MU2E_CERTBOT_PERMISSIONS_GROUP=from-dotenv\nMU2E_CERTBOT_VAULT_TIMEOUT='7'\n")
    cfg = load(str(f), environ={})
    assert cfg.get("permissions.group") == "from-dotenv"
    assert cfg.get("vault.timeout") == 7
    cfg = load(str(f), environ={"MU2E_CERTBOT_PERMISSIONS_GROUP": "from-env"})
    assert cfg.get("permissions.group") == "from-env"
    assert cfg.sources["permissions.group"].startswith("environment")
    cfg = load(str(f), ["permissions.group=from-cli"], environ={"MU2E_CERTBOT_PERMISSIONS_GROUP": "x"})
    assert cfg.get("permissions.group") == "from-cli"
    assert cfg.sources["permissions.group"] == "command line (--set)"


def test_type_conversion(tmp_path):
    f = write(tmp_path / "c.yaml", "{}\n")
    cfg = load(str(f), ["vault.enabled=yes", "services.restart=a.service, b.service"], environ={})
    assert cfg.get("vault.enabled") is True
    assert cfg.get("services.restart") == ["a.service", "b.service"]
    with pytest.raises(ConfigError):
        load(str(f), ["vault.enabled=maybe"], environ={})
    with pytest.raises(ConfigError):
        load(str(f), ["vault.timeout=ten"], environ={})


def test_unquoted_octal_mode_in_yaml(tmp_path):
    # YAML 1.1: unquoted 0640 is an octal int (416); it must still mean 0640
    cfg = load(str(write(tmp_path / "c.yaml", "permissions:\n  file_mode: 0640\n")), environ={})
    assert int(cfg.get("permissions.file_mode"), 8) == 0o640


def test_rejects_world_writable_and_unknown(tmp_path):
    with pytest.raises(ConfigError, match="world-writable"):
        load(str(write(tmp_path / "a.yaml", "permissions:\n  file_mode: '0666'\n")), environ={})
    with pytest.raises(ConfigError, match="unknown key"):
        load(str(write(tmp_path / "b.yaml", "permissions:\n  grop: mu2e\n")), environ={})
    with pytest.raises(ConfigError, match="unknown key"):
        load(str(write(tmp_path / "c.yaml", "{}\n")), ["nope=1"], environ={})


def test_config_env_var_and_missing(tmp_path):
    f = write(tmp_path / "c.yaml", "permissions:\n  group: g1\n")
    assert load(None, environ={"MU2E_CERTBOT_CONFIG": str(f)}).get("permissions.group") == "g1"
    with pytest.raises(ConfigError):
        load(str(tmp_path / "missing.yaml"), environ={})


def test_dotenv_parser(tmp_path):
    f = write(tmp_path / ".env", "# c\nexport A=1\nB = \"two words\"\nbad line\n")
    assert read_dotenv(f) == {"A": "1", "B": "two words"}


def test_env_name():
    assert env_name("vault.role_id_file") == "MU2E_CERTBOT_VAULT_ROLE_ID_FILE"


def test_shipped_config_parses():
    from pathlib import Path
    shipped = Path(__file__).resolve().parents[1] / "config" / "mu2e-certbot.yaml"
    cfg = load(str(shipped), environ={})
    assert cfg.get("permissions.group") == "mu2e"
    assert cfg.get("vault.enabled") is False
