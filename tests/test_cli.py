import os
import stat
from types import SimpleNamespace

import pytest

from mu2e_certbot import cli, services


@pytest.fixture
def cfgfile(tmp_path, le, mygroup):
    f = tmp_path / "c.yaml"
    f.write_text(f"letsencrypt_dir: {le}\npermissions:\n  group: {mygroup}\nservices:\n  restart: []\n")
    return f


def test_deploy_hook_needs_lineage(cfgfile, monkeypatch, capsys):
    monkeypatch.delenv("RENEWED_LINEAGE", raising=False)
    assert cli.main(["-c", str(cfgfile), "deploy-hook"]) == 2
    assert "RENEWED_LINEAGE" in capsys.readouterr().out


def test_deploy_hook_applies_perms(cfgfile, le, monkeypatch, capsys):
    monkeypatch.setenv("RENEWED_LINEAGE", str(le / "live" / "gw01.example"))
    monkeypatch.delenv(cli.DRY_RUN_ENV, raising=False)
    assert cli.main(["-c", str(cfgfile), "deploy-hook"]) == 0
    out = capsys.readouterr().out
    assert "vault: disabled" in out
    assert stat.S_IMODE(os.stat(le / "archive" / "gw01.example" / "privkey1.pem").st_mode) == 0o640


def test_deploy_hook_dry_run_env_changes_nothing(cfgfile, le, monkeypatch, capsys):
    monkeypatch.setenv("RENEWED_LINEAGE", str(le / "live" / "gw01.example"))
    monkeypatch.setenv(cli.DRY_RUN_ENV, "1")
    cli.main(["-c", str(cfgfile), "deploy-hook"])
    assert "dry run" in capsys.readouterr().out
    assert stat.S_IMODE(os.stat(le / "archive" / "gw01.example" / "privkey1.pem").st_mode) == 0o600


def test_deploy_hook_rejects_foreign_path(cfgfile, tmp_path, monkeypatch):
    monkeypatch.setenv("RENEWED_LINEAGE", str(tmp_path))
    assert cli.main(["-c", str(cfgfile), "deploy-hook"]) == 2


def test_perms_check_exit_codes(cfgfile):
    assert cli.main(["-c", str(cfgfile), "perms", "--check"]) == 1
    assert cli.main(["-c", str(cfgfile), "perms"]) == 0
    assert cli.main(["-c", str(cfgfile), "perms", "--check"]) == 0


def test_group_flag_overrides(cfgfile, capsys):
    assert cli.main(["-c", str(cfgfile), "--group", "no-such-group-xyz", "perms", "--check"]) == 2
    assert "does not exist" in capsys.readouterr().out


def test_config_command_shows_sources(cfgfile, capsys):
    assert cli.main(["-c", str(cfgfile), "--set", "vault.timeout=4", "config"]) == 0
    out = capsys.readouterr().out
    assert "vault.timeout = 4    # command line (--set)" in out
    assert str(cfgfile) in out


def test_test_renew_forces_proxy_server(cfgfile, monkeypatch):
    seen = {}

    def run(cmd, env=None, **kw):
        seen["cmd"], seen["env"] = cmd, env
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(cli.subprocess, "run", run)
    assert cli.main(["-c", str(cfgfile), "test-renew", "--with-hooks"]) == 0
    i = seen["cmd"].index("--server")
    assert seen["cmd"][i + 1] == "http://acme-proxy.fnal.gov"
    assert "--dry-run" in seen["cmd"] and "--run-deploy-hooks" in seen["cmd"]
    assert seen["env"][cli.DRY_RUN_ENV] == "1"


def test_try_restart_parses_units():
    calls = []

    def run(cmd, **kw):
        calls.append(cmd)
        if cmd[1] == "list-units":
            return SimpleNamespace(returncode=0, stderr="",
                                   stdout="stunnel@xdaq-proxy.service loaded active running TLS tunnel\n")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    res = services.try_restart(["stunnel@*.service"], run=run)
    assert res == [("stunnel@xdaq-proxy.service", True, "try-restart done")]
    assert calls[-1] == ["systemctl", "try-restart", "stunnel@xdaq-proxy.service"]
    assert services.try_restart(["x"], run=run, dry_run=True)[0][2] == "would try-restart"
    assert services.try_restart([], run=run) == []
