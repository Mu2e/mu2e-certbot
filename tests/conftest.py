import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

# The tool targets Linux. Permission and CLI tests need POSIX groups (grp) and symlinks.
collect_ignore = ["test_perms.py", "test_cli.py"] if os.name == "nt" else []

PEM = {
    "cert": "-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----\n",
    "chain": "-----BEGIN CERTIFICATE-----\nCHAIN\n-----END CERTIFICATE-----\n",
    "privkey": "-----BEGIN PRIVATE KEY-----\nSECRETKEYMATERIAL\n-----END PRIVATE KEY-----\n",
}
PEM["fullchain"] = PEM["cert"] + PEM["chain"]


def make_lineage(le: Path, name: str, n: int = 1) -> Path:
    """certbot-shaped tree: archive/<name>/<k>N.pem files, live/<name>/<k>.pem symlinks."""
    live, arch = le / "live" / name, le / "archive" / name
    for d in (le / "accounts", le / "renewal", live, arch):
        d.mkdir(parents=True, exist_ok=True)
    (le / "accounts" / "key.json").write_text("{}")
    os.chmod(le / "accounts", 0o700)
    for k, text in PEM.items():
        f = arch / f"{k}{n}.pem"
        f.write_text(text)
        os.chmod(f, 0o600 if k == "privkey" else 0o644)
        link = live / f"{k}.pem"
        if link.is_symlink():
            link.unlink()
        link.symlink_to(Path("../../archive") / name / f"{k}{n}.pem")
    for d in (le / "live", le / "archive"):
        os.chmod(d, 0o700)
    os.chmod(live, 0o755)
    os.chmod(arch, 0o700)
    return live


@pytest.fixture
def le(tmp_path):
    root = tmp_path / "letsencrypt"
    make_lineage(root, "gw01.example")
    return root


@pytest.fixture
def mygroup():
    """A group the test user can chgrp to: its primary group."""
    import grp
    return grp.getgrgid(os.getgid()).gr_name
