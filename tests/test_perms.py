import os
import stat

import pytest

from mu2e_certbot import perms
from conftest import make_lineage


def mode(p):
    return stat.S_IMODE(os.lstat(p).st_mode)


def test_apply_sets_group_and_modes(le, mygroup):
    rep = perms.apply(le, ["gw01.example"], mygroup, 0o750, 0o640)
    assert rep.clean, [f.describe() for f in rep.findings]
    for d in (le / "live", le / "archive", le / "live" / "gw01.example", le / "archive" / "gw01.example"):
        assert mode(d) == 0o750
    for f in (le / "archive" / "gw01.example").iterdir():
        assert mode(f) == 0o640
    # untouched
    assert mode(le / "accounts") == 0o700
    # symlinks in live/ still symlinks, still resolve
    assert (le / "live" / "gw01.example" / "privkey.pem").is_symlink()
    assert "PRIVATE KEY" in (le / "live" / "gw01.example" / "privkey.pem").read_text()


def test_fixes_world_writable(le, mygroup):
    os.chmod(le / "live" / "gw01.example", 0o777)
    os.chmod(le / "archive" / "gw01.example" / "fullchain1.pem", 0o666)
    perms.apply(le, ["gw01.example"], mygroup, 0o750, 0o640)
    assert mode(le / "live" / "gw01.example") == 0o750
    assert mode(le / "archive" / "gw01.example" / "fullchain1.pem") == 0o640


def test_check_only_changes_nothing(le, mygroup):
    before = mode(le / "archive" / "gw01.example" / "privkey1.pem")
    rep = perms.apply(le, ["gw01.example"], mygroup, 0o750, 0o640, check_only=True)
    assert not rep.clean
    assert rep.changed == []
    assert mode(le / "archive" / "gw01.example" / "privkey1.pem") == before


def test_idempotent(le, mygroup):
    perms.apply(le, ["gw01.example"], mygroup, 0o750, 0o640)
    rep = perms.apply(le, ["gw01.example"], mygroup, 0o750, 0o640)
    assert rep.clean and rep.changed == []


def test_new_archive_version_is_covered(le, mygroup):
    perms.apply(le, ["gw01.example"], mygroup, 0o750, 0o640)
    make_lineage(le, "gw01.example", n=2)          # a renewal: cert2.pem ... , dirs reset by fixture
    rep = perms.apply(le, ["gw01.example"], mygroup, 0o750, 0o640)
    assert rep.clean
    assert mode(le / "archive" / "gw01.example" / "privkey2.pem") == 0o640


def test_symlink_in_place_of_dir_is_skipped_not_followed(tmp_path, mygroup):
    le = tmp_path / "le"
    make_lineage(le, "real")
    victim = tmp_path / "victim"
    victim.mkdir()
    os.chmod(victim, 0o700)
    (le / "archive" / "evil").symlink_to(victim)
    (le / "live" / "evil").mkdir()
    rep = perms.apply(le, ["evil"], mygroup, 0o750, 0o640)
    assert mode(victim) == 0o700
    assert any(f.problem and "symlink" in f.problem for f in rep.findings)
    assert not rep.clean


def test_lineage_name(le):
    assert perms.lineage_name(le, "gw01.example") == "gw01.example"
    assert perms.lineage_name(le, str(le / "live" / "gw01.example")) == "gw01.example"
    with pytest.raises(ValueError):
        perms.lineage_name(le, str(le / "archive" / "gw01.example"))
    with pytest.raises(ValueError):
        perms.lineage_name(le, "missing.example")
    with pytest.raises(ValueError):
        perms.lineage_name(le, "..")


def test_lineage_names(le):
    assert perms.lineage_names(le) == ["gw01.example"]


def test_unknown_group(le):
    with pytest.raises(ValueError, match="does not exist"):
        perms.apply(le, ["gw01.example"], "no-such-group-mu2e-certbot", 0o750, 0o640)
