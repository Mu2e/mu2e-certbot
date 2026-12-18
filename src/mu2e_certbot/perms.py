"""Group read access to certbot's live/ and archive/ trees.

Layout (certbot):  <le>/live/<name>/{cert,chain,fullchain,privkey}.pem -> symlinks
                   <le>/archive/<name>/{cert,chain,fullchain,privkey}N.pem  regular files

Applied (owner stays root, only group and mode change):
  <le>/live, <le>/archive, <le>/live/<name>, <le>/archive/<name>   root:<group> dir_mode
  every regular *.pem in <le>/archive/<name>                        root:<group> file_mode

Never touched: accounts/ (ACME account key), renewal/, renewal-hooks/, keys/, csr/.
Symlinks are never followed or changed; anything that is not the expected type
(a symlink where a directory or file should be) is reported and skipped.
"""

import grp
import os
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional


@dataclass
class Finding:
    path: Path
    kind: str           # "dir" | "file"
    want_gid: int
    want_mode: int
    have_gid: Optional[int] = None
    have_mode: Optional[int] = None
    problem: str = ""   # non-empty: cannot be fixed by chgrp/chmod

    @property
    def ok(self) -> bool:
        return not self.problem and self.have_gid == self.want_gid and self.have_mode == self.want_mode

    def describe(self) -> str:
        if self.problem:
            return f"SKIP  {self.path}: {self.problem}"
        if self.ok:
            return f"ok    {self.path}  {_fmt(self.have_gid, self.have_mode)}"
        return (f"FIX   {self.path}  {_fmt(self.have_gid, self.have_mode)}"
                f" -> {_fmt(self.want_gid, self.want_mode)}")


@dataclass
class Report:
    findings: List[Finding] = field(default_factory=list)
    changed: List[Path] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)

    @property
    def clean(self) -> bool:
        return not self.errors and all(f.ok for f in self.findings)


def _fmt(gid: Optional[int], mode: Optional[int]) -> str:
    if gid is None or mode is None:
        return "?"
    try:
        name = grp.getgrgid(gid).gr_name
    except KeyError:
        name = str(gid)
    return f"{name} {mode:04o}"


def resolve_group(group: str) -> int:
    try:
        return grp.getgrnam(group).gr_gid
    except KeyError:
        if group.isdigit():
            return int(group)
        raise ValueError(f"group {group!r} does not exist on this host") from None


def lineage_names(le_dir: Path) -> List[str]:
    live = le_dir / "live"
    if not live.is_dir():
        return []
    return sorted(p.name for p in live.iterdir() if p.is_dir() and not p.is_symlink())


def lineage_name(le_dir: Path, lineage: str) -> str:
    """Accept a lineage name or a path (certbot's RENEWED_LINEAGE is <le>/live/<name>)."""
    p = Path(lineage)
    if len(p.parts) == 1:
        name = lineage
    else:
        if p.resolve().parent != (le_dir / "live").resolve():
            raise ValueError(f"{lineage} is not a certificate directory under {le_dir / 'live'}")
        name = p.name
    if not name or name in (".", "..") or "/" in name:
        raise ValueError(f"bad certificate name {lineage!r}")
    if not (le_dir / "live" / name).is_dir():
        raise ValueError(f"no certificate {name!r} under {le_dir / 'live'}")
    return name


def _inspect(path: Path, kind: str, gid: int, mode: int) -> Finding:
    f = Finding(path, kind, gid, mode)
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        f.problem = "missing"
        return f
    if stat.S_ISLNK(st.st_mode):
        f.problem = "is a symlink (not followed)"
        return f
    if kind == "dir" and not stat.S_ISDIR(st.st_mode):
        f.problem = "expected a directory"
        return f
    if kind == "file" and not stat.S_ISREG(st.st_mode):
        f.problem = "expected a regular file"
        return f
    f.have_gid = st.st_gid
    f.have_mode = stat.S_IMODE(st.st_mode)
    return f


def plan(le_dir: Path, names: List[str], gid: int, dir_mode: int, file_mode: int) -> List[Finding]:
    out = [_inspect(le_dir / "live", "dir", gid, dir_mode),
           _inspect(le_dir / "archive", "dir", gid, dir_mode)]
    for name in names:
        live = le_dir / "live" / name
        arch = le_dir / "archive" / name
        out.append(_inspect(live, "dir", gid, dir_mode))
        out.append(_inspect(arch, "dir", gid, dir_mode))
        if arch.is_dir() and not arch.is_symlink():
            for p in sorted(arch.iterdir()):
                if p.name.endswith(".pem"):
                    out.append(_inspect(p, "file", gid, file_mode))
    return out


def apply(le_dir: Path, names: List[str], group: str, dir_mode: int, file_mode: int,
          check_only: bool = False) -> Report:
    gid = resolve_group(group)
    rep = Report(findings=plan(le_dir, names, gid, dir_mode, file_mode))
    if check_only:
        return rep
    for f in rep.findings:
        if f.ok or f.problem:
            continue
        try:
            # follow_symlinks=False: _inspect already rejected symlinks; this closes the race
            if f.have_gid != f.want_gid:
                os.chown(f.path, -1, f.want_gid, follow_symlinks=False)
            if f.have_mode != f.want_mode:
                os.chmod(f.path, f.want_mode)
            rep.changed.append(f.path)
        except OSError as e:
            rep.errors.append(f"{f.path}: {e.strerror}")
    # re-read so the report shows the state on disk
    rep.findings = plan(le_dir, names, gid, dir_mode, file_mode)
    return rep
