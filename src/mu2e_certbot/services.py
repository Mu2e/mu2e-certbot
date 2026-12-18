"""Restart the systemd units that hold the certificate in memory."""

import subprocess
from typing import Any, Callable, List, Tuple


def try_restart(patterns: List[str], run: Callable[..., Any] = subprocess.run,
                dry_run: bool = False) -> List[Tuple[str, bool, str]]:
    """`systemctl try-restart` every loaded unit matching the patterns.

    try-restart leaves units that are not running alone. Returns
    (unit, ok, message) per unit; patterns that match nothing return nothing.
    """
    if not patterns:
        return []
    r = run(["systemctl", "list-units", "--all", "--plain", "--no-legend", "--type=service", *patterns],
            capture_output=True, text=True, check=False)
    units = []
    for line in r.stdout.splitlines():
        fields = line.split()
        if fields and fields[0].endswith(".service") and fields[0] not in units:
            units.append(fields[0])
    out = []
    for unit in units:
        if dry_run:
            out.append((unit, True, "would try-restart"))
            continue
        rr = run(["systemctl", "try-restart", unit], capture_output=True, text=True, check=False)
        out.append((unit, rr.returncode == 0, (rr.stderr or "try-restart done").strip()))
    return out
