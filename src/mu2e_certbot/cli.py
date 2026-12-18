"""mu2e-certbot command line.  See man/man1/mu2e-certbot.1."""

import argparse
import os
import subprocess
import sys
from pathlib import Path
from typing import List, Optional

from . import __version__, perms, services, vault
from .config import Config, ConfigError, load

HOOK_NAME = "50-mu2e-certbot"
DRY_RUN_ENV = "MU2E_CERTBOT_DEPLOY_DRY_RUN"


def say(msg: str) -> None:
    print(f"mu2e-certbot: {msg}", flush=True)


def _modes(cfg: Config):
    return int(cfg.get("permissions.dir_mode"), 8), int(cfg.get("permissions.file_mode"), 8)


def _names(cfg: Config, lineage: Optional[str]) -> List[str]:
    le = Path(cfg.get("letsencrypt_dir"))
    if lineage:
        return [perms.lineage_name(le, lineage)]
    names = perms.lineage_names(le)
    if not names:
        raise ValueError(f"no certificates under {le / 'live'}")
    return names


# ---------------------------------------------------------------- steps
def step_perms(cfg: Config, names: List[str], check_only: bool, verbose: bool) -> bool:
    d, f = _modes(cfg)
    rep = perms.apply(Path(cfg.get("letsencrypt_dir")), names, cfg.get("permissions.group"), d, f,
                      check_only=check_only)
    for fnd in rep.findings:
        if verbose or not fnd.ok:
            say(fnd.describe())
    for err in rep.errors:
        say(f"ERROR {err}")
    if check_only:
        bad = sum(1 for x in rep.findings if not x.ok)
        say(f"permissions: {'ok' if rep.clean else f'{bad} path(s) need fixing'} "
            f"(group {cfg.get('permissions.group')})")
    else:
        say(f"permissions: {len(rep.changed)} path(s) changed"
            f"{'' if rep.clean else ', problems remain'} (group {cfg.get('permissions.group')})")
    return rep.clean


def step_vault(cfg: Config, names: List[str], dry_run: bool) -> bool:
    le = Path(cfg.get("letsencrypt_dir"))
    try:
        client = vault.login(cfg)
    except vault.VaultError as e:
        say(f"vault: login failed: {e}")
        return False
    ok = True
    try:
        for name in names:
            live = le / "live" / name
            try:
                entry = vault.build_entry(live, cfg.get("acme_server"), vault.cert_facts(live / "cert.pem"))
                say("vault: " + vault.push(cfg, name, entry, client, dry_run=dry_run))
            except (vault.VaultError, OSError) as e:
                say(f"vault: {name}: {e}")
                ok = False
    finally:
        if cfg.get("vault.auth") == "approle":
            client.revoke_self()
    return ok


def step_restart(cfg: Config, dry_run: bool) -> bool:
    results = services.try_restart(list(cfg.get("services.restart")), dry_run=dry_run)
    if not results:
        say("services: no matching units")
    for unit, ok, msg in results:
        say(f"services: {unit}: {msg if ok else 'FAILED: ' + msg}")
    return all(ok for _, ok, _ in results)


# ---------------------------------------------------------------- commands
def cmd_config(cfg: Config, args: argparse.Namespace) -> int:
    print(f"# config file: {cfg.path or '(none: built-in defaults)'}")
    for key, value, source in cfg.items():
        print(f"{key} = {value!r}    # {source}")
    return 0


def cmd_perms(cfg: Config, args: argparse.Namespace) -> int:
    names = _names(cfg, args.lineage)
    return 0 if step_perms(cfg, names, check_only=args.check, verbose=args.verbose) else 1


def cmd_vault_push(cfg: Config, args: argparse.Namespace) -> int:
    names = _names(cfg, args.lineage)
    return 0 if step_vault(cfg, names, dry_run=args.dry_run) else 1


def cmd_restart(cfg: Config, args: argparse.Namespace) -> int:
    return 0 if step_restart(cfg, dry_run=args.dry_run) else 1


def cmd_deploy_hook(cfg: Config, args: argparse.Namespace) -> int:
    lineage = args.lineage or os.environ.get("RENEWED_LINEAGE")
    if not lineage:
        say("deploy-hook: RENEWED_LINEAGE is not set (certbot sets it); pass --lineage to run by hand")
        return 2
    dry_run = args.dry_run or os.environ.get(DRY_RUN_ENV, "") not in ("", "0")
    names = [perms.lineage_name(Path(cfg.get("letsencrypt_dir")), lineage)]
    say(f"deploy-hook: {names[0]}{' (dry run: no changes)' if dry_run else ''}")
    ok = True
    if cfg.get("permissions.enabled"):
        ok &= step_perms(cfg, names, check_only=dry_run, verbose=False)
    else:
        say("permissions: disabled")
    if cfg.get("vault.enabled"):
        ok &= step_vault(cfg, names, dry_run=dry_run)
    else:
        say("vault: disabled")
    ok &= step_restart(cfg, dry_run=dry_run)
    return 0 if ok else 1


def cmd_status(cfg: Config, args: argparse.Namespace) -> int:
    le = Path(cfg.get("letsencrypt_dir"))
    ok = True
    names = perms.lineage_names(le)
    if not names:
        say(f"certificates: none under {le / 'live'}")
        return 1
    for name in names:
        try:
            na = vault.cert_facts(le / "live" / name / "cert.pem")["not_after"]
        except (vault.VaultError, OSError) as e:
            na, ok = f"unreadable ({e})", False
        say(f"certificate {name}: expires {na}")
    hook = le / "renewal-hooks" / "deploy" / HOOK_NAME
    if hook.is_file() and os.access(hook, os.X_OK):
        say(f"deploy hook: installed ({hook})")
    else:
        say(f"deploy hook: NOT installed ({hook})")
        ok = False
    r = subprocess.run(["systemctl", "is-active", "certbot-renew.timer"], capture_output=True, text=True)
    timer = r.stdout.strip() or r.stderr.strip()
    say(f"certbot-renew.timer: {timer}")
    ok &= timer == "active"
    if cfg.get("permissions.enabled"):
        ok &= step_perms(cfg, names, check_only=True, verbose=False)
    say(f"vault copy: {'enabled' if cfg.get('vault.enabled') else 'disabled'}")
    return 0 if ok else 1


def cmd_test_renew(cfg: Config, args: argparse.Namespace) -> int:
    cmd = ["certbot", "renew", "--dry-run", "--server", cfg.get("acme_server"),
           "--no-random-sleep-on-renew", "--non-interactive"]
    if args.cert_name:
        cmd += ["--cert-name", args.cert_name]
    env = dict(os.environ)
    if args.with_hooks:
        cmd.append("--run-deploy-hooks")
        env[DRY_RUN_ENV] = "1"      # the hook reports, but changes nothing and restarts nothing
    say("running: " + " ".join(cmd))
    return subprocess.run(cmd, env=env).returncode


# ---------------------------------------------------------------- main
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="mu2e-certbot",
                                description="certbot deploy hooks and checks for the Mu2e DAQ gateways")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    p.add_argument("-c", "--config", help="YAML config file (default: $MU2E_CERTBOT_CONFIG, "
                                          "/etc/mu2e-certbot/mu2e-certbot.yaml)")
    p.add_argument("--set", action="append", default=[], metavar="KEY=VALUE",
                   help="override a config key, e.g. --set permissions.group=mu2e (repeatable)")
    p.add_argument("--letsencrypt-dir", help="certbot config dir (letsencrypt_dir)")
    p.add_argument("--group", help="group given read access (permissions.group)")
    sub = p.add_subparsers(dest="command", required=True)

    sub.add_parser("config", help="print the resolved configuration and its sources")
    sub.add_parser("status", help="certificates, expiry, hook, timer, permissions")

    s = sub.add_parser("perms", help="apply (or --check) group read access")
    s.add_argument("--lineage", help="one certificate (name or live/ path); default: all")
    s.add_argument("--check", action="store_true", help="report only; exit 1 if anything needs fixing")
    s.add_argument("-v", "--verbose", action="store_true", help="also list paths that are already right")

    s = sub.add_parser("vault-push", help="copy certificates into OpenBao")
    s.add_argument("--lineage", help="one certificate (name or live/ path); default: all")
    s.add_argument("--dry-run", action="store_true", help="log in and compare, but write nothing")

    s = sub.add_parser("restart", help="try-restart the services that use the certificates")
    s.add_argument("--dry-run", action="store_true", help="list the units only")

    s = sub.add_parser("deploy-hook", help="what certbot runs after a renewal (perms, vault, restart)")
    s.add_argument("--lineage", help="default: $RENEWED_LINEAGE")
    s.add_argument("--dry-run", action="store_true", help=f"change nothing (also: {DRY_RUN_ENV}=1)")

    s = sub.add_parser("test-renew", help="certbot renew --dry-run against the ACME proxy")
    s.add_argument("--cert-name", help="one certificate; default: all")
    s.add_argument("--with-hooks", action="store_true",
                   help="also run the deploy hook, in dry-run mode")
    return p


COMMANDS = {
    "config": cmd_config, "status": cmd_status, "perms": cmd_perms, "vault-push": cmd_vault_push,
    "restart": cmd_restart, "deploy-hook": cmd_deploy_hook, "test-renew": cmd_test_renew,
}


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    overrides = list(args.set)
    if args.letsencrypt_dir:
        overrides.append(f"letsencrypt_dir={args.letsencrypt_dir}")
    if args.group:
        overrides.append(f"permissions.group={args.group}")
    try:
        cfg = load(args.config, overrides)
        return COMMANDS[args.command](cfg, args)
    except (ConfigError, ValueError) as e:
        say(f"error: {e}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
