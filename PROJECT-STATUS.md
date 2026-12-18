# Project status

Updated 2026-12-18. Version 0.1.0.

## Phases

| Phase | Item | State |
|---|---|---|
| 1 | certbot 3.1.0 (EPEL) on mu2egateway01 / 02 | done 2026-12-14 |
| 1 | Certificates issued through acme-proxy, one per host (DigiCert, to 2027-06-30) | done 2026-12-14 |
| 1 | Copies in OpenBao `mu2e/daq/tls/<fqdn>` (v1, written by hand, SHA-256 verified) | done 2026-12-14 |
| 2 | Port 80 open to FNAL through firewalld policy `FNAL` | done 2026-12-14 (user) |
| 2 | Renewal dry run through the proxy, both hosts | passed 2026-12-15 |
| 2 | `certbot-renew.timer` started, both hosts | done 2026-12-15 |
| 3 | mu2e-certbot package: hook, perms, vault push, restart, status, test-renew | done 2026-12-18 |
| 3 | Deploy tool, man pages, config, docs | done 2026-12-18 |
| 3 | Read-only trial of 0.1.0 on both gateways (status, perms --check, deploy-hook --dry-run) | passed 2026-12-18 |
| 4 | Deploy 0.1.0 + `--apply-perms` on both gateways (also fixes 01's 0777/0666) | **open**, waiting for go-ahead |
| 4 | Vault AppRole per gateway, then `vault.enabled: true` | **open**, needs an admin on mu2e-vault |
| 4 | First real renewal with hooks (`--force-renewal` or natural, around late May 2027) | **open** |
| 4 | Puppet: keep certbot, the hook and the port-80 policy in the host profile | **open**, outside this repo |

## Test matrix

| Test | macOS / Py 3.12 (dev) | EL9 gateway / Py 3.9.25, PyYAML 5.4.1 | Windows 11 |
|---|---|---|---|
| pytest (38 tests: config, perms, vault against a fake KV v2, CLI, services) | pass | not run: no pytest on the gateways | not run; perms tests need POSIX groups |
| `status`, `perms --check -v`, `deploy-hook --dry-run` on the real `/etc/letsencrypt` | n/a | pass, both hosts | n/a |
| `mu2e-certbot-deploy --dry-run` | n/a (runs from here) | pass, both hosts | WSL only |
| `certbot renew --dry-run --server acme-proxy` | n/a | pass, both hosts (2026-12-15) | n/a |
| man pages `mandoc -T lint` | clean | | |
| CMake configure, build, CTest, install | pass | not run | not run |

## Compatibility

| Component | Supported | Notes |
|---|---|---|
| Gateway OS | AlmaLinux 9.x | tested 9.9 |
| Python (runtime) | >= 3.9 | system `/usr/bin/python3 -I`, stdlib + PyYAML |
| certbot | 3.x (EPEL) | dry-run `--server` behaviour checked in 3.1.0 source |
| OpenBao | 2.6 (KV v2) | mu2e-vault on mu2e-mgr-01 |
| stunnel | 5.71 (`stunnel@.service`) | restart, not reload |
| Dev / test hosts | Linux, macOS, Windows 11 | Windows: perms tests skipped, deploy via WSL |
