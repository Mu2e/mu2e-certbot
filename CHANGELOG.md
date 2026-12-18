# Changelog

## 0.1.0 — 2026-12-18

First release.

- `mu2e-certbot` commands: `status`, `perms`, `vault-push`, `restart`, `deploy-hook`, `test-renew`, `config`.
- Deploy hook: group read access (default `mu2e`, 0750/0640), optional idempotent OpenBao copy
  (`mu2e/daq/tls/<fqdn>`, AppRole or token), `systemctl try-restart` of stunnel units.
- `test-renew` forces `--server http://acme-proxy.fnal.gov`. Without it, certbot's dry run goes to Let's Encrypt staging.
- `tools/mu2e-certbot-deploy`: install on gateways over ssh, with `--dry-run`, `--apply-perms`, `--replace-config`.
- Per-gateway Vault policy template, man pages (1, 5), runbook, design notes, 38 tests.
