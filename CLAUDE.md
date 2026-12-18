# CLAUDE.md — mu2e-certbot

## 1. Project overview

TLS certificates for the Mu2e DAQ gateways (mu2egateway01/02) from the Fermilab ACME proxy
(`http://acme-proxy.fnal.gov`, DigiCert), plus the certbot deploy hook that runs after each
renewal. The hook gives group `mu2e` read access to the certificate and key, optionally copies
them into OpenBao (`mu2e/daq/tls/<fqdn>` on mu2e-mgr-01:8200), and try-restarts stunnel.
This is production infrastructure: correctness matters more than convenience.

## 2. Setup and running

```sh
./bootstrap.sh                                             # venv + pytest
tools/mu2e-certbot-deploy --dry-run mu2egateway01.fnal.gov mu2egateway02.fnal.gov
tools/mu2e-certbot-deploy --apply-perms <hosts>            # real install (root over ssh)
ssh root@<gw> mu2e-certbot status | test-renew --with-hooks | perms --check -v
```

## 3. Architecture

- `src/mu2e_certbot/config.py`: layered config (CLI > env > .env > YAML > defaults). Unknown keys are errors.
- `perms.py`: chgrp/chmod of `live/`, `archive/` and per-cert dirs/files only; never follows symlinks.
- `vault.py`: stdlib urllib KV v2 client, AppRole/token login, idempotent push (sha256 compare), no PEM in logs.
- `services.py`: `systemctl try-restart` on unit globs.
- `cli.py`: subcommands `status perms vault-push restart deploy-hook test-renew config`.
- `tools/mu2e-certbot-deploy`: bash; one ssh per host; payload tarball on stdin; config never overwritten.
- On the hosts: `/usr/bin/python3 -I` with system PyYAML, no venv. Single-threaded, no daemon.

## 4. Configuration schema

See `config/mu2e-certbot.yaml` (commented) and `man/man5/mu2e-certbot.yaml.5`.

## 5. Testing

`pytest -q` (38 tests, no network or root needed; vault tests use a local fake KV v2 server).

Gotchas:
- A bare `certbot renew --dry-run` goes to Let's Encrypt staging. Always pass `--server` (`test-renew` does).
- Port 80 is opened by the firewalld **policy** `FNAL`, not a zone.
- Claude may not change firewall rules on these hosts; the user does that.
