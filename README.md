# mu2e-certbot

TLS certificates for the Mu2e DAQ gateways (`mu2egateway01`, `mu2egateway02`) from the
Fermilab ACME proxy, and the certbot deploy hook that runs after every renewal.

After certbot renews a certificate, the hook does three things:
1. Gives group **`mu2e`** read access to the certificate and private key, so non-root services can use them.
2. Copies the certificate into OpenBao (mu2e-vault) at `mu2e/daq/tls/<fqdn>`. This step is optional and off by default.
3. Restarts the stunnel instances that serve the certificate.

| | |
|---|---|
| Certificate authority | DigiCert (G5 TLS RSA4096 SHA384 2021 CA1), through `http://acme-proxy.fnal.gov` |
| Challenge | HTTP-01, certbot `--standalone` on port 80 |
| Lifetime | about 6.5 months (first issue 2026-12-14, expires 2027-06-30) |
| Renewal | EPEL `certbot-renew.timer`, twice a day; renews when the certificate is close to expiry |
| Firewall | port 80 is open to 131.225.0.0/16 through the firewalld **policy** `FNAL` (not a zone) |

## Quick start

```sh
./bootstrap.sh                                   # dev venv + tests (macOS/Linux; bootstrap.ps1 on Windows)
tools/mu2e-certbot-deploy --dry-run mu2egateway01.fnal.gov mu2egateway02.fnal.gov
tools/mu2e-certbot-deploy --apply-perms mu2egateway01.fnal.gov mu2egateway02.fnal.gov
ssh root@mu2egateway01.fnal.gov mu2e-certbot status
ssh root@mu2egateway01.fnal.gov mu2e-certbot test-renew --with-hooks
```

To issue a certificate for a new host, run once on that host as root:

```sh
certbot certonly --server http://acme-proxy.fnal.gov --standalone --preferred-challenges http \
    -d $(hostname -f) --agree-tos --register-unsafely-without-email --non-interactive
```

> **Dry runs need `--server`.** A plain `certbot renew --dry-run` sends the request to Let's
> Encrypt *staging*, whatever the renewal file says. Staging validates from the internet, the site
> perimeter blocks it, and the run fails with "Timeout during connect". Use
> `mu2e-certbot test-renew`, which passes `--server http://acme-proxy.fnal.gov`.

## Where things are

| On a gateway | |
|---|---|
| `/etc/letsencrypt/live/<fqdn>/{cert,chain,fullchain,privkey}.pem` | the current certificate (symlinks into `archive/`) |
| `/etc/letsencrypt/renewal/<fqdn>.conf` | renewal settings (`server = http://acme-proxy.fnal.gov`) |
| `/etc/letsencrypt/renewal-hooks/deploy/50-mu2e-certbot` | the deploy hook |
| `/etc/mu2e-certbot/mu2e-certbot.yaml` | configuration ([man 5 mu2e-certbot.yaml](man/man5/mu2e-certbot.yaml.5)) |
| `/opt/mu2e-certbot/current`, `/usr/local/sbin/mu2e-certbot` | the installed tool |
| `/etc/stunnel/xdaq-proxy.conf` (`stunnel@xdaq-proxy.service`) | the stunnel instance that serves the certificate |

| In OpenBao (`https://mu2e-mgr-01.fnal.gov:8200`, KV v2 mount `mu2e`) | |
|---|---|
| `daq/tls/mu2egateway01.fnal.gov`, `daq/tls/mu2egateway02.fnal.gov` | fields `cert chain fullchain privkey subject issuer serial not_after source_host source_path acme_server` |

## Documentation

- [INSTALL.md](INSTALL.md): install, bootstrap, build, test and deploy
- [docs/OPERATIONS.md](docs/OPERATIONS.md): runbook (issuing, renewal, testing, Vault, stunnel, troubleshooting)
- [docs/DESIGN.md](docs/DESIGN.md): design decisions and why they were made
- [PROJECT-STATUS.md](PROJECT-STATUS.md): phases, test and compatibility matrices; rendered as [docs/TRACKER.html](docs/TRACKER.html) (claude.ai artifact: https://claude.ai/artifact/P4sNwcnCa2n55eC8NYtcLQ, private to the owner)
- Man pages: [mu2e-certbot(1)](man/man1/mu2e-certbot.1), [mu2e-certbot-deploy(1)](man/man1/mu2e-certbot-deploy.1), [mu2e-certbot.yaml(5)](man/man5/mu2e-certbot.yaml.5)

## Platforms

The tool runs on the EL9 gateways under the system `/usr/bin/python3` (3.9) with `python3-pyyaml`,
and needs no venv there. You can develop and test it on Linux, macOS or Windows 11. On Windows the
POSIX permission tests are skipped, and the deploy tool needs WSL. There are no C/C++ libraries or
Python bindings, because the work is calling certbot, systemd, chgrp/chmod and the Vault HTTP API;
see [docs/DESIGN.md](docs/DESIGN.md) D9.

## License

See [LICENSE](LICENSE) (Fermi Forward Discovery Group, LLC).
