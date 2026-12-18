# Operations runbook

All commands run as root on the gateway unless marked **[admin machine]**.

## 1. State at a glance

```sh
mu2e-certbot status                       # expiry, hook, timer, permissions, vault on/off
certbot certificates                      # certbot's view
systemctl list-timers certbot-renew.timer
journalctl -u certbot-renew.service -n 50 # last renewal runs, including hook output
```

## 2. Firewall

The ACME proxy validates from **131.225.111.244**. Port 80 is allowed through the firewalld **policy** `FNAL`
(ingress zones `50_FNAL`, `50_Ash_River` = 131.225.0.0/16), together with http, https, http3 and ssh.
The zones themselves list no ports, so `firewall-cmd --zone=50_FNAL --list-ports` is empty.
Check the policy instead:

```sh
firewall-cmd --info-policy=FNAL
```

The zone and policy files are managed outside this package (Puppet). certbot only listens on port 80
for the few seconds of a validation.

## 3. Testing a renewal

```sh
mu2e-certbot test-renew                 # certbot renew --dry-run --server http://acme-proxy.fnal.gov
mu2e-certbot test-renew --with-hooks    # ... and the deploy hook in dry-run mode
```

**Don't use a bare `certbot renew --dry-run`.** It goes to Let's Encrypt staging and fails with
`Timeout during connect (likely firewall problem)` (DESIGN D10). A dry run through the proxy gets
a real certificate, which certbot throws away. It is logged in Certificate Transparency like any other.

To check that the validation reaches the host, capture on port 80 while the test runs:

```sh
timeout 120 tcpdump -nn -i any 'tcp dst port 80 and tcp[tcpflags] & tcp-syn != 0' &
mu2e-certbot test-renew
# expect one SYN from 131.225.111.244
```

## 4. Forcing a real renewal

```sh
certbot renew --force-renewal --cert-name $(hostname -f)
```

This issues `cert2.pem` and so on, runs the deploy hook (permissions, Vault, stunnel restart),
and drops existing stunnel connections.

## 5. Group access

```sh
mu2e-certbot perms --check -v     # report
mu2e-certbot perms                # apply
sudo -u <member of mu2e> head -c 30 /etc/letsencrypt/live/$(hostname -f)/privkey.pem   # verify
```

To change the group, set `permissions.group` in `/etc/mu2e-certbot/mu2e-certbot.yaml` and run
`mu2e-certbot perms`.

## 6. Vault (mu2e-vault on mu2e-mgr-01)

The current copies at `mu2e/daq/tls/<fqdn>` (version 1) were written by hand on 2026-12-14. To have
the hook keep them up to date, set up one AppRole per gateway. You need an admin token on the server.

```sh
# [admin machine or mu2e-mgr-01], once
bao auth enable approle                                   # if not enabled yet
for h in mu2egateway01 mu2egateway02; do
  sed "s/@FQDN@/$h.fnal.gov/g" vault/mu2e-certbot-policy.hcl | bao policy write mu2e-certbot-$h -
  bao write auth/approle/role/mu2e-certbot-$h token_policies=mu2e-certbot-$h \
      token_ttl=5m token_max_ttl=15m secret_id_num_uses=0 secret_id_ttl=0
done
# per gateway: deliver the credentials without putting them in argv or a shared file
bao read -field=role_id auth/approle/role/mu2e-certbot-mu2egateway01/role-id |
  ssh root@mu2egateway01.fnal.gov 'umask 077; cat > /etc/mu2e-certbot/vault-role-id'
bao write -f -field=secret_id auth/approle/role/mu2e-certbot-mu2egateway01/secret-id |
  ssh root@mu2egateway01.fnal.gov 'umask 077; cat > /etc/mu2e-certbot/vault-secret-id'
```

Then on the gateway:

```sh
mu2e-certbot --set vault.enabled=true vault-push --dry-run   # login + compare: expect "unchanged"
sed -i 's/^  enabled: false/  enabled: true/' /etc/mu2e-certbot/mu2e-certbot.yaml   # vault: block
mu2e-certbot status
```

The `sed` matches the first `enabled: false` in the file, which is the `vault:` block in the shipped
config. Check the file afterwards.

## 7. stunnel

`/etc/stunnel/xdaq-proxy.conf` uses `/etc/letsencrypt/live/<fqdn>/{fullchain,privkey}.pem` for some
services (on mu2egateway01: `https-shift` :8443 and `https-cfo` :8444). The rest use the older
`/etc/pki/tls/certs/stunnel.crt`. The hook restarts `stunnel@xdaq-proxy.service` after each renewal.
To check what a port serves:

```sh
openssl s_client -connect $(hostname -f):8443 -servername $(hostname -f) </dev/null 2>/dev/null |
  openssl x509 -noout -subject -issuer -enddate
```

## 8. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `Timeout during connect (likely firewall problem)` in a dry run | went to LE staging: use `mu2e-certbot test-renew` (§3) |
| `HTTP request failed: 500` from the proxy | port 80 unreachable from 131.225.111.244: policy `FNAL` (§2), or something else bound to :80 (`ss -ltnp 'sport = :80'`) |
| SAN certificate for both gateways fails for the other name | expected; one certificate per host (DESIGN D2) |
| `vault: login failed: ... readable by others` | `chmod 600 /etc/mu2e-certbot/vault-*` |
| `vault: login failed: HTTP 400 invalid role or secret ID` | secret_id expired or revoked: issue a new one (§6) |
| `services: ... FAILED` | `journalctl -u stunnel@xdaq-proxy -n 50`; usually a config error that also existed before the renewal |
| hook didn't run | `ls -l /etc/letsencrypt/renewal-hooks/deploy/`: must be executable; reinstall with `mu2e-certbot-deploy` |
