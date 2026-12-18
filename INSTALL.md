# Install, bootstrap, build and run

## 1. Development checkout (any platform)

Requirements: Python >= 3.9, git. CMake >= 3.16 is optional.

```sh
git clone git@github.com:Mu2e/mu2e-certbot.git && cd mu2e-certbot
./bootstrap.sh              # creates ./venv, pip install -e .[dev], runs pytest
./bootstrap.sh --no-test    # venv only
. venv/bin/activate
pytest -q                   # 38 tests; no network, no root, no certbot needed
```

Windows 11 (PowerShell): `.\bootstrap.ps1`. The POSIX permission tests are skipped there.

Build and test with CMake. There is nothing to compile; CMake installs the files and runs the tests through CTest:

```sh
cmake -S . -B build
cmake --build build
ctest --test-dir build --output-on-failure
cmake --install build --prefix /usr/local     # package, wrapper, man pages, config template
```

## 2. Deploy to the gateways

Deployment runs from the checkout, as root over ssh with your Kerberos ticket:

```sh
kinit anorman@FNAL.GOV        # if needed
tools/mu2e-certbot-deploy --dry-run mu2egateway01.fnal.gov mu2egateway02.fnal.gov   # shows every action
tools/mu2e-certbot-deploy --apply-perms mu2egateway01.fnal.gov mu2egateway02.fnal.gov
```

- `--apply-perms` gives group `mu2e` read access now. Without it, the access arrives with the next renewal.
- An existing `/etc/mu2e-certbot/mu2e-certbot.yaml` is never overwritten unless you pass `--replace-config`.
- What gets installed where is in `man/man1/mu2e-certbot-deploy.1`.

Requirements on the host: `python3` >= 3.9 and `python3-pyyaml`. Both are in the EL9 base install. You also need certbot, from EPEL:

```sh
dnf -y install certbot
```

## 3. Issue a certificate (once per host)

Port 80 must be reachable from the ACME proxy (131.225.111.244). On the gateways this is the firewalld policy `FNAL`.

```sh
certbot certonly --server http://acme-proxy.fnal.gov --standalone --preferred-challenges http \
    -d $(hostname -f) --agree-tos --register-unsafely-without-email --non-interactive
systemctl enable --now certbot-renew.timer
mu2e-certbot perms            # group access for the new certificate
mu2e-certbot status
```

## 4. Run

```sh
mu2e-certbot status                     # expiry, hook, timer, permissions (exit 1 on a problem)
mu2e-certbot test-renew --with-hooks    # full renewal through the proxy; cert discarded; hook dry-run
mu2e-certbot perms --check -v           # what group access looks like
mu2e-certbot config                     # resolved configuration and where each value came from
```

There is no daemon, so there are no start or stop scripts. certbot's timer runs the hook.
