# OpenBao policy for one gateway's deploy hook: read/write its own TLS entry only.
# Render per host (replace @FQDN@) and load with:
#   sed 's/@FQDN@/mu2egateway01.fnal.gov/g' vault/mu2e-certbot-policy.hcl |
#       bao policy write mu2e-certbot-mu2egateway01 -
# See docs/OPERATIONS.md, "Vault".

path "mu2e/data/daq/tls/@FQDN@" {
  capabilities = ["create", "read", "update"]
}

path "mu2e/metadata/daq/tls/@FQDN@" {
  capabilities = ["read", "update"]
}
