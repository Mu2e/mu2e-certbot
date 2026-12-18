"""mu2e-certbot: certbot deploy hooks and checks for the Mu2e DAQ gateways.

Certificates come from the Fermilab ACME proxy (http://acme-proxy.fnal.gov).
After each renewal the deploy hook gives a group read access to the new files,
copies the certificate into OpenBao, and restarts the services that use it.
"""

__version__ = "0.1.0"
