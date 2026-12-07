# Certificates: one local CA for the whole house

Caddy (in front of owlnest) creates a local CA the first time it starts. owlnest uses the same CA to make the
other services trusted: OpenWISP, the access points and, if you want, the OPNsense GUI. Install the CA once on
each PC and phone and every page opens without warnings.

## Export the CA

```bash
docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt config/ca.pem
```

The *Certificates* page in owlnest also offers it as `ca-casa.crt` and shows its SHA-256 fingerprint: check it
when you install it on a device.

## Sign other certificates

The tools in `tools/` need the CA folder (it contains the CA private key: keep it on the Docker host):

```bash
export CA_DIR=$(docker volume inspect -f '{{.Mountpoint}}' owlnest_caddy-data)/caddy/pki/authorities/local
```

| Tool | For |
|---|---|
| `certificato-casa.sh <dir> <days> <names…>` | new key + certificate (e.g. OpenWISP nginx) |
| `firma-csr-casa.sh <days> <names…> < req.csr` | sign a CSR, key stays where it was made (e.g. OPNsense) |
| `firma-cert-ap.sh <days> <names…> < uhttpd.crt` | re-sign an OpenWrt self-signed certificate |
| `https-ap.sh <name> <ip>` | all steps for one access point |

825 days is the longest validity Apple devices accept for certificates from a user-installed CA.

## Monitoring

The *Certificates* page lists the local CA, the certificate every service presents (and whether the local CA
vouches for it), and the OPNsense Trust store. Every 6 hours owlnest looks for certificates that expire within
30 days and shows "N certificates to renew" in the top bar. Short-lived certificates (Caddy: 12 hours) renew
themselves and only warn once expired.
