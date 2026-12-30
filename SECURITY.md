# Security

owlnest holds keys that can change your firewall, your Wi‑Fi and the firmware of your access points.
Treat the machine that runs it, and its `.env`, like the router itself.

- Run it on the LAN only. Do not publish it on the internet; use the VPN to reach it from outside.
- Login needs the admin password **and** a TOTP code. VPN devices, firmware updates, the configuration
  backup and the device passwords ask for a fresh code even when logged in. Failed logins are rate-limited per IP.
- Every change goes to the change log (who, from where, what, result). Before each OPNsense change owlnest
  records the current config revision and checks that DNS and the API still answer afterwards; if not, it rolls
  back.
- Private keys never leave the device that made them, except the WireGuard peer key, shown once as a QR code
  and never stored.
- The OPNsense Trust API returns private keys: owlnest keeps only public fields and a test checks it.
- The "Add an access point" script contains the OpenWISP shared secret and the AP user password. It is valid for
  30 minutes, once, and its first download is not TLS-verified (the AP does not know the CA yet; the SHA-256 in
  the command protects its integrity, not its secrecy).
- Each access point managed by OpenWISP has its own password for the owlnest user. That user may change only its own password.
- Device passwords are stored in clear text in `.env` and `data/` (`password.json`, `ap_password.json`, `credenziali.json`): whoever reads those
  files or their backups has them. The *Password* page shows them after a fresh TOTP code. The owlnest admin password is
  stored only as a hash and cannot be shown.
- The optional probe (`tools/installa_sonda.sh`) runs as root on the Docker host and uses the saved device logins. Its
  drivers do not verify device certificates. See [docs/network-map.md](docs/network-map.md#5-where-the-logins-are).
- The AdGuard Home API is plain HTTP.

## Reporting a vulnerability

Please open a private security advisory on GitHub (*Security → Report a vulnerability*) instead of a public issue.
