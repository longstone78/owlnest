"""Create the admin password hash and the two-factor (TOTP) secret for .env.

    docker compose run --rm owlnest python -m owlnest.crea_admin

Asks for the password twice, then prints OWLNEST_ADMIN_HASH and OWLNEST_TOTP_SECRET and shows a QR code
in the terminal to add owlnest to an authenticator app (Aegis, Google Authenticator, 1Password, ...).
The QR contains the secret: do not screenshot or share it.
"""
from __future__ import annotations

import getpass
import hashlib
import os
import secrets
import sys

import qrcode

from .totp import nuovo_segreto, uri


def hash_password(pw: str) -> str:
    sale = secrets.token_bytes(16)
    h = hashlib.scrypt(pw.encode(), salt=sale, n=2**14, r=8, p=1, dklen=32)
    return f"scrypt:{sale.hex()}:{h.hex()}"


def main() -> int:
    utente = os.environ.get("OWLNEST_ADMIN_USER", "admin")
    pw = getpass.getpass(f"New password for {utente} (12+ characters): ")
    if len(pw) < 12:
        print("Too short: use at least 12 characters.", file=sys.stderr)
        return 1
    if getpass.getpass("Repeat it: ") != pw:
        print("The two passwords differ.", file=sys.stderr)
        return 1
    segreto = nuovo_segreto()
    q = qrcode.QRCode(border=1)
    q.add_data(uri(segreto, utente))
    q.print_ascii(invert=True)
    print("\nScan the QR with your authenticator app, then put these two lines in .env:\n")
    print(f"OWLNEST_ADMIN_HASH={hash_password(pw)}")
    print(f"OWLNEST_TOTP_SECRET={segreto}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
