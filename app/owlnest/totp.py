"""TOTP (RFC 6238, SHA-1, 6 cifre, 30 s): compatibile con Google Authenticator, Aegis, 2FAS."""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote


def nuovo_segreto() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def codice(segreto: str, t: float | None = None, passo: int = 30) -> str:
    chiave = base64.b32decode(segreto + "=" * (-len(segreto) % 8), casefold=True)
    contatore = int((time.time() if t is None else t) // passo)
    h = hmac.new(chiave, struct.pack(">Q", contatore), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    n = (struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{n:06d}"


def verifica(segreto: str, inserito: str, t: float | None = None, finestra: int = 1) -> bool:
    """Accetta il codice del periodo attuale e di quello prima/dopo (orologi non perfetti)."""
    inserito = (inserito or "").strip().replace(" ", "")
    if not (len(inserito) == 6 and inserito.isdigit()):
        return False
    t = time.time() if t is None else t
    return any(hmac.compare_digest(codice(segreto, t + k * 30), inserito) for k in range(-finestra, finestra + 1))


def uri(segreto: str, utente: str, emittente: str = "owlnest") -> str:
    return f"otpauth://totp/{quote(emittente)}:{quote(utente)}?secret={segreto}&issuer={quote(emittente)}&digits=6&period=30"
