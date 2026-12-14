import hashlib

import pytest
from fastapi.testclient import TestClient

from owlnest import main
from owlnest.registro import Registro


@pytest.fixture
def client(tmp_path, monkeypatch):
    sale = b"\x01" * 16
    h = hashlib.scrypt(b"segreta", salt=sale, n=2**14, r=8, p=1, dklen=32)
    monkeypatch.setenv("OWLNEST_ADMIN_HASH", f"scrypt:{sale.hex()}:{h.hex()}")
    monkeypatch.setenv("OWLNEST_TOTP_SECRET", "PROVA")
    monkeypatch.setattr(main.totp, "verifica", lambda s, c: c == "123456")
    monkeypatch.setitem(main.ctx, "reg", Registro(tmp_path / "r.db"))
    monkeypatch.setattr(main, "codici_usati", {})
    monkeypatch.setattr(main, "tentativi", {})
    return TestClient(main.app, base_url="https://testserver")


def entra(c, **extra):
    return c.post("/api/login", json={"utente": "admin", "password": "segreta", **extra}).status_code


def test_browser_ricordato(client, monkeypatch):
    assert entra(client) == 401
    assert entra(client, codice="123456", ricorda=True) == 200
    assert client.get("/api/fidato").json() == {"fidato": True}
    assert entra(client) == 200                      # niente codice
    assert entra(client, password="no") == 401        # la password serve sempre
    monkeypatch.setenv("OWLNEST_TOTP_SECRET", "NUOVO")  # cambiato il segreto: decade
    assert entra(client) == 401


def test_dimentica(client):
    entra(client, codice="123456", ricorda=True)
    assert client.post("/api/fidati/dimentica", headers={"X-Owlnest": "1"}).status_code == 200
    assert entra(client) == 401
