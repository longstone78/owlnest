import json
import time
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from owlnest import main, promemoria
from owlnest.registro import Registro

VOCE = {"nome": "switch sala", "indirizzo": "198.51.100.7", "utente": "admin", "password": " p'w\"à ", "nota": ""}


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(main.config, "db", lambda: str(tmp_path / "r.db"))
    env = tmp_path / ".env"
    env.write_text("ACCESSO_1_IP='198.51.100.6'\nACCESSO_1_DRIVER='openwrt'\nACCESSO_1_UTENTE='root'\nACCESSO_1_PASSWORD='salvata-env'\n")
    for k in ("SWITCH_ZYXEL_URL", "SWITCH_NETGEAR2_URL", "ADGUARD_PASSWORD"):
        monkeypatch.delenv(k, raising=False)
    for k, v in {"OWLNEST_ENV_FILE": str(env), "OWLNEST_TOTP_SECRET": "PROVA", "OWLNEST_ADMIN_HASH": "scrypt:hash-admin", "SWITCH_NETGEAR1_URL": "http://198.51.100.7",
                 "OPNSENSE_URL": "https://198.51.100.1", "OPNSENSE_KEY": "k", "OPNSENSE_SECRET": "s-api", "UBUS_HUB_USER": "hub", "UBUS_HUB_PASSWORD": "s-hub"}.items():
        monkeypatch.setenv(k, v)
    (tmp_path / "credenziali.json").write_text(json.dumps([{"id": "a", "ip": "*", "tipo": "snmp", "utente": "", "password": "", "community": "s-comm"}]))
    monkeypatch.setattr(main.totp, "verifica", lambda s, c: c in ("111111", "222222", "333333"))
    monkeypatch.setattr(main, "codici_usati", {})
    monkeypatch.setattr(main, "tentativi", {})
    monkeypatch.setattr(main, "ctx", {"reg": Registro(tmp_path / "r.db"), "aps": {"ap-uno": SimpleNamespace(url="http://198.51.100.21/ubus", user="hub", password="s-hub")}})
    monkeypatch.setitem(main.sessioni, "s", ("admin", time.time() + 100))
    c = TestClient(main.app, base_url="https://testserver", cookies={"owlnest": "s"}, headers={"X-Owlnest": "1"})
    c.cartella = tmp_path
    return c


def mostra(c, codice="111111", **k):
    return c.post("/api/password/mostra", json={"codice": codice}, **k)


def test_senza_codice_nuovo_non_si_vede_niente(client):
    client.post("/api/password", json=VOCE)
    for r in (mostra(client, ""), mostra(client, "000000")):
        assert r.status_code == 400 and "s-hub" not in r.text
    assert mostra(client).status_code == 200
    assert mostra(client).status_code == 400          # lo stesso codice non vale due volte
    assert TestClient(main.app, base_url="https://testserver").post("/api/password/mostra", json={"codice": "222222"}, headers={"X-Owlnest": "1"}).status_code == 401
    assert mostra(client, "222222", headers={"X-Owlnest": ""}).status_code == 403


def test_troppi_codici_sbagliati(client):
    for _ in range(5):
        mostra(client, "000000")
    assert mostra(client).status_code == 429


def test_mostra_quelle_note_e_dice_a_cosa_servono(client):
    r = mostra(client)
    assert r.headers["cache-control"] == "no-store"
    note = {v["indirizzo"]: v for v in r.json()["note"]}
    assert {k: (v["password"], v["uso"]) for k, v in note.items()} == {
        "198.51.100.1": ("s-api", "api"), "198.51.100.21": ("s-hub", "condivisa"), "198.51.100.6": ("salvata-env", ""),
        "198.51.100.7": ("", ""), "*": ("s-comm", "snmp")}
    assert note["198.51.100.21"]["nome"] == "ap-uno"
    assert "hash-admin" not in r.text and "PROVA" not in r.text


def test_salva_modifica_elimina_e_il_registro_non_ha_password(client):
    vid = client.post("/api/password", json=VOCE).json()["id"]
    f = client.cartella / "password.json"
    assert f.stat().st_mode & 0o777 == 0o600
    r = mostra(client).json()
    assert r["mie"] == [{"id": vid, **VOCE}]
    assert "198.51.100.7" not in [v["indirizzo"] for v in r["note"]]   # la riga "non salvata" sparisce
    assert client.post("/api/password", json={**VOCE, "id": vid, "password": "nuova-pw"}).json()["id"] == vid
    assert [v["password"] for v in mostra(client, "222222").json()["mie"]] == ["nuova-pw"]
    registro = client.get("/api/registro").text
    assert "password degli apparati mostrate" in registro
    assert not any(s in registro for s in ("nuova-pw", "p'w", "s-hub", "s-api"))
    assert client.post(f"/api/password/{vid}/elimina").status_code == 200
    assert client.post(f"/api/password/{vid}/elimina").status_code == 404
    assert client.post("/api/password", json={**VOCE, "id": vid}).status_code == 404
    assert promemoria.leggi(f) == []


def test_voci_non_valide(client):
    for brutta in ({"nome": ""}, {"password": ""}, {"nome": "x" * 64}, {"password": "a\nb"}):
        assert client.post("/api/password", json={**VOCE, **brutta}).status_code == 400


def test_un_file_rovinato_non_viene_sovrascritto(client):
    f = client.cartella / "password.json"
    f.write_text("[{rotto")
    assert client.post("/api/password", json=VOCE).status_code == 500
    assert mostra(client).status_code == 500
    assert f.read_text() == "[{rotto"


def test_l_ap_con_la_sua_password_non_risulta_condiviso(client):
    main.ctx["aps"]["ap-uno"].password = "solo-sua"
    v = next(v for v in mostra(client).json()["note"] if v["indirizzo"] == "198.51.100.21")
    assert (v["password"], v["uso"]) == ("solo-sua", "servizio")
