"""Password diversa per ogni AP: OpenWISP e AP finti. L'AP finto risponde come rpcd (6 = login o permesso negato)."""
import asyncio
import importlib.util
import json
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from owlnest import main, password_ap
from owlnest.registro import Registro
from owlnest.sources import UbusAP
from test_permesso_vlan import OW

COMUNE = "comune-del-env"


class AP(UbusAP):
    def __init__(self, nome="uno"):
        super().__init__(nome, "http://198.51.100.9/ubus", "hub", COMUNE)
        self.vera, self.permesso, self.persa, self.lanci = COMUNE, True, False, 0

    async def _rpc(self, sid, obj, metodo, args=None, timeout=None):
        if metodo == "login":
            return (0, {"ubus_rpc_session": "s"}) if args["password"] == self.vera else (6, None)
        if metodo == "exec":
            if not self.permesso:
                return -32002, None
            assert args["command"] == "/etc/owlnest/password.sh"
            self.lanci += 1
            self.vera = args["params"][0]
            if self.persa:
                self.persa = False
                raise OSError("risposta persa")
            return 0, {"code": 0}
        return 0, {}


@pytest.fixture(autouse=True)
def cartella(tmp_path, monkeypatch):
    monkeypatch.setattr(main.config, "db", lambda: str(tmp_path / "r.db"))
    return tmp_path


def passo(ap, ow, dev="dev"):
    return asyncio.run(password_ap.passo(ap, ow, dev))


def test_cambia_una_volta_e_lascia_gli_altri_template(cartella):
    a, b, ow = AP("uno"), AP("due"), OW()
    assert passo(a, ow) and passo(b, ow)
    assert a.vera == a.password == password_ap.leggi()["uno"] and b.vera == password_ap.leggi()["due"]
    assert len({a.vera, b.vera, COMUNE}) == 3
    assert ow.d["config"]["templates"] == ["wifi", "vlan"]   # quello di prima piu' il nuovo (l'OW finto lo chiama "vlan")
    assert (cartella / "ap_password.json").stat().st_mode & 0o777 == 0o600
    assert passo(a, ow) and a.lanci == 1


def test_permesso_non_ancora_arrivato_vale_la_vecchia():
    a, ow = AP(), OW()
    a.permesso = False
    assert not passo(a, ow) and a.vera == COMUNE
    asyncio.run(a.call("system", "board"))
    attesa = password_ap.leggi()["uno"]
    a.permesso = True
    assert passo(a, ow) and a.vera == attesa   # la stessa, non una terza


def test_risposta_persa_non_chiude_fuori():
    a, ow = AP(), OW()
    a.persa = True
    with pytest.raises(OSError):
        passo(a, ow)
    a.sid = None
    asyncio.run(a.call("system", "board"))   # entra con la nuova, gia' salvata
    assert a.password == a.vera == password_ap.leggi()["uno"]


def test_senza_openwisp_non_cambia_niente():
    a = AP()
    assert not passo(a, None) and not passo(a, OW(), None)
    assert a.vera == COMUNE and password_ap.leggi() == {}


def test_se_openwisp_rifiuta_non_si_tocca_l_ap(monkeypatch):
    a, ow = AP(), OW()

    async def no(*x, **k):
        raise RuntimeError("rifiutato")
    monkeypatch.setattr(ow, "post", no)
    with pytest.raises(RuntimeError):
        passo(a, ow)
    assert a.lanci == 0 and a.vera == COMUNE


def test_il_permesso_lancia_solo_quello_script():
    sh, acl = password_ap.costruisci("hub")["files"]
    assert sh["path"] == "/etc/owlnest/password.sh" and sh["mode"] == "0755"
    assert json.loads(acl["contents"])["owlnest-read"]["read"] == {"ubus": {"file": ["exec"]}, "file": {"/etc/owlnest/password.sh": ["exec"]}}
    with pytest.raises(ValueError):
        password_ap.costruisci("hub'; reboot")


def test_ogni_ap_nuovo_riceve_una_password_sua(cartella, monkeypatch):
    (cartella / "ca.pem").write_text("CA")
    for k, v in {"OPENWISP_SHARED_SECRET": "x", "UBUS_HUB_USER": "hub", "UBUS_HUB_PASSWORD": COMUNE, "OWLNEST_CA": str(cartella / "ca.pem")}.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setattr(main, "token_ap", {})
    monkeypatch.setattr(main, "rete_lan", lambda: "198.51.100.0/24")
    monkeypatch.setattr(main, "ip_client", lambda r: "127.0.0.1")
    monkeypatch.setitem(main.sessioni, "s", ("admin", time.time() + 100))
    avviati = []
    monkeypatch.setattr(main, "avvia_ap", lambda n, u: avviati.append((n, password_ap.leggi()[n])))
    vecchio = AP("vecchio")
    vecchio.url = "http://198.51.100.8/ubus"
    monkeypatch.setattr(main, "ctx", {"reg": Registro(cartella / "r.db"), "aps": {"vecchio": vecchio}})
    c = TestClient(main.app, base_url="https://testserver", cookies={"owlnest": "s"}, headers={"X-Owlnest": "1"})

    def registra(nome, ip):
        assert c.post("/api/ap/nuovo").status_code == 200
        (t, v), = main.token_ap.items()
        assert v["password"] in v["script"] and COMUNE not in v["script"]
        assert c.post(f"/ap/registrato/{t}", content=f"nome={nome}&ip={ip}").status_code == 200
        return v["password"]

    a, b = registra("ap-a", "198.51.100.21"), registra("ap-b", "198.51.100.22")
    assert avviati == [("ap-a", a), ("ap-b", b)] and a != b
    p = registra("qualunque", "198.51.100.8")   # script rilanciato su un AP gia' presente
    assert vecchio.password == p == password_ap.leggi()["vecchio"] and vecchio.riserva == COMUNE


def test_il_giro_salta_chi_non_risponde_e_non_si_ferma(cartella, monkeypatch):
    su, giu, rotto = AP("su"), AP("giu"), AP("rotto")

    async def esplode(*a):
        raise OSError
    rotto.accetta = esplode
    monkeypatch.setattr(main, "ctx", {"reg": Registro(cartella / "r.db"), "aps": {"rotto": rotto, "giu": giu, "su": su}, "ow": OW()})
    monkeypatch.setitem(main.stato, "ap", {n: {"online": n != "giu", "hostname": n} for n in ("rotto", "giu", "su")})
    monkeypatch.setitem(main.stato, "openwisp", [{"id": "d", "nome": n} for n in ("rotto", "giu", "su")])
    asyncio.run(main.password_diverse())
    assert su.vera != COMUNE and giu.vera == rotto.vera == COMUNE
    r = json.dumps(main.ctx["reg"].db.execute("SELECT * FROM azioni").fetchall())
    assert "su" in r and su.vera not in r


def test_la_sonda_prova_prima_quella_dell_ap(cartella, monkeypatch):
    spec = importlib.util.spec_from_file_location("sonda_pw", Path(__file__).parents[2] / "tools" / "sonda_porte.py")
    s = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(s)
    monkeypatch.setattr(s, "DATA", cartella)
    assert s.password_ap() == {}
    password_ap.salva("uno", "sua")
    assert s.password_ap() == {"uno": "sua"}
    provate = []

    def entra(p):
        provate.append(p)
        if p != "vecchia":
            raise RuntimeError
        return "sid"
    assert s._entra_ap(entra, ["sua", "vecchia"]) == "sid" and provate == ["sua", "vecchia"]
