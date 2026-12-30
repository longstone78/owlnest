"""Scrittura delle VLAN di una porta, con apparati simulati: nessuna prova esce in rete."""
import copy
import json
import sys
import urllib.parse
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[2] / "tools"))
import drivers  # noqa: E402

CRED = {"utente": "u", "password": "p"}
IP = "192.0.2.1"
# porta 1 = trunk (senza tag 1, con tag 10 e 20), porta 2 = VLAN 1, porta 3 = VLAN 10
VLAN = {1: {"porte": {1, 2}, "tagged": set()}, 10: {"porte": {1, 3}, "tagged": {1}}, 20: {"porte": {1}, "tagged": {1}}}
PVID = {1: 1, 2: 1, 3: 10}


class Orologio:
    def __init__(self):
        self.t = 0.0

    def monotonic(self):
        return self.t

    def sleep(self, s):
        self.t += s


@pytest.fixture
def ora(monkeypatch):
    o = Orologio()
    monkeypatch.setattr(drivers, "time", o)
    return o


def driver(nome):
    return next(m for m in drivers.carica() if m.MANIFEST["nome"] == nome)


class Switch:
    """Stato di uno switch. scritture = quante operazioni ha ricevuto; guasto(n, tipo, chiave, valore) puo' cambiare il valore, ignorarlo (None) o sollevare."""
    def __init__(self, guasto=None):
        self.vlan, self.pvid = copy.deepcopy(VLAN), dict(PVID)
        self.guasto = guasto or (lambda n, tipo, chiave, valore: valore)
        self.scritture, self.ordine, self.muto = 0, [], False

    def scrivi(self, tipo, chiave, valore):
        self.scritture += 1
        self.ordine.append((tipo, chiave))
        valore = self.guasto(self.scritture, tipo, chiave, valore)
        if valore is not None:
            (self.vlan if tipo == "vlan" else self.pvid)[chiave] = valore

    def come_prima(self):
        return drivers.differenze(VLAN, PVID, self.vlan, self.pvid) == []


def zyxel_finto(sw):
    bit = lambda porte: "0x%x" % sum(1 << (p - 1) for p in porte)
    porte = lambda m: {i + 1 for i in range(32) if int(m, 16) >> i & 1}

    class Z:
        """Si comporta come la pagina web dell'XGS1250: codice dato dallo switch, PVID anche dei 4 LAG, VLAN vuote solo da cancellare."""
        def __init__(self, base, password):
            self.tok = "inventato"

        def accedi(self):
            pass

        esci = accedi

        def _get(self, cmd):
            if sw.muto:
                raise OSError("timed out")
            if cmd == "home_systemData":
                return {"data": {"max_port": len(PVID)}}
            return {"xsrfToken": "dello-switch", "data": {**{f"isTrunk{i}": int(i == 0 and getattr(sw, "lag", False)) for i in range(4)},
                    "pvids": [sw.pvid[p] for p in sorted(sw.pvid)] + [1] * 4,
                    "qvlans": [[v, bit(x["porte"]), bit(x["tagged"])] for v, x in sw.vlan.items() if x["porte"] or v == 1]}}

        def _post(self, cmd, corpo):
            if sw.muto:
                raise OSError("timed out")
            q = dict(urllib.parse.parse_qsl(corpo))
            if q["xsrfToken"] != "dello-switch":
                return json.dumps({"status": "error", "msg": "token"})
            if cmd == "vlan_vlanDel":
                assert q["vid"] != "1"
                sw.scrivi("vlan", int(q["vid"]), {"porte": set(), "tagged": set()})
            elif cmd == "vlan_vlanAddMod":
                if q["lplist"] == "0x0" and q["vid"] != "1":
                    return json.dumps({"status": "error", "msg": "vuota"})
                sw.scrivi("vlan", int(q["vid"]), {"porte": porte(q["lplist"]), "tagged": porte(q["tpbmp"])})
            else:
                assert cmd == "vlan_vlanPvid" and [q[f"pvids{i}"] for i in range(len(PVID), len(PVID) + 4)] == ["1"] * 4
                for p in PVID:
                    if sw.pvid[p] != int(q[f"pvids{p - 1}"]):
                        sw.scrivi("pvid", p, int(q[f"pvids{p - 1}"]))
            return json.dumps({"status": "ok"})
    return Z


def netgear_finto(sw):
    bit = lambda porte: bytes([sum(0x80 >> (p - 1) for p in porte)])
    porte = lambda m: {i + 1 for i in range(8) if m & (0x80 >> i)}
    mac = b"\1\2\3\4\5\6"

    class N:
        def trova(self):
            return {"sw": (mac, IP)}

        def _chiedi(self, m, tlvs, op=1, dest=""):
            if sw.muto:
                return []
            if op == 1:
                return [{0x2000: {0x2000: [b"\4"]},
                         0x2800: {0x2800: [v.to_bytes(2, "big") + bit(x["porte"]) + bit(x["tagged"]) for v, x in sw.vlan.items()]},
                         0x3000: {0x3000: [bytes([p]) + v.to_bytes(2, "big") for p, v in sw.pvid.items()]}}[tlvs[0]]]
            assert op == 3 and dest == IP and tlvs[0][0] == 0x000A
            if tlvs[0][1] != bytes([ord("p") ^ ord("N")]):
                return [{"esito": [b"\7\0"]}]
            try:
                for t, v in tlvs[1:]:
                    if t == 0x2800:
                        sw.scrivi("vlan", int.from_bytes(v[:2], "big"), {"porte": porte(v[2]), "tagged": porte(v[3])})
                    else:
                        sw.scrivi("pvid", v[0], int.from_bytes(v[1:], "big"))
            except OSError:   # la risposta UDP si perde
                return []
            return [{"esito": [b"\0\0"]}]
    return N


@pytest.fixture(params=["zyxel-xgs", "netgear-plus"])
def prepara(request, monkeypatch, ora):
    """prepara(guasto) -> (switch simulato, imposta(porta, pvid, tagged))"""
    m = driver(request.param)

    def f(guasto=None):
        sw = Switch(guasto)
        attr, finto = ("Zyxel", zyxel_finto) if request.param == "zyxel-xgs" else ("Nsdp", netgear_finto)
        monkeypatch.setattr(m, attr, finto(sw))
        return sw, lambda *a, cred=CRED: m.imposta_porta(IP, cred, *a)
    return f


# ---------- Zyxel e Netgear ----------
def test_scrive_senza_tag_e_con_tag(prepara):
    sw, imposta = prepara()
    r = imposta(2, 10, [20, 30])
    assert sw.pvid == {1: 1, 2: 10, 3: 10}
    assert sw.vlan == {1: {"porte": {1}, "tagged": set()}, 10: {"porte": {1, 2, 3}, "tagged": {1}},
                       20: {"porte": {1, 2}, "tagged": {1, 2}}, 30: {"porte": {2}, "tagged": {2}}}
    assert sw.ordine[-2:] == [("pvid", 2), ("vlan", 1)]   # si esce dalla VLAN vecchia per ultima
    assert r["prima"]["pvid"] == PVID and r["prima"]["vlan"][10] == {"porte": [1, 3], "tagged": [1]}


def test_niente_da_cambiare_non_scrive(prepara):
    sw, imposta = prepara()
    imposta(1, 1, [10, 20])
    assert sw.scritture == 0


def test_vlan_con_tag_ignorata_si_ripristina(prepara):
    """Il caso che prima passava per buono: PVID giusto, VLAN con tag mai scritta."""
    sw, imposta = prepara(lambda n, tipo, k, v: None if (tipo, k) == ("vlan", 20) else v)
    with pytest.raises(drivers.ErroreDriver, match="modifica annullata, rimesse le VLAN di prima: porta 2, VLAN 20: assente invece di con tag"):
        imposta(2, 10, [20])
    assert sw.come_prima()


def test_tag_perso_si_ripristina(prepara):
    sw, imposta = prepara(lambda n, tipo, k, v: {**v, "tagged": v["tagged"] - {2}} if (tipo, k) == ("vlan", 20) else v)
    with pytest.raises(drivers.ErroreDriver, match="VLAN 20: senza tag invece di con tag"):
        imposta(2, 1, [20])
    assert sw.come_prima()


def test_porta_rimasta_nella_vlan_vecchia_si_ripristina(prepara):
    sw, imposta = prepara(lambda n, tipo, k, v: None if (n, tipo, k) == (3, "vlan", 1) else v)
    with pytest.raises(drivers.ErroreDriver, match="VLAN 1: senza tag invece di assente"):
        imposta(2, 10, [])
    assert sw.come_prima()


def test_altra_porta_toccata_si_ripristina(prepara):
    sw, imposta = prepara(lambda n, tipo, k, v: {**v, "porte": v["porte"] - {3}} if n == 1 else v)
    with pytest.raises(drivers.ErroreDriver, match="porta 3, VLAN 10: assente"):
        imposta(2, 10, [])
    assert sw.come_prima()


def test_errore_a_meta_scrittura_si_ripristina(prepara):
    def guasto(n, tipo, k, v):
        if n == 2:
            raise OSError("connessione caduta")
        return v
    sw, imposta = prepara(guasto)
    with pytest.raises(drivers.ErroreDriver, match="modifica annullata"):
        imposta(2, 10, [20])
    assert sw.come_prima()


def test_modifica_mai_applicata_non_riscrive(prepara):
    sw, imposta = prepara(lambda *a: None)
    with pytest.raises(drivers.ErroreDriver, match="modifica non applicata, le VLAN sono quelle di prima"):
        imposta(2, 10, [])
    assert sw.scritture == 3 and sw.come_prima()


def test_switch_irraggiungibile_dice_cosa_aveva_la_porta(prepara, ora):
    def guasto(n, tipo, k, v):
        sw.muto = n >= 3   # l'ultima scrittura taglia fuori lo switch
        return v
    sw, imposta = prepara(guasto)
    with pytest.raises(drivers.ErroreDriver) as e:
        imposta(1, 10, [])
    assert "RIPRISTINO NON RIUSCITO" in str(e.value) and "La porta 1 aveva VLAN 1 senza tag e 10, 20 con tag" in str(e.value)
    assert len(str(e.value)) <= 200 and ora.t < 60   # il pannello taglia a 200 caratteri e aspetta 90 secondi


def test_porta_inesistente_non_scrive(prepara):
    sw, imposta = prepara()
    with pytest.raises(drivers.ErroreDriver, match="porte da 1 a 3"):
        imposta(4, 10, [])
    assert sw.scritture == 0


def test_netgear_password_rifiutata_e_risposte_perse(monkeypatch, ora):
    m = driver("netgear-plus")
    sw = Switch()
    N = netgear_finto(sw)
    monkeypatch.setattr(m, "Nsdp", N)
    with pytest.raises(drivers.ErroreDriver, match="non applicata.*password sbagliata"):
        m.imposta_porta(IP, {"password": "x"}, 2, 10, [])
    # scritta, ma la risposta UDP si perde: conta la rilettura
    vero = N._chiedi
    monkeypatch.setattr(N, "_chiedi", lambda self, mac, tlvs, op=1, dest="": vero(self, mac, tlvs, op, dest) if op == 1 else (vero(self, mac, tlvs, op, dest), [])[1])
    m.imposta_porta(IP, CRED, 2, 10, [20])
    assert sw.pvid[2] == 10 and 2 in sw.vlan[20]["tagged"]
    # la lettura iniziale delle VLAN si perde: non si scrive partendo da "nessuna VLAN"
    n = sw.scritture
    monkeypatch.setattr(N, "_chiedi", lambda self, mac, tlvs, op=1, dest="": [] if tlvs == [0x2800] else vero(self, mac, tlvs, op, dest))
    with pytest.raises(drivers.ErroreDriver, match="non ha risposto alla lettura"):
        m.imposta_porta(IP, CRED, 2, 1, [])
    assert sw.scritture == n


def test_ultima_porta_tolta_da_una_vlan(prepara):
    sw, imposta = prepara()
    imposta(2, 1, [30])
    imposta(2, 1, [])
    assert sw.come_prima()


def test_zyxel_rifiuto_e_lag_si_dicono(monkeypatch, ora):
    m, sw = driver("zyxel-xgs"), Switch()
    Z = zyxel_finto(sw)
    monkeypatch.setattr(m, "Zyxel", Z)
    vero = Z._post
    monkeypatch.setattr(Z, "_post", lambda self, cmd, corpo: json.dumps({"status": "error", "msg": "VLAN piene"}))
    with pytest.raises(drivers.ErroreDriver, match="non applicata.*rifiutato la modifica .VLAN piene"):
        m.imposta_porta(IP, CRED, 2, 1, [15])
    monkeypatch.setattr(Z, "_post", vero)
    sw.lag = True
    with pytest.raises(drivers.ErroreDriver, match="LAG"):
        m.imposta_porta(IP, CRED, 2, 1, [15])
    assert sw.scritture == 0


# ---------- OpenWrt ----------
class Ap:
    """uci di rpcd: modifiche in attesa per sessione, apply con ripristino a tempo, conferma e rollback solo dalla sessione che ha fatto apply."""
    def __init__(self, ora):
        self.ora, self.n = ora, 0
        self.rete = {"br": {".type": "device", "type": "bridge", "name": "br-lan", "ports": ["lan1", "lan2", "lan3"]},
                     "v1": {".type": "bridge-vlan", "device": "br-lan", "vlan": "1", "ports": ["lan1:u*", "lan2:u*"]},
                     "v10": {".type": "bridge-vlan", "device": "br-lan", "vlan": "10", "ports": ["lan1:t", "lan3:u*"]},
                     "v20": {".type": "bridge-vlan", "device": "br-lan", "vlan": "20", "ports": ["lan1:t"]}}
        self.originale = copy.deepcopy(self.rete)
        self.attesa, self.copia, self.sid_apply, self.scade = {}, None, None, None
        self.altera = lambda rete: rete
        self.guasto = lambda metodo: None   # chiamata prima di rispondere: puo' sollevare

    def _ripristina(self):
        self.rete, self.sid_apply = self.copia, None

    def ubus(self, sid, ogg, metodo, args=None):
        if self.sid_apply and self.ora.t >= self.scade:
            self._ripristina()
        self.guasto(metodo)
        no = lambda codice: drivers.ErroreDriver(f"ubus {ogg}.{metodo}: codice {codice}")
        if metodo == "login":
            if self.sid_apply:   # come rpcd: finche' una modifica e' in attesa, chi rientra ritrova la sessione che l'ha fatta
                return {"ubus_rpc_session": self.sid_apply}
            self.n += 1
            return {"ubus_rpc_session": f"s{self.n}"}
        if ogg == "network.device":
            return {f"lan{i}": {"devtype": "dsa"} for i in (1, 2, 3)}
        mia = self.attesa.get(sid, self.rete)
        if metodo == "get":
            return {"values": copy.deepcopy(mia)}
        if metodo in ("delete", "add", "set"):
            mia = self.attesa.setdefault(sid, copy.deepcopy(self.rete))
            if metodo == "delete":
                del mia[args["section"]]
            elif metodo == "set":
                mia[args["section"]].update(args["values"])
            else:
                self.n += 1
                mia[f"cfg{self.n}"] = {".type": args["type"], **args["values"]}
        elif metodo == "apply":
            if self.sid_apply:
                raise no(6)
            self.copia, self.sid_apply, self.scade = self.rete, sid, self.ora.t + args["timeout"]
            self.rete = self.altera(self.attesa.pop(sid))
        else:
            assert metodo in ("confirm", "rollback")
            if not self.sid_apply:
                raise no(5)
            if self.sid_apply != sid:
                raise no(6)
            if metodo == "rollback":
                self._ripristina()
            self.sid_apply = None
        return {}

    def dopo_un_minuto(self):
        self.ora.t += 60
        self.ubus("", "session", "login")
        return {int(v["vlan"]): v["ports"] for v in self.rete.values() if v[".type"] == "bridge-vlan"}


@pytest.fixture
def ap(monkeypatch, ora):
    m, a = driver("openwrt"), Ap(ora)
    monkeypatch.setattr(m, "time", ora)
    monkeypatch.setattr(m, "_ubus_di", lambda ip: a.ubus)
    a.imposta = lambda *x: m.imposta_porta(IP, CRED, *x)
    return a


def test_openwrt_la_modifica_resta_dopo_il_tempo_di_ripristino(ap):
    ap.imposta(2, 10, [20, 30])
    assert ap.dopo_un_minuto() == {1: ["lan1:u*"], 10: ["lan1:t", "lan2:u*", "lan3:u*"], 20: ["lan1:t", "lan2:t"], 30: ["lan2:t"]}


def test_openwrt_niente_da_cambiare_non_applica(ap):
    ap.guasto = lambda metodo: pytest.fail("ha scritto") if metodo in ("add", "delete", "apply") else None
    ap.imposta(1, 1, [10, 20])


def test_openwrt_tag_e_pvid_di_un_altra_porta_restano(ap):
    ap.rete["v20"]["ports"] = ["lan1:t", "lan3:t*"]
    ap.rete["v10"]["ports"] = ["lan1:t", "lan3:u"]
    ap.imposta(2, 1, [20])
    assert ap.dopo_un_minuto()[20] == ["lan1:t", "lan2:t", "lan3:t*"]


def test_openwrt_vlan_con_tag_mancante_si_annulla_subito(ap):
    ap.altera = lambda rete: {k: v for k, v in rete.items() if v.get("vlan") != "20"}
    with pytest.raises(drivers.ErroreDriver, match="modifica annullata, l'AP e' tornato alle VLAN di prima: porta 1, VLAN 20: assente invece di con tag"):
        ap.imposta(2, 10, [20])
    assert ap.rete == ap.originale and ap.ora.t < 10


def test_openwrt_conferma_rifiutata_non_dice_ok(ap):
    def guasto(metodo):
        if metodo == "confirm":
            raise drivers.ErroreDriver("ubus uci.confirm: codice 6")
    ap.guasto = guasto
    with pytest.raises(drivers.ErroreDriver, match="tornato alle VLAN di prima: l'AP non ha accettato la conferma"):
        ap.imposta(2, 10, [])
    assert ap.rete == ap.originale


def test_openwrt_risposta_della_conferma_persa(ap):
    vero, persa = ap.ubus, []

    def ubus(sid, ogg, metodo, args=None):
        r = vero(sid, ogg, metodo, args)
        if metodo == "confirm" and not persa:
            persa.append(1)
            raise drivers.ErroreDriver("non raggiungibile: timed out")
        return r
    ap.ubus = ubus
    ap.imposta(2, 10, [])
    assert persa and "lan2:u*" in ap.dopo_un_minuto()[10]


def test_openwrt_apply_rifiutato_dice_il_motivo(ap):
    def guasto(metodo):
        if metodo == "apply":
            raise drivers.ErroreDriver("ubus uci.apply: codice 6")
    ap.guasto = guasto
    with pytest.raises(drivers.ErroreDriver, match="VLAN di prima: ubus uci.apply: codice 6"):
        ap.imposta(2, 10, [])
    assert ap.rete == ap.originale


def test_openwrt_tagliato_fuori_torna_da_solo(ap):
    """La modifica rende l'AP irraggiungibile finche' non scatta il ripristino."""
    def guasto(metodo):
        if ap.sid_apply:
            raise OSError("timed out")
    ap.guasto = guasto
    with pytest.raises(drivers.ErroreDriver, match="tornato alle VLAN di prima: l'AP non e' piu' raggiungibile"):
        ap.imposta(2, 10, [])
    assert ap.rete == ap.originale


def test_openwrt_mai_piu_raggiungibile_dice_cosa_aveva_la_porta(ap):
    def guasto(metodo):
        if ap.scade:
            raise OSError("timed out")
    ap.guasto = guasto
    with pytest.raises(drivers.ErroreDriver) as e:
        ap.imposta(1, 10, [])
    assert "RIPRISTINO NON VERIFICATO" in str(e.value) and "VLAN 1 senza tag e 10, 20 con tag" in str(e.value)
    assert len(str(e.value)) <= 200 and ap.ora.t < 60


@pytest.fixture
def ap_senza_vlan(ap):
    """Come AP nuovo: ponte che non filtra, indirizzo e Wi-Fi sulla rete lan che sta su br-lan. Con il filtro acceso risponde solo se lan passa su br-lan.1 e il cavo (lan2) resta nella VLAN 1."""
    for k in ("v1", "v10", "v20"):
        del ap.rete[k]
    ap.rete["lan"] = {".type": "interface", "device": "br-lan", "proto": "static"}
    ap.rete["wan"] = {".type": "interface", "device": "eth1", "proto": "dhcp"}
    ap.originale = copy.deepcopy(ap.rete)

    def guasto(metodo):
        v = {x["vlan"]: x["ports"] for x in ap.rete.values() if x[".type"] == "bridge-vlan"}
        if v and not (ap.rete["lan"]["device"] == "br-lan.1" and "lan2:u*" in v.get("1", [])):
            raise OSError("timed out")
    ap.guasto = guasto
    return ap


def test_openwrt_prima_vlan_sposta_la_gestione(ap_senza_vlan):
    ap = ap_senza_vlan
    ap.imposta(2, 1, [15])
    assert ap.dopo_un_minuto() == {1: ["lan1:u*", "lan2:u*", "lan3:u*"], 15: ["lan2:t"]}
    assert ap.rete["lan"]["device"] == "br-lan.1" and ap.rete["wan"]["device"] == "eth1"
    ap.imposta(3, 15, [])   # la seconda modifica non risposta niente
    assert ap.dopo_un_minuto() == {1: ["lan1:u*", "lan2:u*"], 15: ["lan2:t", "lan3:u*"]} and ap.rete["lan"]["device"] == "br-lan.1"


def test_openwrt_cavo_fuori_dalla_gestione_torna_da_solo(ap_senza_vlan):
    with pytest.raises(drivers.ErroreDriver, match="tornato alle VLAN di prima"):
        ap_senza_vlan.imposta(2, 15, [])
    assert ap_senza_vlan.rete == ap_senza_vlan.originale


def test_openwrt_gestione_non_spostata_non_si_conferma(ap_senza_vlan):
    ap = ap_senza_vlan
    ap.guasto = lambda metodo: None
    ap.altera = lambda rete: {**rete, "lan": {**rete["lan"], "device": "br-lan"}}
    with pytest.raises(drivers.ErroreDriver, match="interfaccia lan: su br-lan invece di br-lan.1"):
        ap.imposta(2, 1, [15])
    assert ap.rete == ap.originale


def test_openwrt_restano_opzioni_e_porte_non_numerate(ap):
    ap.rete["v20"].update({"local": "0", "ports": ["lan1:t", "usb0:t"]})
    ap.imposta(2, 1, [20])
    v = next(x for x in ap.rete.values() if x.get("vlan") == "20")
    assert v["local"] == "0" and v["ports"] == ["lan1:t", "lan2:t", "usb0:t"]


def test_openwrt_senza_permesso_dice_cosa_fare(ap):
    def guasto(metodo):
        if metodo in ("add", "delete", "set"):
            raise drivers.ErroreDriver(f"ubus uci.{metodo}: codice 6")
    ap.guasto = guasto
    with pytest.raises(drivers.ErroreDriver, match="non ha il permesso.*ap/permesso-vlan.sh root@192.0.2.1") as e:
        ap.imposta(2, 10, [])
    assert len(str(e.value)) <= 200 and ap.rete == ap.originale


def test_acl_basta_per_le_vlan():
    """Ogni metodo uci che il driver chiama e' permesso dai gruppi read e vlan."""
    import json
    import re
    radice = Path(__file__).parents[2]
    acl = json.loads((radice / "app/owlnest/owlnest.acl.json").read_text())
    usati = set(re.findall(r'"uci", "(\w+)"', (radice / "tools/drivers/openwrt.py").read_text()))
    assert usati <= set(acl["owlnest-vlan"]["write"]["ubus"]["uci"]) | set(acl["owlnest-read"]["read"]["ubus"]["uci"])
    assert acl["owlnest-vlan"]["write"]["uci"] == ["network"]
