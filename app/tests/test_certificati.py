import ssl
import subprocess

import pytest

from owlnest import certificati as c

ADESSO = 1_800_000_000


def test_stato_scadenza():
    assert c.stato_scadenza(ADESSO + 90 * 86400, ADESSO) == {"giorni": 90, "stato": "ok"}
    assert c.stato_scadenza(ADESSO + 10 * 86400, ADESSO)["stato"] == "presto"
    assert c.stato_scadenza(ADESSO - 86400, ADESSO)["stato"] == "scaduto"
    assert c.stato_scadenza(None) == {"giorni": None, "stato": "?"}


def test_riga_trust_senza_chiave_privata():
    r = {"uuid": "u1", "refid": "r1", "descr": "Web GUI TLS certificate", "commonname": "OPNsense.internal",
         "caref": "", "valid_to": str(ADESSO + 200 * 86400), "in_use": "1", "altnames_dns": "a.lan,b.lan",
         "altnames_ip": "", "prv_payload": "-----BEGIN PRIVATE KEY-----SEGRETO", "prv": "SEGRETO",
         "crt_payload": "x"}
    v = c.riga_trust(r, "cert", {}, ADESSO)
    assert "SEGRETO" not in repr(v)
    assert v["emittente"] == "se stesso" and v["in_uso"] and v["giorni"] == 200 and v["stato"] == "ok"
    assert v["nomi"] == ["a.lan", "b.lan"] and not v["modificabile"]


def test_riga_trust_emittente_e_modificabile():
    r = {"uuid": "u2", "descr": c.DESCR_CA_CASA, "caref": "ca1", "valid_to": "", "in_use": "0"}
    v = c.riga_trust(r, "ca", {"ca1": "CA X"}, ADESSO)
    assert v["emittente"] == "CA X" and v["modificabile"] and v["stato"] == "?"
    assert c.riga_trust({"uuid": "u3", "caref": "zz"}, "cert", {}, ADESSO)["emittente"] == "CA sconosciuta"


@pytest.fixture(scope="module")
def pem(tmp_path_factory):
    d = tmp_path_factory.mktemp("ca")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                    "-keyout", str(d / "k.pem"), "-out", str(d / "c.pem"), "-subj", "/CN=Prova CA", "-days", "10"],
                   check=True, capture_output=True)
    return d / "c.pem"


def test_impronta_e_info(pem):
    testo = pem.read_text()
    der = ssl.PEM_cert_to_DER_cert(testo)
    import hashlib
    assert c.impronta(testo) == hashlib.sha256(der).hexdigest()
    i = c.info_pem(str(pem))
    assert i["cn"] == "Prova CA" and i["emittente"] == "Prova CA" and i["stato"] == "presto"


def test_sonda_irraggiungibile(pem):
    r = c.sonda_tls("127.0.0.1", 1, None, str(pem), timeout=1)
    assert r["verificato"] is False and r["errore"]


class _OpnFinto:
    def __init__(self, ca, cert):
        self.dati = {"trust/ca/search": ca, "trust/cert/search": cert}

    async def rows(self, path):
        return self.dati[path]


class _ScrFinto:
    def __init__(self, ca, cert):
        self.opn = _OpnFinto(ca, cert)
        self.chiamate = []

    async def post(self, path, dati=None):
        self.chiamate.append(path)
        return {"result": "deleted"}


def test_non_toglie_ca_che_firma_certificati():
    import asyncio
    ca = [{"uuid": "ca1", "refid": "r1", "descr": c.DESCR_CA_CASA, "in_use": "0", "crt_payload": ""}]
    cert = [{"uuid": "g1", "refid": "r2", "descr": "GUI", "caref": "r1", "in_use": "1"}]
    scr = _ScrFinto(ca, cert)
    t = c.Trust(scr)
    assert asyncio.run(t.elenco())["ca"][0]["firma"] == 1
    with pytest.raises(c.ErroreAzione, match="firma 1 certificati"):
        asyncio.run(t.elimina_ca("ca1"))
    assert scr.chiamate == []
    scr.opn.dati["trust/cert/search"] = []
    asyncio.run(t.elimina_ca("ca1"))
    assert scr.chiamate == ["trust/ca/del/ca1"]
