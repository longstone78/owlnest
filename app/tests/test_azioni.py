import pytest

from owlnest import totp
from owlnest.azioni import ErroreAzione, nome_dns, nome_host, valida_ip_lan, valida_mac, valida_nome_libero

RFC = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"  # "12345678901234567890" in base32 (RFC 6238)


def test_totp_vettori_rfc6238():
    assert totp.codice(RFC, 59) == "287082"
    assert totp.codice(RFC, 1111111109) == "081804"
    assert totp.codice(RFC, 2000000000) == "279037"


def test_totp_finestra_e_formato():
    assert totp.verifica(RFC, "287082", t=59 + 30)  # periodo successivo: ancora accettato
    assert not totp.verifica(RFC, "287082", t=59 + 90)
    assert not totp.verifica(RFC, "28708", t=59)
    assert not totp.verifica(RFC, "abcdef", t=59)


def test_totp_segreto_nuovo_e_uri():
    s = totp.nuovo_segreto()
    assert len(s) == 32
    assert totp.verifica(s, totp.codice(s))
    assert totp.uri(s, "admin").startswith("otpauth://totp/owlnest:admin?secret=")


def test_valida_mac():
    assert valida_mac(" AA:BB:CC:DD:EE:FF ") == "aa:bb:cc:dd:ee:ff"
    for m in ("aa:bb:cc:dd:ee", "aa-bb-cc-dd-ee-ff", "", "zz:bb:cc:dd:ee:ff"):
        with pytest.raises(ErroreAzione):
            valida_mac(m)


def test_nome_libero_e_nome_dns():
    assert valida_nome_libero("  Tivù   della sala ") == "Tivù della sala"
    for n in ("", "   ", "a" * 64, "x\x00y"):
        with pytest.raises(ErroreAzione):
            valida_nome_libero(n)
    assert nome_dns("Tivù della sala", set()) == "Tivu-della-sala"
    assert nome_dns("Tivù della sala", {"tivu-della-sala", "Tivu-della-sala-2"}) == "Tivu-della-sala-3"
    with pytest.raises(ErroreAzione):
        nome_dns("📺", set())


def test_il_nome_di_rete_esistente_resta():
    hosts = [{"hwaddr": "AA:BB", "host": "nas01"}, {"hwaddr": "cc", "host": "stampante"}]
    assert nome_host("", hosts, "aa:bb", "NAS di casa") == "nas01"
    assert nome_host("nas01", hosts, "aa:bb", "NAS di casa") == "nas01"
    assert nome_host("archivio", hosts, "aa:bb", "NAS di casa") == "archivio"
    assert nome_host("stampante", hosts, "aa:bb", "x") == "stampante-2"
    assert nome_host("", hosts, "dd", "NAS di casa") == "NAS-di-casa"


def test_valida_ip_lan():
    assert valida_ip_lan("192.168.50.40", "192.168.50.1/24") == "192.168.50.40"
    for ip in ("192.168.1.40", "192.168.50.0", "192.168.50.255", "x", "fd00::1"):
        with pytest.raises(ErroreAzione):
            valida_ip_lan(ip, "192.168.50.1/24")
