import pytest
from owlnest.servizi import (
    valida_porta,
    valida_descrizione,
    valida_nome_vpn,
    porte_di,
    protocolli_di,
    prossimo_ip_vpn,
    conf_wireguard,
    qr_svg,
)
from owlnest.azioni import ErroreAzione


def test_valida_porta_ok():
    assert valida_porta('8080') == 8080


def test_valida_porta_errore_zero():
    with pytest.raises(ErroreAzione):
        valida_porta('0')


def test_valida_porta_errore_eccessiva():
    with pytest.raises(ErroreAzione):
        valida_porta('70000')


def test_valida_porta_errore_non_numerica():
    with pytest.raises(ErroreAzione):
        valida_porta('abc')


def test_valida_porta_errore_none():
    with pytest.raises(ErroreAzione):
        valida_porta(None)


def test_valida_descrizione_spazi_multipli():
    assert valida_descrizione("  hello   world  ") == "hello world"


def test_valida_descrizione_errore_vuota():
    with pytest.raises(ErroreAzione):
        valida_descrizione("")


def test_valida_descrizione_errore_lunga():
    with pytest.raises(ErroreAzione):
        valida_descrizione("a" * 61)


def test_valida_descrizione_errore_caratteri_speciali():
    with pytest.raises(ErroreAzione):
        valida_descrizione("test <script>")


def test_valida_nome_vpn_spazi_trattini():
    assert valida_nome_vpn("my vpn name") == "my-vpn-name"


def test_valida_nome_vpn_errore_trattino_iniziale():
    with pytest.raises(ErroreAzione):
        valida_nome_vpn("-x")


def test_valida_nome_vpn_errore_lunghezza():
    with pytest.raises(ErroreAzione):
        valida_nome_vpn("a" * 33)


def test_porte_di_singola():
    assert porte_di('443') == {443}


def test_porte_di_intervallo():
    assert porte_di('1000-1002') == {1000, 1001, 1002}


def test_porte_di_intervallo_invertito():
    assert porte_di('1002:1000') == {1000, 1001, 1002}


def test_porte_di_alias():
    assert porte_di('alias') == set()


def test_porte_di_vuota():
    assert porte_di('') == set()


def test_protocolli_di_vuoto():
    assert protocolli_di('') == {'tcp', 'udp'}


def test_protocolli_di_tcp_udp():
    assert protocolli_di('tcp/udp') == {'tcp', 'udp'}


def test_protocolli_di_udp():
    assert protocolli_di('udp') == {'udp'}


def test_prossimo_ip_vpn_ok():
    assert prossimo_ip_vpn('10.10.10.0/24', ['10.10.10.1/32', '10.10.10.2/32', '10.10.10.0/24']) == '10.10.10.3/32'


def test_prossimo_ip_vpn_errore_rete_piena():
    with pytest.raises(ErroreAzione):
        prossimo_ip_vpn('10.0.0.0/30', ['10.0.0.1/32', '10.0.0.2/32'])


def test_conf_wireguard_senza_dns():
    conf = conf_wireguard(
        privkey="priv",
        indirizzo="10.0.0.1/32",
        dns="",
        server_pubkey="pub",
        psk="psk",
        endpoint="h:1",
        allowed_ips="0.0.0.0/0"
    )
    assert "DNS =" not in conf
    assert "Endpoint = h:1" in conf
    assert "AllowedIPs = 0.0.0.0/0" in conf


def test_conf_wireguard_con_dns():
    conf = conf_wireguard(
        privkey="priv",
        indirizzo="10.0.0.1/32",
        dns="8.8.8.8",
        server_pubkey="pub",
        psk="psk",
        endpoint="h:1",
        allowed_ips="0.0.0.0/0"
    )
    assert "DNS = 8.8.8.8" in conf
    assert "Endpoint = h:1" in conf
    assert "AllowedIPs = 0.0.0.0/0" in conf


def test_qr_svg():
    result = qr_svg("test")
    assert "<svg" in result
