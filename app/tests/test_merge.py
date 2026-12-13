from datetime import datetime, timezone
import pytest
from owlnest.merge import unisci_dispositivi, qualita_segnale, banda, norm_mac

ADDESSO = datetime(2026, 12, 6, tzinfo=timezone.utc)

def test_unisci_dispositivi_wifi_lan_arp():
    leases = [{"hwaddr": "AA:BB:CC:DD:EE:FF", "hostname": "tel", "address": "192.168.1.10", "if_descr": "LAN"}]
    arp = [{"mac": "AA:BB:CC:DD:EE:FF", "ip": "192.168.1.10", "intf_description": "LAN", "expired": False}]
    wifi_clients = [{"mac": "AA:BB:CC:DD:EE:FF", "ap": "ap1", "signal": -60}]
    
    result = unisci_dispositivi(
        leases=leases,
        static_hosts=[],
        arp=arp,
        discovery=[],
        wifi_clients=wifi_clients,
        adesso=ADDESSO
    )
    
    assert len(result) == 1
    dev = result[0]
    assert dev["online"] is True
    assert dev["connessione"] == "wifi"
    assert dev["nome"] == "tel"
    assert dev["wifi"]["ap"] == "ap1"

def test_static_hosts_vince_sul_lease():
    leases = [{"hwaddr": "AA:BB:CC:DD:EE:FF", "hostname": "tel", "address": "192.168.1.10"}]
    static_hosts = [{"hwaddr": "AA:BB:CC:DD:EE:FF", "host": "NAS", "ip": "192.168.1.10"}]
    
    result = unisci_dispositivi(
        leases=leases,
        static_hosts=static_hosts,
        arp=[],
        discovery=[],
        wifi_clients=[],
        adesso=ADDESSO
    )
    
    assert len(result) == 1
    assert result[0]["nome"] == "NAS"

def test_arp_wan_ignorato():
    arp = [{"mac": "AA:BB:CC:DD:EE:FF", "ip": "192.168.1.10", "intf_description": "WAN", "expired": False}]
    
    result = unisci_dispositivi(
        leases=[],
        static_hosts=[],
        arp=arp,
        discovery=[],
        wifi_clients=[],
        adesso=ADDESSO
    )
    
    assert len(result) == 0

def test_discovery_storico_e_ipv6():
    # 40 giorni prima di 2026-12-06 è 2026-11-01. 2026-11-26 è 10 giorni prima.
    discovery_old = [{"ether_address": "AA:BB:CC:DD:EE:FF", "ip_address": "192.168.1.10", "last_seen": "2026-11-01T10:00:00Z", "interface_name": "LAN"}]
    discovery_recent = [{"ether_address": "AA:BB:CC:DD:EE:FF", "ip_address": "192.168.1.10", "last_seen": "2026-11-26T10:00:00Z", "interface_name": "LAN"}]
    discovery_ipv6 = [{"ether_address": "AA:BB:CC:DD:EE:FF", "ip_address": "2001:db8::1", "last_seen": "2026-11-26T10:00:00Z", "interface_name": "LAN"}]
    
    # Caso 1: Solo vecchio -> escluso
    result_old = unisci_dispositivi(
        leases=[],
        static_hosts=[],
        arp=[],
        discovery=discovery_old,
        wifi_clients=[],
        adesso=ADDESSO
    )
    assert len(result_old) == 0
    
    # Caso 2: Recente -> incluso, offline
    result_recent = unisci_dispositivi(
        leases=[],
        static_hosts=[],
        arp=[],
        discovery=discovery_recent,
        wifi_clients=[],
        adesso=ADDESSO
    )
    assert len(result_recent) == 1
    assert result_recent[0]["online"] is False
    
    # Caso 3: IPv6 -> ignorato
    result_ipv6 = unisci_dispositivi(
        leases=[],
        static_hosts=[],
        arp=[],
        discovery=discovery_ipv6,
        wifi_clients=[],
        adesso=ADDESSO
    )
    assert len(result_ipv6) == 0

def test_wifi_ap_segnale_piu_forte():
    wifi_clients = [
        {"mac": "AA:BB:CC:DD:EE:FF", "ap": "ap_debole", "signal": -70},
        {"mac": "AA:BB:CC:DD:EE:FF", "ap": "ap_forte", "signal": -50}
    ]
    
    result = unisci_dispositivi(
        leases=[],
        static_hosts=[],
        arp=[],
        discovery=[],
        wifi_clients=wifi_clients,
        adesso=ADDESSO
    )
    
    assert len(result) == 1
    assert result[0]["wifi"]["ap"] == "ap_forte"

def test_mac_normalizzazione():
    leases = [{"hwaddr": "AA:BB:CC:DD:EE:FF", "hostname": "tel"}]
    arp = [{"mac": "aa:bb:cc:dd:ee:ff", "ip": "192.168.1.10", "intf_description": "LAN", "expired": False}]
    
    result = unisci_dispositivi(
        leases=leases,
        static_hosts=[],
        arp=arp,
        discovery=[],
        wifi_clients=[],
        adesso=ADDESSO
    )
    
    assert len(result) == 1
    assert result[0]["mac"] == "aa:bb:cc:dd:ee:ff"

def test_ordine_online_prima():
    leases_offline = [{"hwaddr": "AA:BB:CC:DD:EE:01", "hostname": "b_offline", "address": "192.168.1.1"}]
    arp_online = [{"mac": "AA:BB:CC:DD:EE:02", "ip": "192.168.1.2", "intf_description": "LAN", "expired": False, "hostname": "a_online"}]
    
    result = unisci_dispositivi(
        leases=leases_offline,
        static_hosts=[],
        arp=arp_online,
        discovery=[],
        wifi_clients=[],
        adesso=ADDESSO
    )
    
    assert len(result) == 2
    assert result[0]["online"] is True
    assert result[0]["nome"] == "a_online"
    assert result[1]["online"] is False
    assert result[1]["nome"] == "b_offline"

def test_qualita_segnale():
    assert qualita_segnale(-50) == 4
    assert qualita_segnale(-66) == 2
    assert qualita_segnale(-90) == 0
    assert qualita_segnale(None) == 0

def test_banda():
    assert banda(2412) == "2,4 GHz"
    assert banda(5180) == "5 GHz"
    assert banda(5955) == "6 GHz"


def test_nome_da_dns_inverso():
    arp = [{"mac": "aa:aa:aa:aa:aa:01", "ip": "192.168.50.9", "intf_description": "LAN", "expired": False, "manufacturer": "Acme"},
           {"mac": "aa:aa:aa:aa:aa:02", "ip": "192.168.50.10", "intf_description": "LAN", "expired": False, "manufacturer": "Acme"}]
    r = unisci_dispositivi(leases=[], static_hosts=[], arp=arp, discovery=[], wifi_clients=[],
                           nomi_dns={"192.168.50.9": "stampante.internal", "192.168.50.10": "192.168.50.10"}, adesso=ADDESSO)
    nomi = {x["mac"]: x["nome"] for x in r}
    assert nomi["aa:aa:aa:aa:aa:01"] == "stampante"
    assert nomi["aa:aa:aa:aa:aa:02"] == "Acme"


def test_host_statico_senza_mac_per_ip():
    arp = [{"mac": "aa:aa:aa:aa:aa:03", "ip": "192.168.50.13", "intf_description": "LAN", "expired": False, "manufacturer": "Acme"}]
    hosts = [{"host": "owlnest", "ip": "192.168.50.13", "hwaddr": ""}]
    r = unisci_dispositivi(leases=[], static_hosts=hosts, arp=arp, discovery=[], wifi_clients=[], adesso=ADDESSO)
    assert [x["nome"] for x in r] == ["owlnest"]


def test_stesso_ap_nome_mac_openwisp():
    from owlnest.main import _stesso_ap
    d = {"nome": "74:42:7F:27:E7:97"}
    assert _stesso_ap(d, "OpenWrt", {"hostname": "74-42-7F-27-E7-97"})
    assert _stesso_ap({"nome": "ap-nuovo"}, "ap-nuovo", {})
    assert not _stesso_ap(d, "OpenWrt", {"hostname": "ap-test"})
