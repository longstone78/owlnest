import os

from owlnest import config
from owlnest.crea_admin import hash_password


def test_hash_password_accettato_dal_login(monkeypatch):
    from owlnest import main
    monkeypatch.setenv("OWLNEST_ADMIN_HASH", hash_password("una password lunga"))
    assert main.verifica_password("una password lunga")
    assert not main.verifica_password("sbagliata")


def test_valori_predefiniti(monkeypatch):
    for k in list(os.environ):
        if k.startswith(("OWLNEST_", "OPENWISP_", "OPNSENSE_")):
            monkeypatch.delenv(k)
    monkeypatch.setenv("OWLNEST_HOME", "/srv/hub")
    monkeypatch.setenv("OPNSENSE_URL", "https://fw.home.arpa")
    monkeypatch.setenv("OPENWISP_URL", "https://api.ow.home.arpa")
    assert str(config.conf_ap()) == "/srv/hub/aps.json" and config.db() == "/srv/hub/data/owlnest.db"
    assert config.ca_casa() == "/srv/hub/ca.pem" and config.opnsense_ca() is True
    assert config.dns_prova() == "fw.home.arpa"
    assert config.openwisp_agent_url() == "https://api.ow.home.arpa"
    assert config.openwisp_dominio_rebind() == "api.ow.home.arpa"
    monkeypatch.setenv("OWLNEST_URL", "https://hub.home.arpa:8443")
    monkeypatch.setenv("OWLNEST_TLS_PROBE_HOST", "caddy")
    assert config.sonda_se_stesso() == ("caddy", 8443, "hub.home.arpa")
    assert config.url_per_ap() == "https://hub.home.arpa:8443"
