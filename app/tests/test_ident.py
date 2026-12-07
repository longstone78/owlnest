"""OWLNEST_ID: the names owlnest leaves on OPNsense, OpenWrt and OpenWISP follow it."""
import os
import subprocess
import sys
from pathlib import Path

import pytest

CODICE = """
from owlnest import azioni, certificati, config, controllo, main, servizi, wifi
print(azioni.ALIAS_BLOCCATI, '|', azioni.DESCR_REGOLA.split(':')[0], '|', certificati.PREFISSO,
      '|', servizi.PREFISSO_INOLTRO, '|', controllo.NOME_ADGUARD, '|', wifi.GRUPPO_WIFI, '|', main.K_ssid,
      '|', main.K_ospiti_key, '|', main.TEMPLATE_OSPITI)
acl = config.adatta((main.BASE / 'owlnest.acl.json').read_text())
print('owlnest' in acl, f'/etc/{config.ident()}/firmware.sh' in acl, f'"{config.ident()}-act"' in acl)
"""


def _esegui(ident):
    env = {**os.environ, "OWLNEST_HOME": "/tmp", "OWLNEST_DB": ":memory:"}
    env.pop("OWLNEST_ID", None)
    if ident:
        env["OWLNEST_ID"] = ident
    r = subprocess.run([sys.executable, "-c", CODICE], env=env, capture_output=True, text=True,
                       cwd=Path(__file__).parent.parent)
    assert r.returncode == 0, r.stderr
    return r.stdout.splitlines()


def test_predefinito():
    nomi, acl = _esegui(None)
    assert nomi == ("owlnest_bloccati | owlnest | owlnest:  | owlnest:  | owlnest {mac} | owlnest Wi-Fi | owlnest_ssid"
                    " | owlnest_ospiti_key | owlnest Guest")
    assert acl == "True True True"


def test_nome_vecchio():
    nomi, acl = _esegui("net-hub")
    assert nomi == ("nethub_bloccati | net-hub | net-hub:  | net-hub:  | net-hub {mac} | net-hub Wi-Fi | nethub_ssid"
                    " | nethub_ospiti_key | net-hub Guest")
    assert acl == "False True True"


def test_nome_non_valido():
    with pytest.raises(AssertionError):
        _esegui("net hub; rm")
