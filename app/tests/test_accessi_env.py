import pytest

from owlnest import accessi_env as a


def test_salva_aggiunge_sostituisce_e_non_tocca_il_resto(tmp_path):
    f = tmp_path / ".env"
    f.write_text("PIPPO=1\nACCESSO_1_IP='198.51.100.5'\nACCESSO_1_DRIVER=''\nACCESSO_1_UTENTE='u'\nACCESSO_1_PASSWORD='vecchia'\n")
    assert a.salva(f, "198.51.100.6", "openwrt", "root", "p w#1$") == 2
    assert a.salva(f, "198.51.100.5", "zyxel-xgs", "", "nuova") == 1   # stesso IP: sostituisce
    v = a.leggi(f)
    assert [(x["ip"], x["driver"], x["utente"], x["password"]) for x in v] == [("198.51.100.5", "zyxel-xgs", "", "nuova"), ("198.51.100.6", "openwrt", "root", "p w#1$")]
    assert f.read_text().startswith("PIPPO=1\n") and f.read_text().count("ACCESSO_1_") == 4


def test_valori_pericolosi_rifiutati(tmp_path):
    f = tmp_path / ".env"
    f.write_text("A=1\n")
    for brutto in ("x\nPIPPO=2", "x'y", "x\r"):
        with pytest.raises(ValueError):
            a.salva(f, "198.51.100.5", "", "u", brutto)
    assert f.read_text() == "A=1\n"
    assert a.leggi(tmp_path / "manca") == []
