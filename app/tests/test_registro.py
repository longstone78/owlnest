import os

import pytest

from owlnest.registro import Registro


def test_cartella_scrivibile(tmp_path):
    r = Registro(tmp_path / "owlnest.db")
    r.annota(utente="u", ip="1.2.3.4", azione="prova", oggetto="x", dettagli={}, esito="ok")


def test_cartella_non_scrivibile_si_ferma_subito(tmp_path, monkeypatch):
    monkeypatch.setattr(os, "access", lambda p, m: False)
    with pytest.raises(RuntimeError, match="chown"):
        Registro(tmp_path / "owlnest.db")


def test_rinomina_ap(tmp_path):
    from fastapi import HTTPException

    from owlnest.main import valida_etichetta
    from owlnest.registro import Registro

    reg = Registro(tmp_path / "r.db")
    reg.rinomina_ap("ap-test", "Sala")
    assert reg.nomi_ap() == {"ap-test": "Sala"}
    assert valida_etichetta(" Cucina ", "lab", ["ap-test", "lab"], reg.nomi_ap()) == "Cucina"
    assert valida_etichetta("lab", "lab", ["ap-test", "lab"], reg.nomi_ap()) == ""
    with pytest.raises(HTTPException):
        valida_etichetta("sala", "lab", ["ap-test", "lab"], reg.nomi_ap())
    reg.rinomina_ap("ap-test", "")
    assert reg.nomi_ap() == {}


def test_profili_riutilizzabili(tmp_path):
    reg = Registro(tmp_path / "r.db")
    mid = reg.salva_modello(None, "Bambini", True, ["tiktok"], [])
    reg.salva_profilo("aa", "tablet", False, [], [], mid)
    p = reg.profili()["aa"]
    assert p["protezione"] and p["servizi"] == ["tiktok"] and p["modello_nome"] == "Bambini"
    reg.salva_modello(mid, "Bambini", False, [], [])  # cambiare il profilo cambia il dispositivo
    assert reg.profili()["aa"]["protezione"] is False
    reg.salva_profilo("aa", "tablet", False, [], [])
    assert reg.profili() == {}
    reg.elimina_modello(mid)
    assert reg.modelli() == {}
    Registro(tmp_path / "r.db")  # riaprire un database già migrato non fallisce


def test_nomi_vista(tmp_path):
    from owlnest.registro import Registro

    reg = Registro(tmp_path / "r.db")
    reg.imposta_nome_vista("198.51.100.7", "OMV")
    assert reg.nomi_vista() == {"198.51.100.7": "OMV"}
    reg.imposta_nome_vista("198.51.100.7", "")
    assert reg.nomi_vista() == {}
