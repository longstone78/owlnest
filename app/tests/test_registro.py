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
