"""Registro delle modifiche e dispositivi bloccati (SQLite, /opt/owlnest/data/owlnest.db)."""
from __future__ import annotations

import json
import os
import sqlite3
import time
from pathlib import Path


class Registro:
    def __init__(self, percorso: str | Path):
        Path(percorso).parent.mkdir(parents=True, exist_ok=True)
        # SQLite crea il journal accanto al file: con la cartella non scrivibile ogni scrittura fallirebbe più tardi
        if not os.access(Path(percorso).parent, os.W_OK):
            raise RuntimeError(f"{Path(percorso).parent} non è scrivibile dall'utente {os.getuid()}: "
                               f"sudo chown {os.getuid()} {Path(percorso).parent}")
        self.db = sqlite3.connect(str(percorso), check_same_thread=False)
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS azioni (
              id INTEGER PRIMARY KEY, ts REAL NOT NULL, utente TEXT, ip TEXT,
              azione TEXT NOT NULL, oggetto TEXT, dettagli TEXT, esito TEXT NOT NULL, errore TEXT, revisione_prima TEXT);
            CREATE TABLE IF NOT EXISTS bloccati (
              mac TEXT PRIMARY KEY, dal REAL NOT NULL, nome TEXT);
            CREATE TABLE IF NOT EXISTS profili (
              mac TEXT PRIMARY KEY, nome TEXT, protezione INTEGER NOT NULL DEFAULT 0,
              servizi TEXT NOT NULL DEFAULT '[]', orari TEXT NOT NULL DEFAULT '[]', aggiornato REAL);
            CREATE TABLE IF NOT EXISTS ap_aggiunti (
              nome TEXT PRIMARY KEY, url TEXT NOT NULL, aggiunto REAL NOT NULL);
            CREATE TABLE IF NOT EXISTS ap_nomi (
              nome TEXT PRIMARY KEY, etichetta TEXT NOT NULL);
        """)
        self.db.commit()

    def annota(self, *, utente: str, ip: str, azione: str, oggetto: str, dettagli: dict, esito: str,
               errore: str | None = None, revisione_prima: str | None = None) -> None:
        self.db.execute(
            "INSERT INTO azioni (ts, utente, ip, azione, oggetto, dettagli, esito, errore, revisione_prima) VALUES (?,?,?,?,?,?,?,?,?)",
            (time.time(), utente, ip, azione, oggetto, json.dumps(dettagli, ensure_ascii=False), esito, errore, revisione_prima))
        self.db.commit()

    def ultime(self, n: int = 100) -> list[dict]:
        cur = self.db.execute("SELECT ts, utente, ip, azione, oggetto, dettagli, esito, errore, revisione_prima FROM azioni ORDER BY id DESC LIMIT ?", (n,))
        cols = [c[0] for c in cur.description]
        return [dict(zip(cols, r)) for r in cur.fetchall()]

    def bloccati(self) -> dict[str, dict]:
        return {r[0]: {"dal": r[1], "nome": r[2]} for r in self.db.execute("SELECT mac, dal, nome FROM bloccati")}

    def blocca(self, mac: str, nome: str) -> None:
        self.db.execute("INSERT OR REPLACE INTO bloccati (mac, dal, nome) VALUES (?,?,?)", (mac, time.time(), nome))
        self.db.commit()

    def sblocca(self, mac: str) -> None:
        self.db.execute("DELETE FROM bloccati WHERE mac = ?", (mac,))
        self.db.commit()

    # --- profili di accesso (fase 4) ---
    def profili(self) -> dict[str, dict]:
        return {r[0]: {"nome": r[1], "protezione": bool(r[2]), "servizi": json.loads(r[3]), "orari": json.loads(r[4])}
                for r in self.db.execute("SELECT mac, nome, protezione, servizi, orari FROM profili")}

    def salva_profilo(self, mac: str, nome: str, protezione: bool, servizi: list[str], orari: list[dict]) -> None:
        if not protezione and not servizi and not orari:
            self.db.execute("DELETE FROM profili WHERE mac = ?", (mac,))
        else:
            self.db.execute("INSERT OR REPLACE INTO profili (mac, nome, protezione, servizi, orari, aggiornato) VALUES (?,?,?,?,?,?)",
                            (mac, nome, int(protezione), json.dumps(servizi), json.dumps(orari), time.time()))
        self.db.commit()

    # --- access point aggiunti dal pannello (fase 4) ---
    def nomi_ap(self) -> dict[str, str]:
        """Nomi scelti dall'utente per gli AP: solo per il pannello, il nome interno non cambia."""
        return dict(self.db.execute("SELECT nome, etichetta FROM ap_nomi"))

    def rinomina_ap(self, nome: str, etichetta: str) -> None:
        if etichetta:
            self.db.execute("INSERT OR REPLACE INTO ap_nomi (nome, etichetta) VALUES (?,?)", (nome, etichetta))
        else:
            self.db.execute("DELETE FROM ap_nomi WHERE nome = ?", (nome,))
        self.db.commit()

    def ap_aggiunti(self) -> list[dict]:
        return [{"nome": r[0], "url": r[1]} for r in self.db.execute("SELECT nome, url FROM ap_aggiunti ORDER BY nome")]

    def aggiungi_ap(self, nome: str, url: str) -> None:
        self.db.execute("INSERT OR REPLACE INTO ap_aggiunti (nome, url, aggiunto) VALUES (?,?,?)", (nome, url, time.time()))
        self.db.commit()
