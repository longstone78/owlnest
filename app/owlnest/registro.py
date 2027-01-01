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
            CREATE TABLE IF NOT EXISTS modelli (
              id INTEGER PRIMARY KEY, nome TEXT NOT NULL, protezione INTEGER NOT NULL DEFAULT 0,
              servizi TEXT NOT NULL DEFAULT '[]', orari TEXT NOT NULL DEFAULT '[]');
            CREATE TABLE IF NOT EXISTS nomi (
              mac TEXT PRIMARY KEY, nome TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS nomi_vista (
              chiave TEXT PRIMARY KEY, nome TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS ap_nomi (
              nome TEXT PRIMARY KEY, etichetta TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS vlan_note (
              tag INTEGER PRIMARY KEY, nota TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS wifi_roaming (
              ssid TEXT PRIMARY KEY, acceso INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS fidati (
              impronta TEXT PRIMARY KEY, utente TEXT NOT NULL, scade REAL NOT NULL);
            CREATE TABLE IF NOT EXISTS canali_automatici (
              ap TEXT NOT NULL, radio TEXT NOT NULL, canale INTEGER NOT NULL, PRIMARY KEY (ap, radio));
            CREATE TABLE IF NOT EXISTS canali_giro (
              id INTEGER PRIMARY KEY, firma TEXT NOT NULL, ts REAL NOT NULL);
        """)
        if "modello" not in [r[1] for r in self.db.execute("PRAGMA table_info(profili)")]:
            self.db.execute("ALTER TABLE profili ADD COLUMN modello INTEGER")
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

    # --- nomi liberi dei dispositivi ---
    def nomi(self) -> dict[str, str]:
        return dict(self.db.execute("SELECT mac, nome FROM nomi"))

    def imposta_nome(self, mac: str, nome: str) -> None:
        self.db.execute("INSERT OR REPLACE INTO nomi (mac, nome) VALUES (?,?)", (mac, nome))
        self.db.commit()

    # --- commenti alle VLAN: restano qui, OPNsense non c'entra ---
    def note_vlan(self) -> dict[int, str]:
        return dict(self.db.execute("SELECT tag, nota FROM vlan_note"))

    def imposta_nota_vlan(self, tag: int, nota: str) -> None:
        if nota:
            self.db.execute("INSERT OR REPLACE INTO vlan_note (tag, nota) VALUES (?,?)", (tag, nota))
        else:
            self.db.execute("DELETE FROM vlan_note WHERE tag = ?", (tag,))
        self.db.commit()

    # --- 802.11r: la scelta per ogni rete Wi-Fi, valida anche per gli access point aggiunti dopo ---
    def roaming(self) -> dict[str, bool]:
        return {s: bool(a) for s, a in self.db.execute("SELECT ssid, acceso FROM wifi_roaming")}

    def imposta_roaming(self, ssid: str, acceso: bool) -> None:
        self.db.execute("INSERT OR REPLACE INTO wifi_roaming (ssid, acceso) VALUES (?,?)", (ssid, int(acceso)))
        self.db.commit()

    # --- browser ricordati: all'accesso non chiedono il codice 2FA ---
    def fida(self, impronta: str, utente: str, scade: float) -> None:
        self.db.execute("DELETE FROM fidati WHERE scade < ?", (time.time(),))
        self.db.execute("INSERT OR REPLACE INTO fidati (impronta, utente, scade) VALUES (?,?,?)", (impronta, utente, scade))
        self.db.commit()

    def fidato(self, impronta: str) -> str | None:
        r = self.db.execute("SELECT utente FROM fidati WHERE impronta = ? AND scade > ?", (impronta, time.time())).fetchone()
        return r[0] if r else None

    def dimentica_fidati(self) -> None:
        self.db.execute("DELETE FROM fidati")
        self.db.commit()

    # --- profili di accesso (fase 4) ---
    def profili(self) -> dict[str, dict]:
        """Regole in vigore per MAC: quelle del profilo assegnato (modello), se c'è, altrimenti le sue."""
        modelli = self.modelli()
        out = {}
        for mac, nome, prot, servizi, orari, mid in self.db.execute(
                "SELECT mac, nome, protezione, servizi, orari, modello FROM profili"):
            m = modelli.get(mid)
            out[mac] = {"nome": nome, "protezione": bool(prot), "servizi": json.loads(servizi), "orari": json.loads(orari),
                        "modello": None, "modello_nome": None}
            if m:
                out[mac].update(protezione=m["protezione"], servizi=m["servizi"], orari=m["orari"], modello=mid,
                                modello_nome=m["nome"])
        return out

    def salva_profilo(self, mac: str, nome: str, protezione: bool, servizi: list[str], orari: list[dict],
                      modello: int | None = None) -> None:
        if not (protezione or servizi or orari or modello):
            self.db.execute("DELETE FROM profili WHERE mac = ?", (mac,))
        else:
            self.db.execute("INSERT OR REPLACE INTO profili (mac, nome, protezione, servizi, orari, aggiornato, modello) "
                            "VALUES (?,?,?,?,?,?,?)",
                            (mac, nome, int(protezione), json.dumps(servizi), json.dumps(orari), time.time(), modello))
        self.db.commit()

    # --- profili riutilizzabili ---
    def modelli(self) -> dict[int, dict]:
        return {r[0]: {"nome": r[1], "protezione": bool(r[2]), "servizi": json.loads(r[3]), "orari": json.loads(r[4])}
                for r in self.db.execute("SELECT id, nome, protezione, servizi, orari FROM modelli ORDER BY nome")}

    def salva_modello(self, mid: int | None, nome: str, protezione: bool, servizi: list[str], orari: list[dict]) -> int:
        cur = self.db.execute("INSERT OR REPLACE INTO modelli (id, nome, protezione, servizi, orari) VALUES (?,?,?,?,?)",
                              (mid, nome, int(protezione), json.dumps(servizi), json.dumps(orari)))
        self.db.commit()
        return cur.lastrowid

    def elimina_modello(self, mid: int) -> None:
        self.db.execute("DELETE FROM modelli WHERE id = ?", (mid,))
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

    def nomi_vista(self) -> dict[str, str]:
        """Nomi scelti dall'utente per i dispositivi (chiave = MAC, o IP, o id del nodo): solo per mostrarli, niente viene scritto sull'apparato."""
        return dict(self.db.execute("SELECT chiave, nome FROM nomi_vista"))

    def imposta_nome_vista(self, chiave: str, nome: str) -> None:
        if nome:
            self.db.execute("INSERT OR REPLACE INTO nomi_vista (chiave, nome) VALUES (?,?)", (chiave, nome))
        else:
            self.db.execute("DELETE FROM nomi_vista WHERE chiave = ?", (chiave,))
        self.db.commit()

    def ap_aggiunti(self) -> list[dict]:
        return [{"nome": r[0], "url": r[1]} for r in self.db.execute("SELECT nome, url FROM ap_aggiunti ORDER BY nome")]

    def aggiungi_ap(self, nome: str, url: str) -> None:
        self.db.execute("INSERT OR REPLACE INTO ap_aggiunti (nome, url, aggiunto) VALUES (?,?,?)", (nome, url, time.time()))
        self.db.commit()

    # --- canali scelti da owlnest: un canale diverso da questo l'ha messo l'utente ---
    def canali_automatici(self) -> dict[tuple[str, str], int]:
        return {(r[0], r[1]): r[2] for r in self.db.execute("SELECT ap, radio, canale FROM canali_automatici")}

    def salva_canale_automatico(self, ap: str, radio: str, canale: int) -> None:
        self.db.execute("INSERT OR REPLACE INTO canali_automatici (ap, radio, canale) VALUES (?,?,?)", (ap, radio, canale))
        self.db.commit()

    def canali_giro(self) -> tuple[str, float]:
        """(AP con reti in comune, quando) dell'ultimo controllo dei canali."""
        return self.db.execute("SELECT firma, ts FROM canali_giro WHERE id = 1").fetchone() or ("", 0.0)

    def salva_canali_giro(self, firma: str, ts: float) -> None:
        self.db.execute("INSERT OR REPLACE INTO canali_giro (id, firma, ts) VALUES (1,?,?)", (firma, ts))
        self.db.commit()
