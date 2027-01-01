"""Capisce da solo quando un cavo si e' spostato, per rifare la ricerca delle porte senza che lo chieda nessuno."""
import time

CONFERME = 2          # letture uguali di fila: un cavo che balla non conta
PAUSA = 600           # s, al massimo una ricerca automatica ogni 10 minuti
VECCHIA = 6 * 3600    # s, i cavi spostati tra porte di uno switch senza notifiche si trovano rifacendo la ricerca ogni tanto


def unisci_inventario(inv: dict | None, nodi: list) -> dict | None:
    """inventario.json aggiornato con quello che i nodi Proxmox dicono di se' (tools/nodo.py). Chi ha una tabella propria non usa i cavi scritti a mano."""
    host = {h["id"]: dict(h) for h in (inv or {}).get("host") or []}
    for n in nodi:
        for h in (n or {}).get("host") or []:
            host[h["id"]] = {**host.get(h["id"], {}), **{k: v for k, v in h.items() if k != "cavi"}}
        if (n or {}).get("nodo") in host:
            host[n["nodo"]] |= {"fdb": n.get("fdb") or {}, "cavi": []}
    return {**(inv or {}), "host": list(host.values())} if host else inv


def firma(porte_ap: dict[str, list], nodi: list, apparati: set[str], prima: dict | None) -> dict:
    """{cosa: dove}: porte con un cavo di ogni AP e scheda dell'host dietro cui sta ogni apparato di rete. Chi ora tace resta dov'era."""
    out = dict(prima or {})
    out |= {f"ap:{n}": sorted(p) for n, p in porte_ap.items()}
    for n in nodi:
        for ponte, t in ((n or {}).get("fdb") or {}).items():
            out |= {f"{n.get('nodo')}:{ponte}:{m}": s for m, s in t.items() if m in apparati}
    return out


class Guardia:
    """Tiene la firma dell'ultima ricerca e dice quando rifarla."""

    def __init__(self, salvata: dict | None):
        self.vista, self.nuova, self.volte, self.avviata = salvata, None, 0, 0.0

    def da_rifare(self, f: dict, eta: float | None, ora: float | None = None) -> str:
        """Il motivo, o "" se va bene cosi'. eta: secondi dall'ultima ricerca riuscita, None se non e' mai stata fatta (non si comincia da soli)."""
        ora = time.time() if ora is None else ora
        if eta is None:
            return ""
        if self.vista is None:
            self.vista = f
        self.volte = self.volte + 1 if f == self.nuova else 1
        self.nuova = f
        if ora - self.avviata < PAUSA:
            return ""
        if f != self.vista and self.volte >= CONFERME:
            return "cavi cambiati"
        return "ricerca vecchia" if eta > VECCHIA else ""

    def fatta(self, f: dict, ora: float | None = None) -> None:
        self.vista, self.avviata = f, time.time() if ora is None else ora
