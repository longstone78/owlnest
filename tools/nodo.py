#!/usr/bin/env python3
"""Un nodo Proxmox racconta da solo a owlnest chi ospita e quali MAC vede dietro ogni sua scheda di rete.

Il ponte di un host e' uno switch: la sua tabella (`bridge fdb`) dice a quale scheda e' attaccato ogni apparato, quindi i cavi non si dichiarano a mano.
Gira come root sul nodo, solo in lettura. Scrive il file quando qualcosa cambia, e comunque ogni 5 minuti.

  nodo.py --file /var/lib/owlnest-nodo.json --invia root@192.0.2.10:/opt/owlnest/data/nodo-NOME.json
"""
import argparse, json, socket, subprocess, sys, time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from ascolta_annunci import salva
from inventario import nodo_proxmox, pvesh

GIRO, INVENTARIO = 30, 300   # secondi


def fisiche(net: Path = Path("/sys/class/net")) -> dict:
    """{interfaccia: scheda fisica}: le schede vere e le loro sotto-interfacce VLAN."""
    vere = {p.name for p in net.iterdir() if (p / "device").exists()}
    out = {n: n for n in vere}
    for p in net.iterdir():
        for giu in p.glob("lower_*"):
            if giu.name[6:] in vere and not (p / "bridge").exists() and not (p / "bonding").exists():
                out[p.name] = giu.name[6:]
    return out


def tabella(righe: list, fis: dict) -> dict:
    """{ponte: {mac: scheda}} da `bridge -j fdb show`, senza gli indirizzi propri."""
    out: dict = {}
    for r in righe:
        if r.get("ifname") in fis and r.get("master") and r.get("state") != "permanent" and "self" not in (r.get("flags") or []):
            out.setdefault(r["master"], {})[r["mac"].lower()] = fis[r["ifname"]]
    return out


def main() -> None:
    a = argparse.ArgumentParser()
    a.add_argument("--file", required=True)
    a.add_argument("--invia", default="")
    a.add_argument("--una-volta", action="store_true")
    o = a.parse_args()
    io, host, letto, inviato, prima = socket.gethostname().split(".")[0], [], 0.0, 0.0, None
    while True:
        try:
            if time.time() - letto > INVENTARIO:
                guests = pvesh("/cluster/resources", "--type", "vm")
                host, letto = [nodo_proxmox(n["node"], guests) for n in pvesh("/nodes") if n.get("status") == "online"], time.time()
            fdb = tabella(json.loads(subprocess.run(["bridge", "-j", "fdb", "show"], capture_output=True, text=True, check=True).stdout), fisiche())
            ora = {"host": host, "nodo": io, "fdb": fdb}
            if ora != prima or time.time() - inviato > INVENTARIO:
                if salva(Path(o.file), {**ora, "quando": time.time()}, o.invia) is not None:
                    prima, inviato = ora, time.time()
        except Exception as e:   # noqa: BLE001 - un giro andato male non ferma i successivi
            print(f"{type(e).__name__}: {e}", file=sys.stderr, flush=True)
        if o.una_volta:
            return
        time.sleep(GIRO)


if __name__ == "__main__":
    main()
