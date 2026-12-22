#!/usr/bin/env python3
"""Inventario degli host di virtualizzazione per la mappa di owlnest: chi ospita cosa.

Gira come root su un nodo Proxmox (usa `pvesh`, vede tutto il cluster) e stampa JSON su stdout.
Un host Linux/KVM che non e' Proxmox si aggiunge con --linux; i cavi che il software non puo' leggere
si dichiarano con --cavo (li hai misurati o li vedi a occhio: la mappa li mostra come dichiarati).

  inventario.py --linux nas=utente@192.0.2.20:/percorso/chiave:br0:enp5s0 \
      --annida nodo2=nas --cavo nodo1.nic0=switch1:1 --cavo nas.enp5s0=switch1:4 --cavo nodo1.nic1=switch2 \
      --nome 52:54:00:aa:bb:cc=macOS | ssh owlnest 'cat > /opt/owlnest/data/inventario.json'
"""
import argparse, json, re, subprocess, sys


def pvesh(*a):
    return json.loads(subprocess.run(["pvesh", "get", *a, "--output-format", "json"], capture_output=True, text=True, check=True).stdout)


def reti(conf: dict) -> list:
    out = []
    for k, v in sorted(conf.items()):
        if re.fullmatch(r"net\d+", k):
            kv = dict(p.split("=", 1) for p in v.split(",") if "=" in p)
            mac = kv.get("hwaddr") or next((x for x in kv.values() if re.fullmatch(r"(?i)([0-9a-f]{2}:){5}[0-9a-f]{2}", x)), "")
            out.append({"nome": k, "mac": mac.lower(), "bridge": kv.get("bridge", ""), "ip": kv.get("ip", "").split("/")[0], "tag": kv.get("tag", "")})
    return out


def nodo_proxmox(nodo: str, guests: list) -> dict:
    br = [i for i in pvesh(f"/nodes/{nodo}/network") if i.get("type") == "bridge"]
    ip = next((i["address"] for i in br if i.get("address")), "")
    nic = [{"nome": p, "bridge": b["iface"], "esterno": not b.get("address")} for b in br for p in (b.get("bridge_ports") or "").split()]
    g = [{"id": r["vmid"], "nome": r.get("name", ""), "tipo": r["type"], "stato": r["status"],
          "nic": reti(pvesh(f"/nodes/{nodo}/{r['type']}/{r['vmid']}/config"))} for r in guests if r["node"] == nodo]
    return {"id": nodo, "nome": nodo, "ip": ip, "tipo": "proxmox", "nic": nic, "guest": g, "cavi": []}


def host_linux(spec: str, nomi: dict) -> dict:
    nome, resto = spec.split("=", 1)
    utente_ip, chiave, bridge, nic = resto.rsplit(":", 3)
    r = subprocess.run(["ssh", "-i", chiave, "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", utente_ip,
                        "ps -eo args | grep '[q]emu-system' | grep -oE 'mac=[0-9a-fA-F:]+' ; echo ---; docker ps -q 2>/dev/null | wc -l"],
                       capture_output=True, text=True, check=True).stdout
    macs, _, n_docker = r.partition("---")
    g = [{"id": i, "nome": nomi.get(m[4:].lower(), f"VM qemu {i + 1}"), "tipo": "qemu", "stato": "running",
          "nic": [{"nome": "net0", "mac": m[4:].lower(), "bridge": bridge, "ip": ""}]} for i, m in enumerate(macs.split())]
    h = {"id": nome, "nome": nome, "ip": utente_ip.split("@")[-1], "tipo": "linux", "nic": [{"nome": nic, "bridge": bridge, "esterno": False}],
         "guest": g, "cavi": []}
    if n_docker.strip() not in ("", "0"):
        h["servizi"] = {"docker": int(n_docker)}
    return h


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--linux", action="append", default=[])
    ap.add_argument("--annida", action="append", default=[], help="ospitato=ospitante")
    ap.add_argument("--cavo", action="append", default=[], help="host.nic=switch[:porta]")
    ap.add_argument("--nome", action="append", default=[], help="mac=nome di una VM")
    a = ap.parse_args()
    nomi = {k.lower(): v for k, v in (x.split("=", 1) for x in a.nome)}
    guests = pvesh("/cluster/resources", "--type", "vm")
    hosts = [nodo_proxmox(n["node"], guests) for n in pvesh("/nodes")] + [host_linux(s, nomi) for s in a.linux]
    per_id = {h["id"]: h for h in hosts}
    for x in a.annida:
        k, v = x.split("=", 1)
        per_id[k]["ospitato_da"] = v
    for x in a.cavo:
        sx, dest = x.split("=", 1)
        h, nic = sx.split(".", 1)
        sw, _, porta = dest.partition(":")
        per_id[h]["cavi"].append({"nic": nic, "switch": sw, "porta": int(porta) if porta else None})
    json.dump({"host": hosts}, sys.stdout, ensure_ascii=False)


if __name__ == "__main__":
    main()
