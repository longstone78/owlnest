"""Reti Wi‑Fi aggiuntive su VLAN, assegnate AP per AP: una rete = un template OpenWISP "<ident> Rete: …".

L'AP fa solo da ponte (br-lan.<vlan> → SSID): VLAN, DHCP e regole firewall si fanno sul router,
le porte degli switch vanno taggate a mano. I valori (SSID, password) sono scritti nel template,
non in variabili: OpenWISP unisce i default_values di tutti i template di un AP.
"""
from __future__ import annotations

import copy
import hashlib
import re
from collections import Counter

from . import config
from .azioni import ErroreAzione
from .wifi import BANDE, applica_opzioni, leggi_opzioni, roaming_veloce, valida_chiave, valida_opzioni, valida_ssid

PREFISSO = f"{config.ident()} Rete: "


def _base(vlan: int) -> str:
    return f"{config.ident_var()[:8]}{vlan}"  # br-<base> non supera i 15 caratteri di Linux


def dominio(ssid: str, vlan: int | None) -> str:
    """Il mobility domain di 802.11r: lo stesso su tutti gli AP che trasmettono la rete."""
    return f"{0x1000 + vlan:04x}" if vlan else hashlib.sha256(ssid.encode()).hexdigest()[:4]


def valida_vlan(v) -> int:
    try:
        n = int(v)
    except (TypeError, ValueError):
        n = 0
    if not 2 <= n <= 4094:
        raise ErroreAzione("VLAN: un numero da 2 a 4094")
    return n


def costruisci(ssid: str, chiave: str, vlan: int | None, isola: bool) -> dict:
    """Configurazione netjsonconfig di una rete: ponte senza IP su br-lan.<vlan> e SSID su entrambe le radio.
    Senza VLAN (rete importata da un AP) l'SSID sta sulla LAN, senza ponte proprio."""
    impronta = hashlib.sha256(ssid.encode()).hexdigest()
    net = _base(vlan) if vlan else f"{config.ident_var()[:6]}i{impronta[:5]}"
    radio = [{"name": f"{net}g{i}", "type": "wireless", "wireless": {
        "mode": "access_point", "ssid": ssid, "radio": f"radio{i}", "network": [net if vlan else "lan"], "isolate": bool(isola),
        "encryption": {"protocol": "wpa2_personal", "cipher": "ccmp", "key": chiave},
        "ieee80211r": False, "ft_psk_generate_local": True, "ft_over_ds": False,
        "mobility_domain": dominio(ssid, vlan)}} for i in (0, 1)]
    if not vlan:
        return {"interfaces": radio}
    return {"interfaces": [{"name": net, "type": "bridge", "network": net, "bridge_members": [f"br-lan.{vlan}"]}, *radio]}


def opzioni_roaming(dom: str, sicurezza: str, acceso: bool = True) -> dict[str, str]:
    """802.11r come opzioni UCI di una sezione wifi-iface (vedi wifi.roaming_veloce)."""
    if not acceso:
        return {"ieee80211r": "0"}
    return {"ieee80211r": "1", "mobility_domain": dom, "ft_over_ds": "0", "ft_psk_generate_local": "1" if sicurezza == "wpa2" else "0"}


def costruisci_multi(ssid: str, chiavi: dict[int, str], o: dict) -> dict:
    """Configurazione di una rete con più password, ognuna nella sua VLAN (wifi-station + wifi-vlan).
    netjsonconfig non le conosce: le sezioni UCI si scrivono nella lista "wireless", i ponti come sempre."""
    impronta = hashlib.sha256(ssid.encode()).hexdigest()
    sigla = f"{config.ident_var()[:6]}m{impronta[:5]}"
    ponti = [{"name": _base(v), "type": "bridge", "network": _base(v), "bridge_members": [f"br-lan.{v}"]} for v in chiavi]
    voci: list[dict] = []
    for i in (0, 1):
        sez = f"wifi_{sigla}g{i}"
        voci.append({"config_name": "wifi-iface", "config_value": sez, "device": f"radio{i}", "mode": "ap", "ssid": ssid,
                     # l'interfaccia di ogni VLAN si chiama <ifname>-<name>: in tutto al massimo 15 caratteri
                     "ifname": f"m{impronta[:4]}{i}", "encryption": "psk2+ccmp", "dynamic_vlan": "1",
                     **opzioni_roaming(dominio(ssid, None), "wpa2", o.get("roaming", False)),
                     "hidden": "1" if o["nascosta"] else "0", "isolate": "1" if o["isola"] else "0",
                     "disabled": "1" if f"radio{i}" in BANDE[o["banda"]] else "0"})
        for v, chiave in chiavi.items():
            voci.append({"config_name": "wifi-vlan", "config_value": f"{sez}_vlan{v}", "iface": sez,
                         # netjsonconfig fonde le voci con lo stesso "name", anche di reti diverse: deve essere unico
                         "name": f"{v}{'ab'[i]}{impronta[:3]}", "vid": str(v), "network": _base(v)})
            voci.append({"config_name": "wifi-station", "config_value": f"{sez}_sta{v}", "iface": sez, "vid": str(v), "key": chiave})
    return {"interfaces": ponti, "wireless": voci}


def _voci(t: dict, tipo: str) -> list[dict]:
    return [x for x in (t.get("config") or {}).get("wireless", []) if x.get("config_name") == tipo]


def chiavi_di(t: dict) -> dict[int | None, str]:
    """{vlan: password} di una rete: la VLAN è None se la password è una sola."""
    return {int(x["vid"]): x["key"] for x in _voci(t, "wifi-station")} or {None: chiave_di(t)}


def leggi(t: dict) -> dict:
    """Dal template OpenWISP ai dati della rete (senza la password). "vlans" c'è solo se ogni VLAN ha la sua password."""
    if multi := _voci(t, "wifi-iface"):
        spente = {x["device"] for x in multi if x.get("disabled") == "1"}
        return {"id": t["id"], "ssid": multi[0]["ssid"], "vlan": None, "vlans": sorted(chiavi_di(t)),
                "isola": multi[0].get("isolate") == "1", "nascosta": multi[0].get("hidden") == "1", "sicurezza": "wpa2",
                "roaming": multi[0].get("ieee80211r") == "1",
                "banda": next((k for k, v in BANDE.items() if set(v) == spente), "")}
    ifs = (t.get("config") or {}).get("interfaces", [])
    ponte = next((i for i in ifs if i.get("type") == "bridge"), None)
    w = next(i for i in ifs if i.get("type") == "wireless")["wireless"]
    return {"id": t["id"], "ssid": w["ssid"], "vlan": int(ponte["bridge_members"][0].rsplit(".", 1)[1]) if ponte else None,
            "isola": bool(w.get("isolate")), "roaming": bool(w.get("ieee80211r")), **leggi_opzioni(t["config"])}


def chiave_di(t: dict) -> str:
    return next(i for i in t["config"]["interfaces"] if i.get("type") == "wireless")["wireless"]["encryption"]["key"]


async def elenco(ow) -> list[dict]:
    return [t for t in await ow._tutti("controller/template/") if t.get("name", "").startswith(PREFISSO)]


CIFRATURE = {"psk2": "wpa2", "psk-mixed": "wpa2", "sae-mixed": "wpa2/3", "sae": "wpa3"}


def _vlan_uci(rete: dict, nome) -> int | None:
    """La VLAN su cui un'interfaccia dell'AP fa da ponte (eth0.10, o un ponte con la porta lan1.10); None se non è una sola."""
    nome = nome[0] if isinstance(nome, list) and len(nome) == 1 else nome
    dev = (rete.get(nome) or {}).get("device") if isinstance(nome, str) else None
    if not dev:
        return None
    porte = next((x.get("ports") or [] for x in rete.values() if x.get(".type") == "device" and x.get("name") == dev), [])
    porte = [porte] if isinstance(porte, str) else porte
    trovate = {int(m.group(1)) if (m := re.search(r"\.(\d{1,4})$", d)) else None for d in (porte or [dev])}
    return trovate.pop() if len(trovate) == 1 else None


def _chiavi_uci(sezioni: dict, rete: dict, iface: str) -> dict[int, str]:
    """{vlan: password} di una rete che ha una password per ogni VLAN. Conta la VLAN del ponte, non il numero "vid"."""
    def mie(tipo: str) -> list[dict]:
        return [x for x in sezioni.values() if x.get(".type") == tipo
                and (not x.get("iface") or iface in ([x["iface"]] if isinstance(x["iface"], str) else x["iface"]))]
    vlan = {x.get("vid"): _vlan_uci(rete, x.get("network")) for x in mie("wifi-vlan")}
    out: dict[int, str] = {}
    for x in mie("wifi-station"):
        v = vlan.get(x.get("vid"))
        if not v or not x.get("key") or x.get("mac") or v in out:
            raise ErroreAzione("Questa rete ha password per VLAN che owlnest non sa riprodurre: non si può importare")
        out[v] = x["key"]
    return out


def da_uci(sezioni: dict, ssid: str, rete: dict | None = None) -> dict:
    """I dati di una rete letta dalla configurazione wireless (e network) di un AP, pronti per salva()."""
    trovate = {n: x for n, x in sezioni.items() if x.get("ssid") == ssid and x.get("mode", "ap") == "ap"}
    if not trovate:
        raise ErroreAzione("Rete non trovata sull'access point")
    mie = list(trovate.values())
    w = mie[0]
    chiavi = _chiavi_uci(sezioni, rete or {}, next(iter(trovate)))
    vlan = None if w.get("network") in ("lan", ["lan"]) else _vlan_uci(rete or {}, w.get("network"))
    if chiavi and (w.get("key") or w.get("network")):
        raise ErroreAzione("Questa rete ha password per VLAN che owlnest non sa riprodurre: non si può importare")
    if not chiavi and vlan is None and w.get("network") not in ("lan", ["lan"]):
        raise ErroreAzione("Questa rete è collegata a una rete propria dell'access point, non alla LAN: non si può propagare")
    sicurezza = CIFRATURE.get(str(w.get("encryption", "")).split("+")[0])
    if not sicurezza or not (w.get("key") or chiavi and sicurezza == "wpa2"):
        raise ErroreAzione("Si importano solo reti con password WPA2 o WPA3")
    accese = {x.get("device") for x in mie if x.get("disabled") != "1"}
    return {"ssid": ssid, **({"chiavi": chiavi} if chiavi else {"chiave": w["key"], "vlan": vlan}), "sicurezza": sicurezza, "nascosta": w.get("hidden") == "1",
            "isola": w.get("isolate") == "1", "banda": {("radio0",): "2g", ("radio1",): "5g"}.get(tuple(sorted(accese)), "")}


async def salva(ow, dati: dict, organizzazione: str, rid: str | None, senza_vlan: bool = False) -> str:
    esistenti = await elenco(ow)
    vecchio = next((t for t in esistenti if t["id"] == rid), None)
    if rid and not vecchio:
        raise ErroreAzione("Rete non trovata")
    ssid = valida_ssid(dati.get("ssid", ""))
    if dati.get("chiavi") or (vecchio and "vlans" in leggi(vecchio)):
        return await _salva_multi(ow, dati, organizzazione, vecchio, ssid, esistenti)
    senza_vlan = senza_vlan or bool(vecchio and not dati.get("vlan") and leggi(vecchio)["vlan"] is None)
    vlan = None if senza_vlan else valida_vlan(dati.get("vlan"))
    if not vecchio and not dati.get("chiave"):
        raise ErroreAzione("Serve una password Wi‑Fi")
    chiave = valida_chiave(dati["chiave"]) if dati.get("chiave") else chiave_di(vecchio)
    opzioni = valida_opzioni(dati, leggi_opzioni(vecchio["config"] if vecchio else {}))
    opzioni["roaming"] = leggi(vecchio)["roaming"] if vecchio else False  # spento finché non lo si sceglie; si cambia con imposta_roaming
    for t in esistenti:
        r = leggi(t)
        if t["id"] != rid and ((vlan and r["vlan"] == vlan) or r["ssid"] == ssid):
            raise ErroreAzione(f"C'è già una rete con questo nome o VLAN: {r['ssid']} (VLAN {r['vlan'] or '-'})")
    corpo = {"name": f"{PREFISSO}{ssid}", "organization": organizzazione, "type": "generic",
             "backend": "netjsonconfig.OpenWrt", "default": False, "required": False,
             "config": applica_opzioni(costruisci(ssid, chiave, vlan, dati.get("isola")), opzioni), "default_values": {}}
    r = await (ow.c.put(f"controller/template/{rid}/", json=corpo) if rid else ow.c.post("controller/template/", json=corpo))
    if r.status_code >= 400:
        raise ErroreAzione(f"OpenWISP ha rifiutato la rete: {r.text.replace(chiave, '***')[:200]}")
    return r.json()["id"]


async def _salva_multi(ow, dati: dict, organizzazione: str, vecchio: dict | None, ssid: str, esistenti: list[dict]) -> str:
    """Crea o modifica una rete con una password per VLAN. VLAN e password restano quelle importate."""
    if vecchio and (dati.get("chiave") or dati.get("vlan") or dati.get("sicurezza", "wpa2") != "wpa2"):
        raise ErroreAzione("Questa rete ha una password per ogni VLAN: da qui si cambiano solo nome, bande e visibilità")
    if any(t is not vecchio and leggi(t)["ssid"] == ssid for t in esistenti):
        raise ErroreAzione(f"C'è già una rete con questo nome: {ssid}")
    chiavi = chiavi_di(vecchio) if vecchio else {valida_vlan(v): valida_chiave(k) for v, k in dati["chiavi"].items()}
    prima = leggi(vecchio) if vecchio else {"nascosta": False, "sicurezza": "wpa2", "banda": "", "isola": False, "roaming": False}
    opzioni = {**valida_opzioni(dati, prima), "isola": bool(dati.get("isola", prima["isola"])), "roaming": prima["roaming"]}
    corpo = {"name": f"{PREFISSO}{ssid}", "organization": organizzazione, "type": "generic",
             "backend": "netjsonconfig.OpenWrt", "default": False, "required": False,
             "config": costruisci_multi(ssid, chiavi, opzioni), "default_values": {}}
    r = await (ow.c.put(f"controller/template/{vecchio['id']}/", json=corpo) if vecchio else ow.c.post("controller/template/", json=corpo))
    if r.status_code >= 400:  # senza r.text: può contenere le password
        raise ErroreAzione(f"OpenWISP ha rifiutato la rete (errore {r.status_code})")
    return r.json()["id"]


async def templates_di(ow, device_id: str) -> tuple[dict, list[str]]:
    r = await ow.c.get(f"controller/device/{device_id}/")
    r.raise_for_status()
    c = r.json().get("config")
    if not c:
        raise ErroreAzione("Questo access point non ha una configurazione in OpenWISP")
    return c, list(c.get("templates") or [])


async def assegna(ow, device_id: str, template_id: str, acceso: bool) -> None:
    """Aggiunge o toglie UN template dall'AP, lasciando tutti gli altri (compresi quelli del gruppo)."""
    c, attuali = await templates_di(ow, device_id)
    voluti = [x for x in attuali if x != template_id] + ([template_id] if acceso else [])
    if voluti == attuali:
        return
    r = await ow.c.patch(f"controller/device/{device_id}/", json={"config": {
        "backend": c["backend"], "templates": voluti, "context": c.get("context") or {}, "config": c.get("config") or {}}})
    if r.status_code >= 400:
        # senza r.text: può contenere le password dei template
        raise ErroreAzione(f"OpenWISP ha rifiutato la modifica (errore {r.status_code})")
    if sorted(r.json()["config"]["templates"]) != sorted(voluti):
        raise ErroreAzione("OpenWISP ha cambiato i template dell'access point: controllali subito")


async def radio_scelte(ow, device_id: str) -> dict[str, dict]:
    """Le impostazioni radio scritte da owlnest nella configurazione dell'AP (non quelle dei template)."""
    c, _ = await templates_di(ow, device_id)
    return {x["config_value"]: x for x in (c.get("config") or {}).get("wireless", []) if x.get("config_name") == "wifi-device"}


async def imposta_radio(ow, device_id: str, voci: list[dict]) -> None:
    """Scrive le sezioni wifi-device nella configurazione del solo AP, lasciando il resto com'è."""
    c, templates = await templates_di(ow, device_id)
    cfg = dict(c.get("config") or {})
    altre = [x for x in cfg.pop("wireless", []) if x.get("config_name") != "wifi-device"]
    if altre or voci:
        cfg["wireless"] = altre + voci
    r = await ow.c.patch(f"controller/device/{device_id}/", json={"config": {
        "backend": c["backend"], "templates": templates, "context": c.get("context") or {}, "config": cfg}})
    if r.status_code >= 400:
        raise ErroreAzione(f"OpenWISP ha rifiutato la modifica (errore {r.status_code})")
    if sorted(r.json()["config"]["templates"]) != sorted(templates):
        raise ErroreAzione("OpenWISP ha cambiato i template dell'access point: controllali subito")


async def imposta_canali(ow, device_id: str, canali: dict[str, int]) -> None:
    """Cambia solo il canale delle radio date: larghezza e potenza già scelte restano."""
    voci = await radio_scelte(ow, device_id)
    for radio, c in canali.items():
        voci[radio] = {"config_name": "wifi-device", "config_value": radio, **voci.get(radio, {}), "channel": str(c)}
    await imposta_radio(ow, device_id, list(voci.values()))


def locali(sezioni: dict, config_ap: dict) -> dict[str, dict]:
    """SSID configurati sull'AP: {ssid: {"sezioni": [...], "accesa": bool}}. Vale la scelta già scritta in
    OpenWISP, anche se l'AP non l'ha ancora applicata."""
    scelte = {x.get("config_value"): x.get("disabled") for x in ((config_ap or {}).get("config") or {}).get("wireless", [])
              if x.get("config_name") == "wifi-iface" and "disabled" in x}
    out: dict[str, dict] = {}
    for nome, x in sezioni.items():
        if x.get("ssid") and x.get("mode", "ap") == "ap":
            v = out.setdefault(x["ssid"], {"sezioni": [], "accesa": False})
            v["sezioni"].append(nome)
            v["accesa"] |= str(scelte.get(nome, x.get("disabled", "0"))) not in ("1", "True")
    return out


def sezioni_template(t: dict) -> dict[str, dict]:
    """Le sezioni wifi-iface che un template crea sull'AP (netjsonconfig le chiama wifi_<nome interfaccia>)."""
    multi = {x["config_value"]: {"ssid": x.get("ssid"), "device": x.get("device"), "disabled": x.get("disabled", "0")}
             for x in _voci(t, "wifi-iface")}
    return multi | {f"wifi_{i['name']}": {"ssid": i["wireless"].get("ssid"), "device": i["wireless"].get("radio"),
                                  "disabled": "1" if i.get("disabled") else "0"}
            for i in (t.get("config") or {}).get("interfaces", []) if i.get("type") == "wireless"}


def stato_radio(sezioni: dict, config_ap: dict, modelli: list[dict], assegnati: list[str]) -> dict[str, dict]:
    """{ssid: {radio: {"acceso", "fissa"}}} di un AP. Per le sezioni dei template valgono template e scelte
    scritte in OpenWISP, anche prima che l'AP le applichi; "fissa" = spenta dal template (banda esclusa)."""
    scelte = {x.get("config_value"): x.get("disabled") for x in ((config_ap or {}).get("config") or {}).get("wireless", [])
              if x.get("config_name") == "wifi-iface" and "disabled" in x}
    mie, tutte = {}, set()
    for t in modelli:
        s = sezioni_template(t)
        tutte |= set(s)
        if t["id"] in assegnati:
            mie.update(s)
    unite = {n: dict(x) for n, x in sezioni.items() if x.get("mode", "ap") == "ap" and (n in mie or n not in tutte)}
    for n, x in mie.items():
        v = unite.setdefault(n, {})
        v.setdefault("ssid", x["ssid"])
        v.setdefault("device", x["device"])
        v["disabled"], v["fissa"] = x["disabled"], x["disabled"] == "1"
    out: dict[str, dict] = {}
    for n, v in unite.items():
        ssid, radio = v.get("ssid"), v.get("device")
        if not ssid or "{{" in ssid or not radio:
            continue
        cella = out.setdefault(ssid, {}).setdefault(radio, {"acceso": False, "fissa": True})
        fissa = bool(v.get("fissa"))
        cella["acceso"] |= not fissa and str(scelte.get(n, v.get("disabled", "0"))) not in ("1", "True")
        cella["fissa"] &= fissa
    return out


def _chiavi_station(sezioni: dict, iface: str) -> set[tuple[int | None, str]]:
    """(vlan, password) delle sezioni wifi-station di una rete: più password per lo stesso nome, ognuna con la sua
    VLAN. Quelle legate al MAC di un solo dispositivo non servono ad altri e restano fuori."""
    out = set()
    for x in sezioni.values():
        di = x.get("iface")
        di = di if isinstance(di, list) else str(di).split() if di else [iface]  # senza iface vale per tutte
        mac = x.get("mac")
        libera = not mac or mac in ("00:00:00:00:00:00", ["00:00:00:00:00:00"])
        if x.get(".type") == "wifi-station" and iface in di and x.get("key") and libera:
            vid = str(x.get("vid") or "")
            out.add((int(vid) if vid.isdigit() else None, str(x["key"])))
    return out


def accessi(ap: list[dict], modelli: list[dict], escluse: set) -> list[dict]:
    """Le reti accese con la loro password: [{ssid, vlan, chiave, tipo, nascosta, ap}].

    ap: [{"nome", "sezioni", "assegnati", "bande"}], bande da stato_radio(). La password viene dal template se
    la rete è di owlnest, altrimenti dalla configurazione letta sull'AP; se manca resta vuota, mai inventata.
    tipo: "password", "aperta" o "altro" (enterprise, WEP: una password condivisa da mostrare non c'è).
    Lo stesso nome con password diverse (su AP diversi, o una per VLAN con le sezioni wifi-station) dà voci separate."""
    out: dict[tuple, dict] = {}
    for a in ap:
        for ssid, radio in a["bande"].items():
            accese = {r for r, v in radio.items() if v["acceso"]}
            if ssid in escluse or not accese:
                continue
            t = next((t for t in modelli if t["id"] in a["assegnati"] and leggi(t)["ssid"] == ssid), None)
            if t:
                r = leggi(t)
                trovate = {("password", chiave, r["nascosta"], vlan or r["vlan"]) for vlan, chiave in chiavi_di(t).items()}
            else:
                trovate = set()
                for nome, x in a["sezioni"].items():
                    if x.get("ssid") != ssid or x.get("mode", "ap") != "ap" or x.get("device") not in accese:
                        continue
                    cifra = str(x.get("encryption") or "none").split("+")[0]
                    tipo = "aperta" if cifra in ("none", "owe") else "password" if cifra.startswith(("psk", "sae")) else "altro"
                    chiavi = {(None, str(x.get("key") or ""))} if tipo == "password" else {(None, "")}
                    if tipo == "password":
                        per_vlan = _chiavi_station(a["sezioni"], nome)
                        chiavi = {k for k in chiavi if k[1]} | per_vlan or chiavi
                    trovate |= {(tipo, chiave, x.get("hidden") == "1", vlan) for vlan, chiave in chiavi}
            for tipo, chiave, nascosta, vlan in trovate:
                v = out.setdefault((ssid, tipo, chiave, nascosta, vlan), {"ssid": ssid, "vlan": vlan, "chiave": chiave, "tipo": tipo,
                                                                   "nascosta": nascosta, "ap": []})
                v["ap"].append(a["nome"])
    return sorted(out.values(), key=lambda v: (v["ssid"].lower(), v["vlan"] or 0, v["ap"]))


async def scrivi_ap(ow, device_id: str, scelte: dict[str, str | None], templates: list[str] | None = None,
                    opzioni: dict[str, dict[str, str]] | None = None) -> None:
    """Un'unica modifica all'AP: per ogni sezione wifi-iface "disabled" 0/1, o None per togliere la scelta;
    e, se dati, i template e altre opzioni delle sezioni. Il resto della configurazione resta com'è."""
    nuove = {n: {"disabled": v} for n, v in scelte.items()}
    for n, x in (opzioni or {}).items():
        nuove[n] = {**nuove.get(n, {}), **x}
    c, attuali = await templates_di(ow, device_id)
    voluti = attuali if templates is None else templates
    cfg = dict(c.get("config") or {})
    voci, prima = [], {}
    for x in cfg.pop("wireless", []):
        if x.get("config_name") == "wifi-iface" and x.get("config_value") in nuove:
            prima[x["config_value"]] = x
        else:
            voci.append(x)
    for n, x in nuove.items():
        voce = {k: v for k, v in {**prima.get(n, {}), "config_name": "wifi-iface", "config_value": n, **x}.items() if v is not None}
        if len(voce) > 2:
            voci.append(voce)
    if voci:
        cfg["wireless"] = voci
    r = await ow.c.patch(f"controller/device/{device_id}/", json={"config": {
        "backend": c["backend"], "templates": voluti, "context": c.get("context") or {}, "config": cfg}})
    if r.status_code >= 400:
        raise ErroreAzione(f"OpenWISP ha rifiutato la modifica (errore {r.status_code})")
    if sorted(r.json()["config"]["templates"]) != sorted(voluti):
        raise ErroreAzione("OpenWISP ha cambiato i template dell'access point: controllali subito")


def _firma_modello(t: dict) -> tuple:
    r = leggi(t)
    return r["sicurezza"], tuple(sorted((v or r["vlan"] or 0, k) for v, k in chiavi_di(t).items()))


def _firma_sezione(sezioni: dict, nome: str, rete: dict) -> tuple | None:
    """Sicurezza, VLAN e password di una sezione wifi-iface; None se owlnest non le sa leggere."""
    altre = {n: x for n, x in sezioni.items() if x.get(".type") in ("wifi-vlan", "wifi-station")}
    try:
        d = da_uci({nome: sezioni[nome], **altre}, sezioni[nome]["ssid"], rete)
    except ErroreAzione:
        return None
    chiavi = d.get("chiavi") or {d["vlan"]: d["chiave"]}
    return d["sicurezza"], tuple(sorted((v or 0, k) for v, k in chiavi.items()))


def piano_roaming(ssid: str, ap: list[dict], modelli: list[dict]) -> dict | None:
    """802.11r per una rete accesa su più AP: a che punto è e che cosa manca. None se la trasmette un solo AP.

    ap: [{"nome", "id", "sezioni", "rete", "config", "assegnati", "bande"}]. Vale solo tra AP con la stessa password,
    sicurezza e VLAN: gli altri finiscono in "esclusi" e non si toccano. La rete può venire dal template di owlnest o
    essere configurata sull'AP: in quel caso le opzioni si aggiungono alle sue sezioni ("scritture": {id: {sezione: opzioni}})."""
    modello = next((t for t in modelli if leggi(t)["ssid"] == ssid), None)
    da_template, sezioni_di, firme = [], {}, Counter()
    accesi = []
    for a in ap:
        accese = {r for r, v in a["bande"].get(ssid, {}).items() if v["acceso"]}
        if not accese:
            continue
        accesi.append(a)
        if modello and modello["id"] in a["assegnati"]:
            da_template.append(a)
            continue
        scelte = {x.get("config_value"): x for x in ((a["config"] or {}).get("config") or {}).get("wireless", [])
                  if x.get("config_name") == "wifi-iface"}
        unite = {n: {**x, **scelte.get(n, {})} for n, x in a["sezioni"].items()}
        mie = {n: x for n, x in unite.items() if x.get("ssid") == ssid and x.get("mode", "ap") == "ap" and x.get("device") in accese
               and x.get("disabled") != "1"}
        # sezioni senza nome (cfg…): OpenWISP non le può indicare. Quelle dei template di owlnest si cambiano nel template
        sezioni_di[a["id"]] = {n: (None if n.startswith(("cfg", f"wifi_{config.ident()}")) else _firma_sezione(unite, n, a["rete"]), x)
                               for n, x in mie.items()}
        firme.update({f for f, _ in sezioni_di[a["id"]].values() if f})
    if len(accesi) < 2:
        return None
    firma = _firma_modello(modello) if da_template else firme.most_common(1)[0][0] if firme else None
    uguali = {i: {n: x for n, (f, x) in s.items() if f and f == firma} for i, s in sezioni_di.items()}
    dentro = [a for a in accesi if a in da_template or uguali[a["id"]]]
    esclusi = [a["nome"] for a in accesi if a not in dentro or len(uguali.get(a["id"], ())) < len(sezioni_di.get(a["id"], ()))]
    piano = {"attivo": False, "possibile": len(dentro) > 1, "ap": [a["nome"] for a in dentro], "esclusi": esclusi,
             "template": None, "scritture": {}, "sezioni": {i: list(s) for i, s in uguali.items() if s}}
    if not piano["possibile"]:
        return piano
    sicurezza, chiavi = firma
    if da_template:
        r = leggi(modello)
        dom = dominio(ssid, r["vlan"])
        piano["template"] = modello
        spento = not r["roaming"]
    else:
        dom, spento = dominio(ssid, chiavi[0][0] if len(chiavi) == 1 else None), False
    voluto = opzioni_roaming(dom, sicurezza)
    piano["scritture"] = {i: {n: voluto for n in s} for i, s in uguali.items()
                          if any(str(x.get(k)) != v for x in s.values() for k, v in voluto.items())}
    piano["attivo"] = not spento and not piano["scritture"]
    return piano


async def accendi_roaming(ow, piano: dict) -> None:
    """Accende 802.11r dove manca, secondo il piano."""
    t = piano["template"]
    if t and not leggi(t)["roaming"]:
        await ow.imposta_config_template(t["id"], con_roaming(t["config"], True))
    for i, opzioni in piano["scritture"].items():
        await scrivi_ap(ow, i, {}, opzioni=opzioni)


def con_roaming(cfg: dict, acceso: bool, dom: str = "") -> dict:
    """Copia della configurazione di un template con 802.11r acceso o spento. dom serve solo se il template non ne ha uno."""
    cfg = copy.deepcopy(cfg)
    for i in cfg.get("interfaces", []):
        if i.get("type") == "wireless":
            w = i["wireless"]
            if acceso and "mobility_domain" not in w:
                w.update(mobility_domain=dom or dominio(w["ssid"], None), ft_over_ds=False)
            roaming_veloce(w, acceso)
    for x in cfg.get("wireless", []):
        if x.get("config_name") == "wifi-iface":
            x.update(opzioni_roaming(dominio(x["ssid"], None), "wpa2", acceso))
    return cfg


async def spegni_roaming(ow, ssid: str, ap: list[dict], modelli: list[dict]) -> list[str]:
    """Spegne 802.11r su tutte le copie di una rete, anche se la trasmette un AP solo, se è spenta o se le copie sono
    diverse tra loro. Restituisce gli AP cambiati."""
    toccati, senza_nome, muti = [], [], []
    t = next((t for t in modelli if leggi(t)["ssid"] == ssid), None)
    if t and leggi(t)["roaming"]:
        await ow.imposta_config_template(t["id"], con_roaming(t["config"], False))
        toccati += [a["nome"] for a in ap if t["id"] in a["assegnati"]]
    for a in ap:
        scelte = {x.get("config_value"): x for x in ((a["config"] or {}).get("config") or {}).get("wireless", [])
                  if x.get("config_name") == "wifi-iface"}
        accese = [n for n, x in a["sezioni"].items() if x.get("ssid") == ssid and x.get("mode", "ap") == "ap"
                  and not n.startswith(f"wifi_{config.ident()}") and str({**x, **scelte.get(n, {})}.get("ieee80211r")) == "1"]
        if not a["sezioni"] and any(str(x.get("ieee80211r")) == "1" for x in scelte.values()):
            muti.append(a["nome"])   # non si sa di quale rete siano: meglio dirlo che lasciarlo acceso in silenzio
        if any(n.startswith("cfg") for n in accese):
            senza_nome.append(a["nome"])
        if mie := {n: opzioni_roaming("", "", False) for n in accese if not n.startswith("cfg")}:
            await scrivi_ap(ow, a["id"], {}, opzioni=mie)
            toccati.append(a["nome"])
    if senza_nome:
        raise ErroreAzione(f"802.11r resta acceso su {', '.join(senza_nome)}: lì la rete non ha un nome di sezione, va spento sull'access point")
    if muti:
        raise ErroreAzione(f"Non si legge il Wi‑Fi di {', '.join(muti)}: 802.11r può essere ancora acceso, riprova quando risponde")
    return list(dict.fromkeys(toccati))


async def elimina(ow, template_id: str, device_ids: list[str]) -> None:
    if template_id not in [t["id"] for t in await elenco(ow)]:
        raise ErroreAzione("Rete non trovata")
    for d in device_ids:
        if template_id in (await templates_di(ow, d))[1]:
            raise ErroreAzione("Prima togli la rete da tutti gli access point")
    r = await ow.c.delete(f"controller/template/{template_id}/")
    r.raise_for_status()
