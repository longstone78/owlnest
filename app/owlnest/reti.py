"""Reti Wi‑Fi aggiuntive su VLAN, assegnate AP per AP: una rete = un template OpenWISP "<ident> Rete: …".

L'AP fa solo da ponte (br-lan.<vlan> → SSID): VLAN, DHCP e regole firewall si fanno sul router,
le porte degli switch vanno taggate a mano. I valori (SSID, password) sono scritti nel template,
non in variabili: OpenWISP unisce i default_values di tutti i template di un AP.
"""
from __future__ import annotations

import hashlib

from . import config
from .azioni import ErroreAzione
from .wifi import applica_opzioni, leggi_opzioni, valida_chiave, valida_opzioni, valida_ssid

PREFISSO = f"{config.ident()} Rete: "


def _base(vlan: int) -> str:
    return f"{config.ident_var()[:8]}{vlan}"  # br-<base> non supera i 15 caratteri di Linux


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
        "ieee80211r": True, "ft_psk_generate_local": True, "ft_over_ds": False,
        "mobility_domain": f"{0x1000 + vlan:04x}" if vlan else impronta[:4]}} for i in (0, 1)]
    if not vlan:
        return {"interfaces": radio}
    return {"interfaces": [{"name": net, "type": "bridge", "network": net, "bridge_members": [f"br-lan.{vlan}"]}, *radio]}


def leggi(t: dict) -> dict:
    """Dal template OpenWISP ai dati della rete (senza la password)."""
    ifs = (t.get("config") or {}).get("interfaces", [])
    ponte = next((i for i in ifs if i.get("type") == "bridge"), None)
    w = next(i for i in ifs if i.get("type") == "wireless")["wireless"]
    return {"id": t["id"], "ssid": w["ssid"], "vlan": int(ponte["bridge_members"][0].rsplit(".", 1)[1]) if ponte else None,
            "isola": bool(w.get("isolate")), **leggi_opzioni(t["config"])}


def chiave_di(t: dict) -> str:
    return next(i for i in t["config"]["interfaces"] if i.get("type") == "wireless")["wireless"]["encryption"]["key"]


async def elenco(ow) -> list[dict]:
    return [t for t in await ow._tutti("controller/template/") if t.get("name", "").startswith(PREFISSO)]


CIFRATURE = {"psk2": "wpa2", "psk-mixed": "wpa2", "sae-mixed": "wpa2/3", "sae": "wpa3"}


def da_uci(sezioni: dict, ssid: str) -> dict:
    """I dati di una rete letta dalla configurazione wireless di un AP, pronti per salva()."""
    mie = [x for x in sezioni.values() if x.get("ssid") == ssid and x.get("mode", "ap") == "ap"]
    if not mie:
        raise ErroreAzione("Rete non trovata sull'access point")
    w = mie[0]
    if w.get("network") not in ("lan", ["lan"]):
        raise ErroreAzione("Questa rete è collegata a una rete propria dell'access point, non alla LAN: non si può propagare")
    sicurezza = CIFRATURE.get(str(w.get("encryption", "")).split("+")[0])
    if not sicurezza or not w.get("key"):
        raise ErroreAzione("Si importano solo reti con password WPA2 o WPA3")
    accese = {x.get("device") for x in mie if x.get("disabled") != "1"}
    return {"ssid": ssid, "chiave": w["key"], "sicurezza": sicurezza, "nascosta": w.get("hidden") == "1",
            "isola": w.get("isolate") == "1", "banda": {("radio0",): "2g", ("radio1",): "5g"}.get(tuple(sorted(accese)), "")}


async def salva(ow, dati: dict, organizzazione: str, rid: str | None, senza_vlan: bool = False) -> str:
    esistenti = await elenco(ow)
    vecchio = next((t for t in esistenti if t["id"] == rid), None)
    if rid and not vecchio:
        raise ErroreAzione("Rete non trovata")
    ssid = valida_ssid(dati.get("ssid", ""))
    senza_vlan = senza_vlan or bool(vecchio and not dati.get("vlan") and leggi(vecchio)["vlan"] is None)
    vlan = None if senza_vlan else valida_vlan(dati.get("vlan"))
    if not vecchio and not dati.get("chiave"):
        raise ErroreAzione("Serve una password Wi‑Fi")
    chiave = valida_chiave(dati["chiave"]) if dati.get("chiave") else chiave_di(vecchio)
    opzioni = valida_opzioni(dati, leggi_opzioni(vecchio["config"] if vecchio else {}))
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


def locali(sezioni: dict, config_ap: dict) -> dict[str, dict]:
    """SSID configurati sull'AP: {ssid: {"sezioni": [...], "accesa": bool}}. Vale la scelta già scritta in
    OpenWISP, anche se l'AP non l'ha ancora applicata."""
    scelte = {x.get("config_value"): x.get("disabled") for x in ((config_ap or {}).get("config") or {}).get("wireless", [])
              if x.get("config_name") == "wifi-iface"}
    out: dict[str, dict] = {}
    for nome, x in sezioni.items():
        if x.get("ssid") and x.get("mode", "ap") == "ap":
            v = out.setdefault(x["ssid"], {"sezioni": [], "accesa": False})
            v["sezioni"].append(nome)
            v["accesa"] |= str(scelte.get(nome, x.get("disabled", "0"))) not in ("1", "True")
    return out


def sezioni_template(t: dict) -> dict[str, dict]:
    """Le sezioni wifi-iface che un template crea sull'AP (netjsonconfig le chiama wifi_<nome interfaccia>)."""
    return {f"wifi_{i['name']}": {"ssid": i["wireless"].get("ssid"), "device": i["wireless"].get("radio"),
                                  "disabled": "1" if i.get("disabled") else "0"}
            for i in (t.get("config") or {}).get("interfaces", []) if i.get("type") == "wireless"}


def stato_radio(sezioni: dict, config_ap: dict, modelli: list[dict], assegnati: list[str]) -> dict[str, dict]:
    """{ssid: {radio: {"acceso", "fissa"}}} di un AP. Per le sezioni dei template valgono template e scelte
    scritte in OpenWISP, anche prima che l'AP le applichi; "fissa" = spenta dal template (banda esclusa)."""
    scelte = {x.get("config_value"): x.get("disabled") for x in ((config_ap or {}).get("config") or {}).get("wireless", [])
              if x.get("config_name") == "wifi-iface"}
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
                trovate = {("password", chiave_di(t), leggi_opzioni(t["config"])["nascosta"], leggi(t)["vlan"])}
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


async def scrivi_ap(ow, device_id: str, scelte: dict[str, str | None], templates: list[str] | None = None) -> None:
    """Un'unica modifica all'AP: per ogni sezione wifi-iface "disabled" 0/1, o None per togliere la scelta;
    e, se dati, i template. Le sezioni wifi-device (radio) restano come sono."""
    c, attuali = await templates_di(ow, device_id)
    voluti = attuali if templates is None else templates
    cfg = dict(c.get("config") or {})
    voci = [x for x in cfg.pop("wireless", []) if not (x.get("config_name") == "wifi-iface" and x.get("config_value") in scelte)]
    voci += [{"config_name": "wifi-iface", "config_value": n, "disabled": v} for n, v in scelte.items() if v is not None]
    if voci:
        cfg["wireless"] = voci
    r = await ow.c.patch(f"controller/device/{device_id}/", json={"config": {
        "backend": c["backend"], "templates": voluti, "context": c.get("context") or {}, "config": cfg}})
    if r.status_code >= 400:
        raise ErroreAzione(f"OpenWISP ha rifiutato la modifica (errore {r.status_code})")
    if sorted(r.json()["config"]["templates"]) != sorted(voluti):
        raise ErroreAzione("OpenWISP ha cambiato i template dell'access point: controllali subito")


async def elimina(ow, template_id: str, device_ids: list[str]) -> None:
    if template_id not in [t["id"] for t in await elenco(ow)]:
        raise ErroreAzione("Rete non trovata")
    for d in device_ids:
        if template_id in (await templates_di(ow, d))[1]:
            raise ErroreAzione("Prima togli la rete da tutti gli access point")
    r = await ow.c.delete(f"controller/template/{template_id}/")
    r.raise_for_status()
