"use strict";
// owlnest: tutti i testi che arrivano dalla rete passano da esc().

const $ = (s) => document.querySelector(s);
// nome scelto dall'utente per un AP; le chiamate continuano a usare quello interno
const nomeAP = (n) => dati?.nomi_ap?.[n] || n;
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
let dati = null, filtro = "tutti", timer = null;

function bps(v) {
  if (v == null) return "—";
  const u = ["bit/s", "kbit/s", "Mbit/s", "Gbit/s"]; let i = 0;
  while (v >= 1000 && i < u.length - 1) { v /= 1000; i++; }
  return `${v.toFixed(v < 10 && i ? 1 : 0)} ${u[i]}`;
}
function byte(v) {
  if (v == null) return "—";
  const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return `${v.toFixed(i ? 1 : 0)} ${u[i]}`;
}
function durata(s) {
  if (s < 3600) return `${Math.floor(s / 60)} min`;
  return s < 86400 ? `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} min` : `${Math.floor(s / 86400)} g ${Math.floor((s % 86400) / 3600)} h`;
}

function quando(iso) {
  if (!iso) return "—";
  const s = (Date.now() - new Date(iso).getTime()) / 1000;
  if (s < 60) return "adesso";
  if (s < 3600) return `${Math.round(s / 60)} min fa`;
  if (s < 86400) return `${Math.round(s / 3600)} h fa`;
  return new Date(iso).toLocaleDateString(window.LOCALE, { day: "numeric", month: "short" });
}
function durata(sec) {
  if (sec == null) return "—";
  const g = Math.floor(sec / 86400), h = Math.floor((sec % 86400) / 3600), m = Math.floor((sec % 3600) / 60);
  return g ? `${g} g ${h} h` : h ? `${h} h ${m} min` : `${m} min`;
}
const barre = (n) => `<span class="bars" title="${n}/4">${[1, 2, 3, 4].map((i) => `<i class="${i <= n ? "on" : ""}"></i>`).join("")}</span>`;

function connessione(d) {
  if (d.connessione === "wifi" && d.wifi) {
    return `${barre(d.wifi.tacche)}Wi‑Fi ${esc(d.wifi.band)}<span class="sub">${esc(nomeAP(d.wifi.ap))} · ${esc(d.wifi.signal)} dBm</span>`;
  }
  if (d.connessione === "lan") return `LAN<span class="sub">${esc(d.rete)}</span>`;
  return `<span class="muted">non attivo</span>`;
}

async function api(path, opts = {}) {
  const r = await fetch(path, { credentials: "same-origin", ...opts,
    headers: { "Content-Type": "application/json", "X-Owlnest": "1", ...(opts.headers || {}) } });
  if (r.status === 401) { mostraLogin(); throw new Error("401"); }
  if (!r.ok) throw new Error((await r.json().catch(() => ({}))).detail || r.statusText);
  return r.json();
}

function mostraLogin() { chiudiPassword(); clearInterval(timer); timer = null; $("#app").hidden = true; $("#login").hidden = false; chiediFidato(); }

async function aggiorna() {
  try {
    dati = await api("/api/stato");
    $("#login").hidden = true; $("#app").hidden = false;
    disegna();
  } catch (e) {
    if (e.message !== "401") $("#top-stato").textContent = `Errore: ${e.message}`;
  }
}

function disegna() {
  const d = dati, online = d.dispositivi.filter((x) => x.online), apOn = d.ap.filter((a) => a.online);
  const nErr = Object.keys(d.errori).length;
  $("#top-stato").innerHTML = nErr
    ? `<span class="dot warn"></span> ${nErr} sorgent${nErr > 1 ? "i" : "e"} con errori`
    : (d.certificati || []).length
      ? `<a href="#certificati"><span class="dot warn"></span> ${d.certificati.length} certificat${d.certificati.length > 1 ? "i" : "o"} da rinnovare</a>`
      : `<span class="dot ok"></span> tutto aggiornato`;

  const i = d.internet || {}, r = d.router || {};
  const wanOk = i.stato === "up";
  const wifiCl = online.filter((x) => x.connessione === "wifi").length;
  $("#cards").innerHTML = `
    <div class="card"><h4><span class="dot ${wanOk ? "ok" : "bad"}"></span>Internet</h4>
      <div class="big">${wanOk ? "Connesso" : "Non connesso"}</div>
      <dl><dt>IP WAN</dt><dd>${esc(i.ip || "—")}</dd><dt>Gateway</dt><dd>${esc(i.gateway || "—")}</dd></dl></div>
    <div class="card clic" data-vai="rete"><h4>Dispositivi</h4>
      <div class="big">${online.length} attivi</div>
      <dl><dt>Wi‑Fi</dt><dd>${wifiCl}</dd><dt>LAN</dt><dd>${online.length - wifiCl}</dd><dt>Conosciuti</dt><dd>${d.dispositivi.length}</dd></dl></div>
    <div class="card clic" data-vai="ap"><h4><span class="dot ${apOn.length === d.ap.length ? "ok" : "warn"}"></span>Access point</h4>
      <div class="big">${apOn.length} di ${d.ap.length} online</div>
      <dl>${d.ap.map((a) => `<dt>${esc(nomeAP(a.nome))}</dt><dd>${a.online ? `${a.clienti.length} client` : "offline"}</dd>`).join("")}</dl></div>
    <div class="card"><h4><span class="dot ${r.versione ? "ok" : "bad"}"></span>Router OPNsense</h4>
      <div class="big">${esc((r.versione || "—").replace(/-amd64$/, ""))}</div>
      <dl><dt>Acceso da</dt><dd>${esc(r.uptime || "—")}</dd><dt>Carico</dt><dd>${esc(r.carico || "—")}</dd>
      <dt>RAM</dt><dd>${esc(r.ram_usata_mb || "?")} / ${esc(r.ram_totale_mb || "?")} MB</dd></dl></div>`;
  disegnaSchema();
  disegnaConnessioni();
  document.querySelectorAll("[data-vai]").forEach((c) => (c.onclick = () => (location.hash = c.dataset.vai)));

  $("#attivi").innerHTML = online.map((x) =>
    `<span class="chip" data-mac="${esc(x.mac)}"><span class="dot ok"></span>${esc(x.nome)}</span>`).join("") || `<span class="muted">nessuno</span>`;

  disegnaRete();
  disegnaAP();
  $("#sorgenti").innerHTML = Object.keys({ ...d.aggiornato, ...d.errori }).sort().map((k) => `<tr>
    <td>${esc(k)}</td><td>${d.aggiornato[k] ? `${Math.round(d.adesso - d.aggiornato[k])} s fa` : "mai"}</td>
    <td class="${d.errori[k] ? "err" : ""}">${esc(d.errori[k] || "—")}</td></tr>`).join("");
}

// schema Internet — router — rete locale in cima alla Panoramica
const ICONE = {
  internet: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18"/>',
  router: '<rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 16.5h.01M11 16.5h.01M8 13V6M16 13V6"/>',
  rete: '<rect x="2" y="5" width="14" height="10" rx="1"/><path d="M6 19h6M9 15v4"/><rect x="17" y="9" width="5" height="11" rx="1"/>',
};
const icona = (n) => `<svg viewBox="0 0 24 24" aria-hidden="true">${ICONE[n]}</svg>`;
// null = non si sa (OPNsense non risponde): grigio, non verde con dati vecchi
const su = (x) => (dati.errori.opnsense || !x || !x.stato ? null : x.stato === "up");
const colore = (v) => (v === null ? "" : v ? "ok" : "bad");

function disegnaSchema() {
  const i = dati.internet || {}, wan = su(i), lan = su(dati.lan), r = dati.router || {};
  const attivi = dati.dispositivi.filter((x) => x.online).length;
  $("#schema").innerHTML = `
    <div class="nodo">${icona("internet")}<b>Internet</b><span class="muted">${wan === null ? "stato sconosciuto" : wan ? "Connesso" : "Non connesso"}</span></div>
    <div class="filo ${colore(wan)}">${wan ? `<span>↓ ${bps(i.giu_bps)}</span><span>↑ ${bps(i.su_bps)}</span>` : ""}</div>
    <div class="nodo">${icona("router")}<b>OPNsense</b><span class="muted">${esc((r.versione || "—").replace(/-amd64$/, ""))}</span></div>
    <div class="filo ${colore(lan)}"></div>
    <a class="nodo" href="#rete">${icona("rete")}<b>Rete locale</b><span class="muted">Dispositivi attivi: ${attivi}</span></a>`;
}

// righe di stato: VPN e reti Wi‑Fi si leggono solo entrando nella Panoramica, non ogni 5 s
let vpnStato, retiFisse;
async function leggiConnessioni() {
  try { vpnStato = await api("/api/vpn"); } catch (e) { vpnStato = null; }
  try { retiFisse = (await api("/api/reti")).fisse; } catch (e) { retiFisse = null; }
  disegnaConnessioni();
}

function disegnaConnessioni() {
  if (!dati) return;
  const riga = (vai, stato, nome, testo) => `<li><a href="#${vai}"><span class="dot ${stato}"></span><b>${nome}</b><span class="muted">${testo}</span></a></li>`;
  const ifc = (vai, nome, x) => {
    const v = su(x);
    return riga(vai, colore(v), nome, v === null ? "stato sconosciuto" : v ? `attiva · ${esc(x.ip || "—")}` : "non attiva");
  };
  const vpn = () => {
    if (!vpnStato) return riga("vpn", "", "VPN", vpnStato === null ? "non disponibile" : "…");
    if (!vpnStato.server.attivo) return riga("vpn", "", "VPN", "spenta");
    return riga("vpn", "ok", "VPN", `collegati adesso: ${vpnStato.dispositivi.filter((x) => x.online).length}`);
  };
  const wifi = (tipo, nome) => {
    const f = (retiFisse || []).find((x) => x.tipo === tipo);
    if (!f) return riga("ap", "", nome, retiFisse === undefined ? "…" : "non disponibile");
    if (f.attiva === false) return riga("ap", "", nome, "spenta");
    const n = dati.ap.filter((a) => a.online && (a.radio || []).some((r) => r.ssid === f.ssid)).length;
    return riga("ap", n ? "ok" : "bad", nome, `${esc(f.ssid || "—")} · access point che la trasmettono: ${n}`);
  };
  const html = ifc("porte", "WAN", dati.internet) + ifc("rete", "LAN", dati.lan) + vpn()
    + wifi("casa", "Wi‑Fi di casa") + wifi("ospiti", "Wi‑Fi ospiti");
  // ridisegna solo se cambia: non toglie il fuoco da tastiera ogni 5 s
  if (html !== $("#connessioni").dataset.html) $("#connessioni").innerHTML = $("#connessioni").dataset.html = html;
}

let mappaLista = null;   // nodi della mappa: l'elenco mostra anche switch, AP e host che OPNsense non vede
function disegnaRete() {
  const q = $("#cerca").value.trim().toLowerCase();
  const lista = dati.dispositivi.filter((x) => {
    if (filtro === "online" && !x.online) return false;
    if (filtro === "offline" && x.online) return false;
    if (filtro === "wifi" && x.connessione !== "wifi") return false;
    if (filtro === "lan" && x.connessione !== "lan") return false;
    return !q || [x.nome, x.nome_rete, x.nome_annunciato, x.ip, x.mac, x.produttore].some((v) => (v || "").toLowerCase().includes(q));
  });
  const noti = new Set(dati.dispositivi.flatMap((x) => [x.mac, x.ip]).filter(Boolean));   // apparati e host che la mappa conosce e l'elenco di OPNsense no
  const candidati = (mappaLista?.nodi || []).filter((n) => n.tipo !== "internet" && (n.ip || ["switch", "ap", "router"].includes(n.tipo)) && !noti.has(n.mac) && !noti.has(n.ip));
  const extra = candidati.filter((n) => (filtro === "tutti" || (filtro === "online" ? n.online : filtro === "offline" ? !n.online : false))
    && (!q || [n.nome, n.ip, n.mac, n.produttore].some((v) => (v || "").toLowerCase().includes(q))));
  $("#righe").innerHTML = lista.map((x) => `<tr class="${x.online ? "" : "off"}" data-mac="${esc(x.mac)}">
    <td><span class="dot ${x.online ? "ok" : ""}"></span></td>
    <td>${esc(x.nome)}${x.bloccato ? `<span class="badge">senza Internet</span>` : ""}${x.profilo?.in_pausa ? `<span class="badge giallo">in pausa</span>` : ""}${x.profilo?.protezione ? `<span class="badge blu">protetto</span>` : ""}${x.profilo?.nome ? `<span class="badge blu">${esc(x.profilo.nome)}</span>` : ""}<span class="sub show-s mono">${esc(x.ip || "")}</span>${x.ip_fisso ? `<span class="sub">IP fisso</span>` : ""}</td>
    <td class="mono hide-s">${esc(x.ip || "—")}</td>
    <td>${connessione(x)}</td>
    <td class="hide-s"><span class="mono">${esc(x.mac)}</span><span class="sub">${esc(x.produttore || (x.mac_privato ? t("MAC privato") : ""))}</span></td>
    <td class="hide-s">${x.online ? "adesso" : quando(x.ultimo_contatto)}</td></tr>`).join("")
    + extra.map((n) => `<tr class="${n.online ? "" : "off"}" ${attrNodo(n).replace(' class="chip"', "")}>
    <td><span class="dot ${n.online ? "ok" : ""}"></span></td><td>${esc(n.nome)}<span class="sub show-s mono">${esc(n.ip || "")}</span></td>
    <td class="mono hide-s">${esc(n.ip || "—")}</td><td>${esc(n.tipo)}</td>
    <td class="hide-s"><span class="mono">${esc(n.mac || "")}</span><span class="sub">${esc(n.produttore || "")}</span></td><td class="hide-s">${n.online ? "adesso" : "—"}</td></tr>`).join("");
  $("#conta").textContent = `${lista.length + extra.length} dispositivi mostrati su ${dati.dispositivi.length + candidati.length}`;
  if (!mappaLista || Date.now() - mappaLista.t > 30000) { mappaLista = { ...(mappaLista || {}), t: Date.now() }; api("/api/mappa").then((m) => { mappaLista = { nodi: m.nodi, t: Date.now() }; disegnaRete(); }).catch(() => {}); }
}

const ghz = (banda) => parseFloat(String(banda).replace(",", ".")) || 0;

function disegnaAP() {
  $("#aps").innerHTML = dati.ap.map((a) => {
    const ow = a.openwisp;
    return `<div class="card"><h4><span class="dot ${a.online ? "ok" : "bad"}"></span>${esc(nomeAP(a.nome))}<button class="link" data-ap-rinomina="${esc(a.nome)}">rinomina</button></h4>
      <div class="big">${a.online ? `${a.clienti.length} client` : "Offline"}</div>
      <dl><dt>Modello</dt><dd>${esc(a.modello || "—")}</dd><dt>Firmware</dt><dd>${esc(a.versione || "—")}</dd>
      <dt>Acceso da</dt><dd>${durata(a.uptime)}</dd>
      <dt>OpenWISP</dt><dd>${ow ? `config ${esc(ow.config)} · salute ${esc(ow.salute)}` : "non registrato"}</dd></dl>
      ${[...a.radio].sort((x, y) => String(x.ssid).localeCompare(String(y.ssid), undefined, { sensitivity: "base", numeric: true }) || ghz(x.banda) - ghz(y.banda)).map((r) => `<div class="radio"><dl><dt>${esc(r.banda)} · canale ${esc(r.canale)}</dt><dd>${esc(r.ssid)}</dd>
        <dt>Client</dt><dd>${r.clienti}</dd><dt>Potenza</dt><dd>${esc(r.txpower)} dBm</dd></dl></div>`).join("")}
      ${a.online ? `<div class="celle-btn"><button class="btn piccolo grigio" data-ap-scan="${esc(a.nome)}">Scansione canali</button>
        ${ow ? `<button class="btn piccolo grigio" data-ap-radio="${esc(a.nome)}">Canale e potenza</button>` : ""}
        <button class="btn piccolo rosso" data-ap-riavvia="${esc(a.nome)}">Riavvia</button></div>` : ""}</div>`;
  }).join("") || `<p class="muted">Nessun access point configurato.</p>`;
}

let porte = null;
const nomePorta = (p) => `${p[0]} porta ${p[1]}`;

async function caricaPorte() {
  const prima = porte;
  try { porte = await api("/api/porte"); } catch { return; }
  if (prima && prima.porte?.quando !== porte.porte?.quando && !$("#p-mappa").hidden) disegnaMappa();   // ricerca finita: la mappa a schermo e' quella vecchia
  const st = porte.stato;
  for (const el of document.querySelectorAll("#porte-stato, #mappa-stato")) aggiornaStatoPorte(el, st);
  for (const b of document.querySelectorAll("#porte-avvia, #mappa-avvia, #riconosci-avvia, #mappa-riconosci")) b.disabled = !!(st?.in_corso || porte.richiesta);
}

function aggiornaStatoPorte(el, st) {
  if (st?.in_corso && st.modo === "nmap") el.textContent = t("Riconoscimento dei dispositivi in corso…");
  else if (st?.in_corso || porte.richiesta) el.textContent = st?.totale ? t("Ricerca delle porte") + `: ${st.fatti || 0}/${st.totale}` : t("Ricerca delle porte in attesa…");
  else if (st?.errore) el.textContent = t("Ricerca delle porte non riuscita") + `: ${st.errore}`;
  else if (porte.porte) el.textContent = t("Porte cercate") + ` ${quando(porte.porte.quando)}` + (porte.porte.origine?.length ? ` · ${t("punto di partenza")}: ${porte.porte.origine.map(nomePorta).join(", ")}` : "");
  else el.textContent = "";
}

const riconosciutoDi = (mac) => porte?.riconosciuti?.dispositivi?.[mac];

const PORTE_WEB = [80, 443, 3000, 5000, 8000, 8006, 8080, 8123, 8443, 9000, 9443, 10000], PORTE_TLS = [443, 8006, 8443, 9443];
// indirizzi delle interfacce web di un dispositivo, dalle porte aperte trovate da nmap
function linkWeb(x) {
  return (riconosciutoDi(x.mac)?.servizi || []).filter((s) => PORTE_WEB.includes(s.porta) || /http/.test(s.nome))
    .map((s) => `${s.ssl || PORTE_TLS.includes(s.porta) || /https|ssl/.test(s.nome) ? "https" : "http"}://${x.ip}:${s.porta}/`);
}

function porteDi(mac) {
  const r = porte?.porte?.dispositivi?.[mac];
  if (!r) return "";
  if (!r.visto) return t("non risponde ai ping");
  return r.foglia?.length ? r.foglia.map(nomePorta).join(" · ") : t("sulla stessa macchina della sonda o dietro il suo stesso switch");
}

const ACC_DRIVER_ETICHETTE = { "zyxel-xgs": "Zyxel", "netgear-plus": "Netgear Plus", opnsense: "OPNsense", openwrt: "OpenWrt" };

function cartaVlan() {
  return `<div class="card" id="pv-card" hidden><h4>${esc(t("VLAN delle porte"))}</h4><p class="nota-stato" id="pv-nota"></p>
    <table class="tab-vlan"><thead><tr><th>${esc(t("Porta"))}</th><th>${esc(t("Stato"))}</th><th>${esc(t("VLAN senza tag"))}</th><th>${esc(t("VLAN con tag"))}</th><th></th></tr></thead><tbody id="pv-righe"></tbody></table>
    <p class="msg" id="pv-msg"></p></div>`;
}

async function caricaVlanPorte(ip) {
  if (!$("#pv-card")) return;
  try {
    const r = await api(`/api/vlan-porte?ip=${encodeURIComponent(ip)}`);
    const card = $("#pv-card");   // dopo l'attesa: la scheda può essere stata ridisegnata
    if (!card) return;
    card.hidden = !r.porte.length;
    if (!r.porte.length) return;
    const tag = (n) => r.vlan.filter((v) => (v.tagged || []).includes(n)).map((v) => v.id).join(", ");
    $("#pv-nota").textContent = r.info.nota_vlan || (r.scrive ? "" : t("Si leggono ma da qui non si cambiano."));
    $("#pv-righe").innerHTML = r.porte.map((p) => `<tr data-porta="${p.n}" data-su="${p.su ? 1 : 0}"><td>${esc(p.nome)}</td><td>${p.su ? "● " + esc(p.velocita || t("collegata")) : "○"}</td>
      <td><input class="v-pvid" type="number" min="1" max="4094" value="${esc(p.pvid ?? "")}" ${r.scrive ? "" : "disabled"}></td>
      <td><input class="v-tag" value="${esc(tag(p.n))}" placeholder="10, 20" ${r.scrive ? "" : "disabled"}></td>
      <td>${r.scrive ? `<button class="btn piccolo v-ok">${esc(t("Applica"))}</button>` : ""}</td></tr>`).join("");
    card.dataset.ip = ip;
  } catch (e) { const c = $("#pv-card"); if (c) { c.hidden = false; $("#pv-nota").textContent = `${t("Porte non leggibili")}: ${e.message}`; } }
}

document.addEventListener("click", async (ev) => {
  const b = ev.target.closest(".v-ok");
  if (!b) return;
  const tr = b.closest("tr"), card = $("#pv-card"), m = $("#pv-msg");
  const corpo = { ip: card.dataset.ip, porta: +tr.dataset.porta, pvid: +tr.querySelector(".v-pvid").value,
    tagged: tr.querySelector(".v-tag").value.split(/[ ,]+/).filter(Boolean).map(Number), conferma: false };
  if (tr.dataset.su === "1") {
    if (!confirm(t("La porta ha un cavo collegato. Cambiarle la VLAN può far cadere il collegamento: se è quello da cui gestisci questo apparato o la rete, perdi l'accesso. Continuare?"))) return;
    corpo.conferma = true;
  }
  b.disabled = true; m.className = "msg"; m.textContent = t("Applico… la sonda ci mette qualche decina di secondi.");
  try {
    const r = await api("/api/vlan-porte", { method: "POST", body: JSON.stringify(corpo) });
    for (let i = 0; i < 90; i++) {   // la prima volta su un AP si aspetta anche che OpenWISP gli porti il permesso
      await new Promise((ok) => setTimeout(ok, 3000));
      if (i === 8) m.textContent = t("Ancora in corso. La prima volta su un access point può servire qualche minuto.");
      const e = await api("/api/vlan-porte/esito");
      if (e.id === r.id) {
        m.textContent = e.ok ? t("Fatto. Lo stato qui sotto è riletto dall'apparato.") : e.errore; m.className = "msg " + (e.ok ? "ok" : "err");
        await caricaVlanPorte(card.dataset.ip);
        break;
      }
    }
  } catch (er) { m.textContent = er.message; m.className = "msg err"; }
  b.disabled = false;
});

const ACC_TIPI = ["switch", "ap", "router", "rete"];   // apparati di rete: gli altri (server, PC) non hanno un driver, niente da chiedere
function formAccesso(ip, tipo) {
  return `<div class="card" id="acc-card" data-ip="${esc(ip)}" ${ACC_TIPI.includes(tipo) ? "" : "hidden"}><h4>Accesso al dispositivo</h4>
    <p class="nota-stato" id="acc-stato"></p>
    <details id="acc-det"><summary>${esc(t("Utente e password"))}</summary>
    <form id="f-acc">
      <label>IP<input name="ip" class="mono" value="${esc(ip)}" required></label>
      <label>Tipo<select name="driver"><option value="">${esc(t("riconosci da solo"))}</option></select></label>
      <label>Utente<input name="utente" autocomplete="off" maxlength="64"></label>
      <label>Password<input name="password" type="password" autocomplete="new-password" maxlength="128"></label>
      <button class="btn" type="submit">${esc(t("Salva e prova"))}</button>
      <p class="muted nota">${esc(t("Utente e password restano salvati in owlnest: si rivedono nella pagina Password, con il codice. Per OPNsense: utente = chiave API, password = segreto API."))}</p>
      <p class="msg" id="m-acc"></p>
    </form></details></div>`;
}

async function caricaAccesso(ip) {
  const card = $("#acc-card");
  if (!card) return;
  try {
    const r = await api("/api/accessi");
    card.querySelector("[name=driver]").insertAdjacentHTML("beforeend", r.driver.map((d) => `<option value="${esc(d)}">${esc(ACC_DRIVER_ETICHETTE[d] || d)}</option>`).join(""));
    const a = r.accessi.find((v) => v.ip === ip);
    $("#acc-stato").textContent = !r.scrivibile ? t("owlnest non riesce a salvare l'accesso: controlla i permessi del file di configurazione.")
      : a ? `${a.configurato ? t("Accesso già configurato") : t("Accesso salvato")}${a.ha_password ? "" : " · " + t("senza password")}${a.utente ? " · " + a.utente : ""} · ${a.esito ? (a.esito.ok ? "✓ " + t("funziona") + (a.esito.driver ? " (" + a.esito.driver + ")" : "") : a.esito.errore) : t("mai provato")}` : t("Nessun accesso salvato.");
    if (a) { card.hidden = false; card.querySelector("[name=utente]").value = a.utente; card.querySelector("[name=driver]").value = a.driver; }
    $("#acc-det").open = !(a && a.esito && a.esito.ok);   // già a posto: utente e password restano chiusi
  } catch (e) { $("#acc-stato").textContent = e.message; }
}

const attrNodo = (n) => `data-tipo="${esc(n.tipo === "lan" || n.tipo === "wifi" ? n.icona || "" : n.tipo)}" data-chiave="${esc(n.chiave || n.mac || n.ip || n.id)}" data-ip="${esc(n.ip || "")}" data-nome="${esc(n.nome)}" data-annuncio="${esc(n.nome_annunciato || "")}" class="chip"`;
// Il nome con cui il dispositivo si annuncia, in piccolo sotto quello mostrato: serve solo se sono diversi.
const subAnnuncio = (annuncio, nome) => annuncio && annuncio.toLowerCase() !== (nome || "").toLowerCase()
  ? `<small class="sub">${esc(t("Si annuncia come"))} ${esc(annuncio)}</small>` : "";
const btnNome = (chiave, nome) => `<button class="link" data-nome-vista="${esc(chiave)}" data-nome="${esc(nome)}">${esc(t("modifica"))}</button>`;

document.addEventListener("click", async (ev) => {   // nome solo per la vista: non si scrive su nessun apparato
  const b = ev.target.closest("[data-nome-vista]");
  if (!b) return;
  const nome = prompt(t("Nome mostrato in owlnest (vuoto = nome originale). Non cambia il nome sul dispositivo:"), b.dataset.nome);
  if (nome === null) return;
  try {
    await api("/api/nome-vista", { method: "POST", body: JSON.stringify({ chiave: b.dataset.nomeVista, nome }) });
    mappaLista = null;
    await aggiorna(); if (location.hash === "#mappa") await disegnaMappa();
    $("#dettaglio").hidden = true;
  } catch (e) { alert(e.message); }
});

function dettaglioIp(ip, nome, chiave, tipo, annuncio) {   // nodo della mappa o riga della lista senza scheda dispositivo (switch, AP, host): nome, accesso e VLAN
  $("#dettaglio-corpo").innerHTML = `<h2>${esc(nome)}${btnNome(chiave || ip, nome)}${subAnnuncio(annuncio, nome)}</h2>` + (ip
    ? `<div class="card"><dl><dt>Indirizzo IP</dt><dd class="mono">${esc(ip)}</dd></dl></div><div class="azioni">${cartaVlan()}${formAccesso(ip, tipo)}</div>`
    : `<div class="card"><p class="muted">${esc(t("Nodo senza indirizzo IP: si può solo rinominare."))}</p></div>`);
  $("#dettaglio").hidden = false;
  if (ip) { caricaAccesso(ip); caricaVlanPorte(ip); }
}

document.addEventListener("submit", async (ev) => {
  if (ev.target.id !== "f-acc") return;
  ev.preventDefault();
  const f = new FormData(ev.target), m = $("#m-acc");
  m.textContent = "…"; m.className = "msg";
  try {
    const r = await api("/api/accessi", { method: "POST", body: JSON.stringify(Object.fromEntries(f)) });
    ev.target.querySelector("[name=password]").value = "";
    m.textContent = r.avviata ? t("Salvato. Provo l'accesso, ci vuole qualche decina di secondi.") : t("Salvato. C'è già una scoperta in corso: l'accesso sarà provato alla prossima.");
    m.className = "msg ok";
    const ip = f.get("ip");
    for (let i = 0; i < 20 && r.avviata; i++) {   // aspetta la fine della prova (la sonda parte da sola)
      await new Promise((ok) => setTimeout(ok, 5000));
      const s = (await api("/api/scoperta")).stato;
      if (s && !s.in_corso) break;
    }
    await caricaAccesso(ip);
    await caricaVlanPorte(ip);   // la prova ha riletto l'apparato: porte e VLAN compaiono subito
    const a = (await api("/api/accessi")).accessi.find((v) => v.ip === ip);
    if (r.avviata && a && a.esito) { m.textContent = a.esito.ok ? t("Accesso riuscito: le impostazioni dell'apparato sono qui sopra.") : a.esito.errore; m.className = "msg " + (a.esito.ok ? "ok" : "err"); }
  } catch (e) { m.textContent = e.message; m.className = "msg err"; }
});

function dettaglio(mac) {
  const x = dati.dispositivi.find((d) => d.mac === mac);
  if (!x) return;
  const w = x.wifi;
  $("#dettaglio-corpo").innerHTML = `<h2>${esc(x.nome)}${btnNome(x.mac, x.nome)}${subAnnuncio(x.nome_annunciato, x.nome)}</h2>
    <div class="card"><dl>
      <dt>Stato</dt><dd>${x.online ? "attivo adesso" : `non attivo · ${quando(x.ultimo_contatto)}`}</dd>
      <dt>Indirizzo IP</dt><dd class="mono">${esc(x.ip || "—")}${x.ip_fisso ? " (fisso)" : ""}</dd>
      ${x.ipv6?.length ? `<dt>IPv6</dt><dd class="mono">${x.ipv6.map(esc).join("<br>")}</dd>` : ""}
      <dt>MAC</dt><dd class="mono">${esc(x.mac)}</dd>
      ${x.nome_fonte ? `<dt>Nome rilevato da</dt><dd>${esc(t(x.nome_fonte))}</dd>` : ""}
      <dt>Produttore</dt><dd>${esc(x.produttore || (x.mac_privato ? t("MAC privato") : "—"))}</dd>
      <dt>Rete</dt><dd>${esc(x.rete || "—")}</dd>
      ${porteDi(x.mac) ? `<dt>Porta switch</dt><dd>${esc(porteDi(x.mac))}</dd>` : ""}
      ${riconosciutoDi(x.mac)?.os ? `<dt>Sistema</dt><dd>${esc(riconosciutoDi(x.mac).os)}</dd>` : ""}
      ${riconosciutoDi(x.mac)?.ruolo ? `<dt>Ruolo</dt><dd>${esc(riconosciutoDi(x.mac).ruolo)}</dd>` : ""}
      ${x.ip && linkWeb(x).length ? `<dt>Interfaccia web</dt><dd>${linkWeb(x).map((u) => `<a href="${esc(u)}" target="_blank" rel="noopener noreferrer">${esc(u)}</a>`).join("<br>")}</dd>` : ""}
      ${riconosciutoDi(x.mac)?.servizi?.length ? `<dt>Servizi</dt><dd class="mono">${riconosciutoDi(x.mac).servizi.map((s) => esc(`${s.porta} ${s.prodotto || s.nome}`)).join("<br>")}</dd>` : ""}
      ${w ? `<dt>Access point</dt><dd>${esc(nomeAP(w.ap))}</dd><dt>Wi‑Fi</dt><dd>${esc(w.ssid)} · ${esc(w.band)}</dd>
        <dt>Segnale</dt><dd>${barre(w.tacche)}${esc(w.signal)} dBm</dd>
        <dt>Velocità ↓/↑</dt><dd>${bps((w.tx_rate || 0) * 1000)} / ${bps((w.rx_rate || 0) * 1000)}</dd>
        <dt>Traffico ↓/↑</dt><dd>${byte(w.tx_bytes)} / ${byte(w.rx_bytes)}</dd>
        ${w.standard ? `<dt>Standard</dt><dd>${esc(w.standard)}</dd>` : ""}
        ${w.larghezza ? `<dt>Larghezza canale</dt><dd>${esc(w.larghezza)} MHz</dd>` : ""}
        ${w.flussi ? `<dt>Flussi</dt><dd>${esc(w.flussi)}</dd>` : ""}
        ${w.rumore != null && w.signal != null ? `<dt>Segnale sul rumore</dt><dd>${esc(w.signal - w.rumore)} dB</dd>` : ""}
        ${w.da_secondi != null ? `<dt>Collegato da</dt><dd>${durata(w.da_secondi)}</dd>` : ""}` : ""}
      <dt>Fonti</dt><dd>${esc(x.fonti.join(", "))}</dd>
    </dl></div>
    <div class="azioni">
      <div class="card"><h4>Nome e indirizzo IP</h4>
        <form id="f-nome">
          <label>Nome<input name="nome" required maxlength="63" value="${esc([x.mac, x.ip, x.produttore].includes(x.nome) ? "" : x.nome)}" placeholder="es. TV della sala"></label>
          <label>Nome nella rete (DNS)<input name="nome_dns" class="mono" maxlength="63" value="${esc(x.fonti.includes("dnsmasq-host") ? x.nome_rete : "")}" placeholder="ricavato dal nome"></label>
          <label class="riga"><input type="checkbox" name="ip_fisso" ${x.ip_fisso ? "checked" : ""}> Assegna sempre lo stesso IP</label>
          <label>IP fisso<input name="ip" class="mono" value="${esc(x.ip || "")}"></label>
          <button class="btn" type="submit">Salva</button>
          <p class="muted nota">Il nuovo IP vale dal prossimo rinnovo DHCP del dispositivo (o scollegandolo e ricollegandolo).</p>
          <p class="msg" id="m-nome"></p>
        </form></div>
      <div class="card"><h4>Accesso a Internet</h4>
        <p class="nota-stato">${x.bloccato ? "Bloccato: il dispositivo vede la rete di casa ma non Internet." : "Consentito."}</p>
        <button class="btn ${x.bloccato ? "verde" : "rosso"}" id="b-blocco">${x.bloccato ? "Riattiva Internet" : "Blocca Internet"}</button>
        <p class="msg" id="m-blocco"></p></div>
      ${x.ip ? cartaVlan() + formAccesso(x.ip, "") : ""}
      <div class="card"><h4>Orari e protezione</h4><div id="profilo" class="modulo"><p class="muted">Carico…</p></div></div>
      ${w ? `<div class="card"><h4>Wi‑Fi</h4>
        <p class="nota-stato">Collegato a ${esc(nomeAP(w.ap))} su ${esc(w.band)}.</p>
        <div class="modulo">
          ${destinazioni(w).length ? `<label>Sposta su<select id="sposta-dest">${destinazioni(w).map((d) =>
            `<option value="${esc(d.ap)}|${esc(d.iface)}">${esc(nomeAP(d.ap))} · ${esc(d.banda)} · canale ${esc(d.canale)}</option>`).join("")}</select></label>
          <button class="btn" id="b-sposta">Sposta</button>` : ""}
          <button class="btn grigio" id="b-disconnetti">Disconnetti dal Wi‑Fi</button>
          <p class="muted nota">"Sposta" chiede al dispositivo di passare all'altro access point o banda (802.11v): quasi tutti i telefoni e portatili recenti accettano. "Disconnetti" lo fa ricollegare da capo.</p>
          <p class="msg" id="m-wifi-disp"></p></div></div>` : ""}
    </div>`;
  $("#dettaglio").hidden = false;
  if (x.ip) { caricaAccesso(x.ip); caricaVlanPorte(x.ip); }
  $("#f-nome").onsubmit = async (ev) => {
    ev.preventDefault();
    const f = new FormData(ev.target), b = ev.target.querySelector("button"), m = $("#m-nome");
    b.disabled = true; m.className = "msg"; m.textContent = "Applico su OPNsense…";
    try {
      const r = await api(`/api/dispositivo/${encodeURIComponent(mac)}/nome`, { method: "POST",
        body: JSON.stringify({ nome: f.get("nome"), nome_dns: f.get("nome_dns"), ip_fisso: f.get("ip_fisso") === "on", ip: f.get("ip") }) });
      m.className = "msg ok"; m.textContent = `Salvato. Nome nella rete: ${r.nome_dns}`; ev.target.elements.nome_dns.value = r.nome_dns;
      await aggiorna();
    } catch (e) { m.className = "msg err"; m.textContent = e.message; }
    b.disabled = false;
  };
  if (w) {
    const azione = async (b, op, corpo) => {
      b.disabled = true; msg("#m-wifi-disp", "Invio all'access point…");
      try {
        await api(`/api/wifi/cliente/${encodeURIComponent(mac)}/${op}`, { method: "POST", body: JSON.stringify(corpo || {}) });
        msg("#m-wifi-disp", op === "sposta" ? "Richiesta inviata: tra qualche secondo il dispositivo dovrebbe comparire sulla nuova rete." : "Disconnesso: si ricollegherà da solo.", "ok");
      } catch (e) { msg("#m-wifi-disp", e.message, "err"); }
      b.disabled = false;
    };
    $("#b-disconnetti").onclick = (ev) => azione(ev.target, "disconnetti");
    if ($("#b-sposta")) $("#b-sposta").onclick = (ev) => {
      const [ap, iface] = $("#sposta-dest").value.split("|");
      azione(ev.target, "sposta", { ap, iface });
    };
  }
  caricaProfilo(mac);
  $("#b-blocco").onclick = async (ev) => {
    const b = ev.target, m = $("#m-blocco");
    b.disabled = true; m.className = "msg"; m.textContent = "Applico su OPNsense…";
    try {
      await api(`/api/dispositivo/${encodeURIComponent(mac)}/blocco`, { method: "POST", body: JSON.stringify({ bloccato: !x.bloccato }) });
      await aggiorna(); dettaglio(mac);
    } catch (e) { m.className = "msg err"; m.textContent = e.message; b.disabled = false; }
  };
}

function oggettoRegistro(o) {   // un MAC si legge col nome del dispositivo, se e' nell'elenco
  const x = dati?.dispositivi.find((d) => d.mac === o);
  return x ? `${esc(x.nome)}<span class="sub mono">${esc(o)}</span>` : `<span class="mono">${esc(o)}</span>`;
}

async function disegnaRegistro() {
  try {
    const r = await api("/api/registro");
    $("#registro").innerHTML = r.azioni.map((a) => `<tr>
      <td>${new Date(a.ts * 1000).toLocaleString(window.LOCALE, { dateStyle: "short", timeStyle: "short" })}</td>
      <td>${esc(a.azione)}</td><td>${oggettoRegistro(a.oggetto)}</td>
      <td class="hide-s">${esc(a.dettagli)}${a.revisione_prima ? `<span class="sub">revisione prima: ${esc(a.revisione_prima)}</span>` : ""}</td>
      <td class="${a.esito === "ok" ? "" : "err"}">${esc(a.esito)}${a.errore ? `<span class="sub">${esc(a.errore)}</span>` : ""}</td></tr>`).join("")
      || `<tr><td colspan="5" class="muted">Nessuna modifica.</td></tr>`;
  } catch (e) { /* 401 gestito da api() */ }
}

function pagina() {
  const p = (location.hash || "#panoramica").slice(1);
  document.querySelectorAll(".pagina").forEach((s) => (s.hidden = s.id !== `p-${p}`));
  if (p !== "password") chiudiPassword();
  if (p === "registro") disegnaRegistro();
  if (p === "porte") disegnaPorte();
  if (p === "mappa") { disegnaMappa(); caricaScoperta(); }
  if (p === "dhcp") { disegnaDHCP(); disegnaIPv6(); }
  if (p === "vlan") disegnaVLAN();
  if (p === "eventi") disegnaEventi();
  if (p === "diagnosi") disegnaDiagnosi();
  if (p === "panoramica") { disegnaTraffico(); leggiConnessioni(); disegnaVolume(); }
  if (p === "profili") disegnaProfili();
  if (p === "ap") { disegnaWifi(); disegnaOspiti(); disegnaReti(); disegnaVLAN(); }
  if (p === "vpn") disegnaVPN();
  if (p === "sistema") disegnaSistema();
  if (p === "certificati") disegnaCertificati();
  document.querySelectorAll(".side a").forEach((a) => a.classList.toggle("on", a.dataset.p === p));
  $("#side").classList.remove("open");
}

$("#login-form").onsubmit = async (ev) => {
  ev.preventDefault();
  const f = new FormData(ev.target);
  $("#login-err").textContent = "";
  try {
    await api("/api/login", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ utente: f.get("utente"), password: f.get("password"), codice: f.get("codice"), ricorda: f.get("ricorda") === "on" }) });
    ev.target.password.value = ""; ev.target.codice.value = "";
    avvia();
  } catch (e) { chiediFidato(); $("#login-err").textContent = e.message === "401" ? "Utente, password o codice errati" : e.message; }
};
$("#logout").onclick = async () => { await api("/api/logout", { method: "POST" }).catch(() => {}); mostraLogin(); };
$("#menu-btn").onclick = () => $("#side").classList.toggle("open");
$("#chiudi").onclick = () => ($("#dettaglio").hidden = true);
$("#cerca").oninput = () => dati && disegnaRete();
document.querySelectorAll("#tabs button").forEach((b) => (b.onclick = () => {
  filtro = b.dataset.f;
  document.querySelectorAll("#tabs button").forEach((x) => x.classList.toggle("on", x === b));
  disegnaRete();
}));
window.onhashchange = pagina;
for (const b of document.querySelectorAll("#porte-avvia, #mappa-avvia")) b.addEventListener("click", async () => {
  if (!confirm(t("Per qualche minuto owlnest manda molto traffico a ogni dispositivo per capire da quale porta passa. La rete puo' rallentare. Continuare?"))) return;
  try { await api("/api/porte/avvia", { method: "POST", body: "{}" }); } catch (e) { alert(e.message); }
  caricaPorte();
});
setInterval(() => { if (!$("#p-rete").hidden || !$("#p-mappa").hidden) caricaPorte(); }, 5000);

// Mappa: da sinistra (Internet) a destra. I dispositivi stanno in gruppi: una nuvola per ogni SSID, un riquadro per ogni porta di switch.
const ICONE_MAPPA = { internet: "🌐", router: "🛡️", switch: "🔀", host: "🗄️", ap: "📡", telefono: "📱", pc: "💻", server: "🖥️", tv: "📺", stampante: "🖨️", iot: "💡", rete: "🔌", altro: "▫️" };
const tinta = (s) => { let h = 0; for (const c of s || "") h = (h * 31 + c.charCodeAt(0)) % 360; return h; };
const corto = (s, n) => (s.length > n ? s.slice(0, n - 1) + "…" : s);

// il nome e' gia' il produttore (nome di ripiego): non si scrive due volte
const ripete = (n) => !n.produttore || n.nome.toLowerCase().startsWith(n.produttore.toLowerCase().slice(0, 8));

function nuvola(x, y, w, h) {
  // contorno a "bolle": archi verso l'esterno, in senso orario, lungo i quattro lati
  const kx = Math.max(2, Math.round(w / 22)), ky = Math.max(2, Math.round(h / 22)), dx = w / kx, dy = h / ky;
  let d = `M${x},${y}`;
  for (let i = 0; i < kx; i++) d += ` a${dx / 2},${dx / 2} 0 0 1 ${dx},0`;
  for (let i = 0; i < ky; i++) d += ` a${dy / 2},${dy / 2} 0 0 1 0,${dy}`;
  for (let i = 0; i < kx; i++) d += ` a${dx / 2},${dx / 2} 0 0 1 ${-dx},0`;
  for (let i = 0; i < ky; i++) d += ` a${dy / 2},${dy / 2} 0 0 1 0,${-dy}`;
  return d + "Z";
}

// fila di porte: piena = c'e' un collegamento misurato, vuota = nessun collegamento noto
function porteSwitch(n, cx, y) {
  const W = 13, G = 2, tot = n.n_porte * (W + G) - G;
  let s = "";
  for (let i = 1; i <= n.n_porte; i++) {
    const x0 = cx - tot / 2 + (i - 1) * (W + G), uso = n.usate.includes(i), su = (n.su || []).includes(i), cl = uso ? "usata" : su ? "su" : "";
    const tt = `${t("porta")} ${i}${n.velocita?.[i] ? " · " + n.velocita[i] : ""}${su ? " · " + t("cavo collegato") : n.su?.length ? " · " + t("scollegata") : ""}`;
    s += `<g><title>${esc(tt)}</title><rect class="porta ${cl}" x="${x0}" y="${y}" width="${W}" height="${W}" rx="2"/><text class="pn ${cl}" x="${x0 + W / 2}" y="${y + 9.5}" text-anchor="middle">${i}</text></g>`;
  }
  return s;
}

async function disegnaMappa() {
  let m;
  try { m = await api("/api/mappa"); } catch { return; }
  await caricaPorte();
  const nodi = new Map(m.nodi.map((n) => [n.id, n]));
  const padre = new Map(), figli = new Map();
  for (const a of m.archi) {
    if (padre.has(a.a) || !nodi.has(a.da) || !nodi.has(a.a)) continue;
    padre.set(a.a, a);
    figli.set(a.da, [...(figli.get(a.da) || []), a.a]);
  }
  // Albero con i gruppi: i dispositivi di uno stesso padre e della stessa etichetta (SSID o porta) finiscono insieme.
  const IT = 24, CAP = 30, PAD = 10, GW = 232, COLW = 270, MARG = 30;
  const albero = (id) => {
    const n = nodi.get(id), ids = figli.get(id) || [];
    const kids = [], gruppi = new Map();
    for (const c of ids) {
      const cn = nodi.get(c);
      if (cn.tipo === "lan" || cn.tipo === "wifi") {
        const et = padre.get(c).porta;
        const aria = n.tipo === "ap" && cn.tipo === "wifi";   // un AP può avere anche apparati attaccati con il cavo
        const chiave = aria ? et || "Wi‑Fi" : et || "", kk = `${chiave}|${cn.vlan || ""}`;
        if (!gruppi.has(kk)) gruppi.set(kk, { kind: "gruppo", tipo: aria ? "nuvola" : "porta", titolo: chiave, vlan: cn.vlan || null, items: [] });
        gruppi.get(kk).items.push(cn);
      } else kids.push(albero(c));
    }
    const gs = [...gruppi.values()].map((g) => {
      if (!g.titolo) g.titolo = t("Rete locale");
      g.items.sort((a, b) => a.nome.localeCompare(b.nome));
      g.h = CAP + g.items.length * IT + PAD;
      if (g.tipo === "nuvola") g.bande = [...new Set(g.items.map((i) => i.banda).filter(Boolean))].join(" · ");
      return g;
    });
    return { kind: "nodo", n, kids: [...kids, ...gs] };
  };
  const GAP = 18;
  const alt = (x) => (x.kind === "gruppo" ? x.h + (x.tipo === "nuvola" ? 12 : 0) : Math.max(x.n.tipo === "switch" ? 80 : 64, x.kids.reduce((s, k) => s + alt(k) + GAP, -GAP)));
  const cx = new Map();
  let maxProf = 0, bordi = [];
  const colloca = (x, prof, top) => {
    maxProf = Math.max(maxProf, prof);
    const px = MARG + prof * COLW;
    if (x.kind === "gruppo") { x.x = px; x.y = top + (x.tipo === "nuvola" ? 6 : 0); return x.y + x.h / 2; }
    let t0 = top, ys = [];
    for (const k of x.kids) { ys.push(colloca(k, prof + 1, t0)); t0 += alt(k) + GAP; }
    const cy = ys.length ? (ys[0] + ys[ys.length - 1]) / 2 : top + 32;
    x.x = px; x.cy = cy;
    for (let i = 0; i < x.kids.length; i++) bordi.push({ da: x, a: x.kids[i], y2: ys[i] });
    return cy;
  };
  const radice = albero("internet");
  colloca(radice, 0, MARG);
  const conFigli = (id, liv) => [{ n: nodi.get(id), liv }, ...(figli.get(id) || []).flatMap((c) => conFigli(c, liv + 1))];   // un AP senza posto porta con sé i suoi client
  const nc = (m.non_collocati || []).filter((id) => nodi.has(id)).flatMap((id) => conFigli(id, 0));
  const hAlbero = Math.max(160, alt(radice) + MARG * 2), hNc = nc.length ? CAP + nc.length * IT + PAD + MARG : 0;
  const h = hAlbero + hNc;
  const w = MARG * 2 + maxProf * COLW + GW + 20;

  const tip = (n) => esc([n.nome, n.ip, n.mac_privato ? t("MAC privato") : n.mac, n.produttore, n.ruolo, n.os, n.rete, n.ssid && `${n.ssid} ${n.banda || ""}`.trim(), (n.fonti || []).join(", ")].filter(Boolean).join(" · "));
  let svg = "";
  for (const b of bordi) {
    const p = b.da, q = b.a, x1 = p.x + 20, x2 = q.x - (q.kind === "gruppo" ? 0 : 20), mx = (x1 + x2) / 2;
    const et = q.kind === "gruppo" ? "" : padre.get(q.n.id)?.porta || "";
    const arco = padre.get(q.kind === "gruppo" ? q.items[0].id : q.n.id);
    const certo = arco ? arco.certo : true;
    const vl = arco?.vlan, stile = vl ? ` style="stroke:hsl(${tinta(String(vl))} 70% 55%)"` : "";
    svg += `<path class="arco ${vl ? "vlan" : certo ? "certo" : "dedotto"}"${stile} d="M${x1},${p.cy} C${mx},${p.cy} ${mx},${b.y2} ${x2},${b.y2}"/>`;
    if (et) svg += `<text class="et" x="${mx}" y="${(p.cy + b.y2) / 2 - 5}" text-anchor="middle">${esc(et)}</text>`;
  }
  const disegna = (x) => {
    if (x.kind === "nodo") {
      const n = x.n, ic = ICONE_MAPPA[n.tipo] || ICONE_MAPPA.altro;
      svg += `<g ${n.tipo === "internet" ? "" : attrNodo(n)}><title>${esc(n.nome)}${n.ip ? " · " + esc(n.ip) : ""}</title><rect class="nodo-${n.tipo}" x="${x.x - 20}" y="${x.cy - 20}" width="40" height="40" rx="${n.tipo === "ap" ? 20 : 9}"/>`
        + `<text class="ico" x="${x.x}" y="${x.cy + 7}" text-anchor="middle">${ic}</text>`
        + `<text x="${x.x}" y="${x.cy + 36}" text-anchor="middle" class="nome">${esc(corto(n.nome, 22))}</text>`
        + (n.tipo === "switch" && n.n_porte ? porteSwitch(n, x.x, x.cy + 44) : "") + `</g>`;
      x.kids.forEach(disegna);
      return;
    }
    const col = x.tipo === "nuvola" ? tinta(x.titolo) : null;
    const forma = x.tipo === "nuvola"
      ? `<path d="${nuvola(x.x, x.y, GW, x.h)}" style="fill:hsl(${col} 70% 50% / .10);stroke:hsl(${col} 55% 48%);stroke-width:1.6"/>`
      : `<rect class="riquadro" x="${x.x}" y="${x.y}" width="${GW}" height="${x.h}" rx="10"/>`;
    svg += forma + `<text class="titolo" x="${x.x + 14}" y="${x.y + 19}">${x.tipo === "nuvola" ? "📶 " : ""}${esc(corto(x.titolo, 27))}${x.vlan ? ` <tspan class="vlan-etichetta" style="fill:hsl(${tinta(String(x.vlan))} 70% 62%)">VLAN ${x.vlan}</tspan>` : ""}${x.bande ? ` <tspan class="et">${esc(x.bande)}</tspan>` : ""}</text>`;
    x.items.forEach((n, i) => {
      const y = x.y + CAP + i * IT + 12;
      svg += `<g ${n.mac ? `data-mac="${esc(n.mac)}" ` : ""}${attrNodo(n)}><title>${tip(n)}</title><text class="ico" x="${x.x + 14}" y="${y + 4}">${ICONE_MAPPA[n.icona] || ICONE_MAPPA.altro}</text>`
        + `<text x="${x.x + 34}" y="${y + 4}">${esc(corto(n.nome, ripete(n) ? 26 : 15))}</text>`
        + (!ripete(n) && (n.ruolo || n.produttore || n.mac_privato) ? `<text class="et" x="${x.x + GW - 12}" y="${y + 4}" text-anchor="end">${esc(corto(n.ruolo || n.produttore || t("MAC privato"), 14))}</text>` : "") + `</g>`;
    });
  };
  disegna(radice);
  if (nc.length) {   // niente linee: owlnest non ha una misura per dire dove stanno
    const y0 = hAlbero - MARG / 2;
    svg += `<rect class="riquadro" x="${MARG}" y="${y0}" width="${GW + 60}" height="${CAP + nc.length * IT + PAD}" rx="10" style="stroke-dasharray:4 4"/>`
      + `<text class="titolo" x="${MARG + 14}" y="${y0 + 19}">${esc(t("Non collocati"))} <tspan class="et">${esc(t("nessuna misura"))}</tspan></text>`;
    nc.forEach(({ n, liv }, i) => {
      const y = y0 + CAP + i * IT + 12, dx = MARG + liv * 18, dev = n.tipo === "lan" || n.tipo === "wifi";
      svg += `<g ${dev ? `data-mac="${esc(n.mac)}" ` : ""}${attrNodo(n)}><title>${dev ? tip(n) : esc(n.nome)}</title><text class="ico" x="${dx + 14}" y="${y + 4}">${ICONE_MAPPA[dev ? n.icona : n.tipo] || ICONE_MAPPA.altro}</text>`
        + `<text x="${dx + 34}" y="${y + 4}">${esc(corto(n.nome, 34 - liv * 3))}</text></g>`;
    });
  }
  const el = $("#mappa-svg");
  el.setAttribute("viewBox", `0 0 ${w} ${h}`); el.setAttribute("width", w); el.setAttribute("height", h);
  el.innerHTML = svg;
  $("#mappa-nota").textContent = m.nascosti ? `${m.nascosti} ${t("dispositivi non attivi non sono disegnati")}` : "";
}

caricaPorte();

// --- scoperta della rete: avvio, dispositivi da analizzare, accessi salvati ---
let scopertaTimer = null;
async function caricaScoperta() {
  let r;
  try { r = await api("/api/scoperta"); } catch { return; }
  const st = r.stato, vivo = st?.in_corso || r.richiesta;
  $("#scoperta-avvia").disabled = !!vivo;
  $("#scoperta-stato").textContent = vivo ? `${t("Scoperta in corso")}${st?.fase ? ` · ${st.fase}${st.totale ? ` ${st.fatti}/${st.totale}` : ""}` : ""}`
    : st?.errore ? st.errore : r.quando ? `${r.host} ${t("dispositivi trovati")} · ${data(Date.parse(r.quando) / 1000)}` : "";
  $("#scoperta-da").hidden = !r.da_analizzare.length;
  $("#scoperta-righe").innerHTML = r.da_analizzare.map((x) => `<tr data-ip="${esc(x.ip)}">
    <td><b>${esc(x.nome || x.produttore || x.ip)}</b><span class="sub mono">${esc(x.ip)}${x.mac ? " · " + esc(x.mac) : ""}</span><span class="sub">${esc(x.tipo)}${x.pagina?.titolo ? " · " + esc(x.pagina.titolo) : ""}</span></td>
    <td><select class="sc-tipo">${x.metodi.includes("ssh") ? `<option value="ssh">SSH</option>` : ""}${x.metodi.includes("web") ? `<option value="web">Web</option>` : ""}<option value="snmp">SNMP</option></select></td>
    <td><input class="sc-utente" placeholder="${esc(t("utente"))}" autocomplete="off"> <input class="sc-pw" type="password" placeholder="${esc(t("password"))}" autocomplete="new-password"><input class="sc-comm" placeholder="community" hidden></td>
    <td><button class="btn piccolo sc-vai">${esc(t("Analizza"))}</button></td></tr>`).join("");
  $("#scoperta-cred-box").hidden = !r.credenziali.length;
  $("#scoperta-cred").innerHTML = r.credenziali.map((c) => `<tr><td class="mono">${esc(c.ip)}</td><td>${esc(c.tipo.toUpperCase())}${c.utente ? " · " + esc(c.utente) : ""}</td>
    <td>${c.esito ? (c.esito.ok ? "✓ " + esc(t("funziona")) : esc(c.esito.errore || t("non riuscito"))) : "—"}</td>
    <td><button class="btn piccolo rosso sc-del" data-id="${esc(c.id)}">${esc(t("Elimina"))}</button></td></tr>`).join("");
  clearTimeout(scopertaTimer);
  if (vivo) scopertaTimer = setTimeout(caricaScoperta, 6000);
}

$("#scoperta-avvia").addEventListener("click", async () => {
  if (!confirm(t("owlnest cerca ogni dispositivo della rete con tutti i metodi che conosce. Su reti grandi può durare ore e genera traffico. Continuare?"))) return;
  try { await api("/api/scoperta/avvia", { method: "POST", body: "{}" }); } catch (e) { alert(e.message); }
  caricaScoperta();
});
$("#scoperta-da").addEventListener("change", (ev) => {
  if (!ev.target.classList.contains("sc-tipo")) return;
  const tr = ev.target.closest("tr"), snmp = ev.target.value === "snmp";
  tr.querySelector(".sc-comm").hidden = !snmp; tr.querySelector(".sc-utente").hidden = snmp; tr.querySelector(".sc-pw").hidden = snmp;
});
$("#scoperta-da").addEventListener("click", async (ev) => {
  const b = ev.target.closest(".sc-vai"); if (!b) return;
  const tr = b.closest("tr"), tipo = tr.querySelector(".sc-tipo").value;
  try {
    await api("/api/scoperta/credenziali", { method: "POST", body: JSON.stringify({ ip: tr.dataset.ip, tipo, utente: tr.querySelector(".sc-utente").value, password: tr.querySelector(".sc-pw").value, community: tr.querySelector(".sc-comm").value }) });
    tr.querySelector(".sc-pw").value = "";
  } catch (e) { alert(e.message); }
  caricaScoperta();
});
$("#scoperta-cred").addEventListener("click", async (ev) => {
  const b = ev.target.closest(".sc-del"); if (!b) return;
  try { await api(`/api/scoperta/credenziali/${b.dataset.id}/elimina`, { method: "POST", body: "{}" }); } catch (e) { alert(e.message); }
  caricaScoperta();
});

for (const b of document.querySelectorAll("#riconosci-avvia, #mappa-riconosci")) b.addEventListener("click", async () => {
  if (!confirm(t("owlnest scansiona ogni dispositivo con nmap per capire che sistema ha e che servizi offre. Dura qualche minuto. Continuare?"))) return;
  try { await api("/api/porte/avvia", { method: "POST", body: JSON.stringify({ modo: "nmap" }) }); } catch (e) { alert(e.message); }
  caricaPorte();
});

document.addEventListener("click", (ev) => {
  const e = ev.target.closest("[data-mac]"), i = ev.target.closest("[data-chiave]");
  if (e && dati?.dispositivi.some((d) => d.mac === e.dataset.mac)) dettaglio(e.dataset.mac);
  else if (i || e) { const d = (i || e).dataset; dettaglioIp(d.ip || "", d.nome || "", d.chiave, d.tipo, d.annuncio); }
});

// --- password degli apparati: arrivano solo dopo un codice 2FA, restano in memoria 3 minuti e mai nella pagina chiusa ---
let pwd = null, pwdTimer = null;
const PWD_USI = { api: "chiave e segreto API, non l'accesso alla pagina", servizio: "utente creato per owlnest, non root", condivisa: "utente creato per owlnest, non root: password ancora uguale su più access point", ssh: "accesso SSH", snmp: "community SNMP", web: "accesso web" };

function chiudiPassword() {
  clearTimeout(pwdTimer); pwd = null;
  $("#pwd-righe").innerHTML = ""; $("#pwd-aperte").hidden = true; $("#pwd-chiuse").hidden = false;
  if ($("#f-pwd").elements.id.value) svuotaFormPassword();
}
function svuotaFormPassword() {
  $("#f-pwd").reset(); $("#f-pwd").elements.id.value = "";
  $("#pwd-titolo").textContent = "Aggiungi una password"; $("#pwd-annulla").hidden = true;
}

function disegnaPassword() {
  const righe = [...pwd.mie.map((v) => ({ ...v, mia: true })), ...pwd.note];
  pwd.righe = righe;
  $("#pwd-righe").innerHTML = righe.map((v, i) => `<tr><td><span translate="no">${esc(v.nome || ACC_DRIVER_ETICHETTE[v.driver] || v.indirizzo)}</span><span class="sub mono" translate="no">${esc(v.indirizzo)}</span>
      ${v.uso ? `<span class="sub">${esc(PWD_USI[v.uso])}</span>` : ""}${v.nota ? `<span class="sub" translate="no">${esc(v.nota)}</span>` : ""}</td>
    <td><span class="mono pwd-testo" translate="no">${esc(v.utente || "—")}</span></td>
    <td>${v.password ? `<span class="mono pwd-testo" translate="no">${esc(v.password)}</span>` : `<span class="muted">non salvata in owlnest</span>`}</td>
    <td><div class="celle-btn">${v.password ? `<button class="btn piccolo grigio" type="button" data-pwd="copia" data-i="${i}">Copia</button>` : `<button class="btn piccolo" type="button" data-pwd="scrivi" data-i="${i}">Aggiungi</button>`}
      ${v.mia ? `<button class="btn piccolo grigio" type="button" data-pwd="scrivi" data-i="${i}">Modifica</button><button class="btn piccolo rosso" type="button" data-pwd="elimina" data-i="${i}">Elimina</button>` : ""}</div></td></tr>`).join("")
    || `<tr><td colspan="4" class="muted">Nessuna password salvata.</td></tr>`;
}

$("#f-pwd-apri").onsubmit = async (ev) => {
  ev.preventDefault();
  const f = ev.target, b = f.querySelector("button");
  b.disabled = true; msg("#m-pwd", "");
  try {
    const r = await api("/api/password/mostra", { method: "POST", body: JSON.stringify({ codice: f.elements.codice.value }) });
    if (location.hash === "#password") {   // nel frattempo si puo' aver cambiato pagina
      pwd = r; disegnaPassword();
      $("#pwd-chiuse").hidden = true; $("#pwd-aperte").hidden = false;
      clearTimeout(pwdTimer); pwdTimer = setTimeout(chiudiPassword, 180000);
    }
  } catch (e) { msg("#m-pwd", e.message, "err"); }
  f.reset(); b.disabled = false;
};
$("#pwd-nascondi").onclick = chiudiPassword;
$("#pwd-annulla").onclick = svuotaFormPassword;

$("#pwd-righe").onclick = async (ev) => {
  const b = ev.target.closest("[data-pwd]");
  if (!b) return;
  const v = pwd.righe[b.dataset.i];
  if (b.dataset.pwd === "copia") {
    try { await navigator.clipboard.writeText(v.password); msg("#m-pwd", "Password copiata.", "ok"); }
    catch { msg("#m-pwd", "Il browser non permette di copiare: seleziona la password a mano.", "err"); }
  } else if (b.dataset.pwd === "scrivi") {
    const e = $("#f-pwd").elements;
    for (const k of ["id", "nome", "indirizzo", "utente", "password", "nota"]) e[k].value = v[k] || "";
    if (v.mia) $("#pwd-titolo").textContent = "Modifica la password";
    $("#pwd-annulla").hidden = false; e.password.focus();
  } else if (confirm(t("Elimino questa password da owlnest? Non si può recuperare."))) {
    try {
      await api(`/api/password/${v.id}/elimina`, { method: "POST", body: "{}" });
      msg("#m-pwd", "Password eliminata.", "ok");
      if ($("#f-pwd").elements.id.value === v.id) svuotaFormPassword();
      if (pwd) { pwd.mie = pwd.mie.filter((x) => x.id !== v.id); disegnaPassword(); }
    } catch (e) { msg("#m-pwd", e.message, "err"); }
  }
};

$("#f-pwd").onsubmit = async (ev) => {
  ev.preventDefault();
  const voce = Object.fromEntries(new FormData(ev.target)), b = ev.target.querySelector("button[type=submit]");
  b.disabled = true;
  try {
    const r = await api("/api/password", { method: "POST", body: JSON.stringify(voce) });
    svuotaFormPassword(); msg("#m-pwd", "Password salvata.", "ok");
    if (pwd) {
      pwd.mie = [...pwd.mie.filter((x) => x.id !== r.id), { ...voce, id: r.id }];
      pwd.note = pwd.note.filter((x) => x.password || x.indirizzo !== voce.indirizzo.trim());
      disegnaPassword();
    }
  } catch (e) { msg("#m-pwd", e.message, "err"); }
  b.disabled = false;
};

// --- fase 2b: porte aperte, VPN, aggiornamenti e backup ----------------------
function msg(sel, testo, tipo = "") { const m = $(sel); m.className = `msg ${tipo}`; m.textContent = testo; }
const data = (ts) => ts ? new Date(ts * 1000).toLocaleString(window.LOCALE, { dateStyle: "short", timeStyle: "short" }) : "—";

async function disegnaPorte() {
  let r;
  try { r = await api("/api/inoltri"); } catch (e) { $("#inoltri").innerHTML = `<tr><td colspan="5" class="err">${esc(e.message)}</td></tr>`; return; }
  $("#inoltri").innerHTML = r.inoltri.map((x) => `<tr class="${x.attivo ? "" : "off"}">
    <td>${esc(x.descrizione || "—")}${x.gestito ? "" : `<span class="sub">creata in OPNsense</span>`}</td>
    <td class="mono">${esc(x.protocollo.toUpperCase())} ${esc(x.porta_esterna)}${x.sorgente ? `<span class="sub">solo da ${esc(x.sorgente)}</span>` : ""}</td>
    <td class="mono">${esc(x.ip)}:${esc(x.porta_interna || x.porta_esterna)}<span class="sub">${esc(nomeDaIp(x.ip))}</span></td>
    <td>${x.attivo ? "aperta" : "sospesa"}</td>
    <td>${x.gestito ? `<div class="celle-btn">
      <button class="btn piccolo grigio" data-porta="${esc(x.uuid)}" data-op="attivo" data-val="${x.attivo ? 0 : 1}">${x.attivo ? "Sospendi" : "Riattiva"}</button>
      <button class="btn piccolo rosso" data-porta="${esc(x.uuid)}" data-op="elimina">Chiudi</button></div>` : ""}</td></tr>`).join("")
    || `<tr><td colspan="5" class="muted">Nessuna porta aperta.</td></tr>`;
  const sel = $("#porta-disp"), scelto = sel.value;
  const fissi = (dati?.dispositivi || []).filter((x) => x.ip_fisso && x.ip).sort((a, b) => a.nome.localeCompare(b.nome));
  sel.innerHTML = fissi.map((x) => `<option value="${esc(x.mac)}">${esc(x.nome)} (${esc(x.ip)})</option>`).join("")
    || `<option value="">nessun dispositivo con IP fisso</option>`;
  if (scelto) sel.value = scelto;
}
function nomeDaIp(ip) { return (dati?.dispositivi || []).find((x) => x.ip === ip)?.nome || ""; }

$("#f-porta").onsubmit = async (ev) => {
  ev.preventDefault();
  const f = new FormData(ev.target), b = ev.target.querySelector("button");
  b.disabled = true; msg("#m-porta", "Applico su OPNsense…");
  try {
    await api("/api/inoltri", { method: "POST", body: JSON.stringify({ mac: f.get("mac"), descrizione: f.get("descrizione"),
      protocollo: f.get("protocollo"), porta_esterna: f.get("porta_esterna"), porta_interna: f.get("porta_interna") }) });
    msg("#m-porta", "Porta aperta.", "ok"); ev.target.reset(); disegnaPorte();
  } catch (e) { msg("#m-porta", e.message, "err"); }
  b.disabled = false;
};

async function disegnaVPN() {
  let r;
  try { r = await api("/api/vpn"); } catch (e) { $("#vpn-server").innerHTML = `<div class="card err">${esc(e.message)}</div>`; return; }
  const s = r.server;
  $("#vpn-server").innerHTML = `<div class="card"><h4><span class="dot ${s.attivo ? "ok" : "bad"}"></span>Server ${esc(s.nome)}</h4>
    <dl><dt>Indirizzo pubblico</dt><dd class="mono">${esc(r.endpoint)}</dd><dt>Rete VPN</dt><dd class="mono">${esc(s.rete)}</dd>
    <dt>DNS</dt><dd class="mono">${esc(s.dns || "—")}</dd><dt>Collegati adesso</dt><dd>${r.dispositivi.filter((d) => d.online).length} di ${r.dispositivi.length}</dd></dl></div>`;
  $("#vpn-disp").innerHTML = r.dispositivi.map((d) => `<tr class="${d.attivo ? "" : "off"}">
    <td><span class="dot ${d.online ? "ok" : ""}"></span></td>
    <td>${esc(d.nome)}${d.attivo ? "" : `<span class="badge">sospeso</span>`}${d.da ? `<span class="sub mono">da ${esc(d.da)}</span>` : ""}</td>
    <td class="mono hide-s">${esc(d.indirizzo)}</td>
    <td>${d.online ? "adesso" : d.ultimo_contatto ? data(d.ultimo_contatto) : "mai"}</td>
    <td class="hide-s">${byte(d.rx)} / ${byte(d.tx)}</td>
    <td><div class="celle-btn">
      <button class="btn piccolo grigio" data-vpn="${esc(d.uuid)}" data-op="attivo" data-val="${d.attivo ? 0 : 1}">${d.attivo ? "Sospendi" : "Riattiva"}</button>
      <button class="btn piccolo grigio" type="button" data-vpn-file="${esc(d.uuid)}" data-nome="${esc(d.nome)}">Nuovo file</button>
      <button class="btn piccolo rosso" data-vpn="${esc(d.uuid)}" data-op="elimina" data-nome="${esc(d.nome)}">Elimina</button></div></td></tr>`).join("")
    || `<tr><td colspan="6" class="muted">Nessun dispositivo VPN.</td></tr>`;
}

function scaricaTesto(nome, testo, tipo = "text/plain") {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([testo], { type: tipo }));
  a.download = nome; document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 5000);
}

function mostraConf(r) {
  const q = $("#vpn-qr");
  q.innerHTML = `<p class="avviso">Inquadra il QR con l'app WireGuard ora: la chiave privata non viene salvata e non si può rivedere. Se chiudi la pagina, usa «Nuovo file».</p>
    <img class="qr" alt="QR della configurazione WireGuard" src="data:image/svg+xml;base64,${btoa(r.qr)}">
    <button class="btn grigio" type="button" id="b-conf">Scarica file ${esc(r.nome)}.conf</button>
    <button class="btn" type="button" id="b-fatto">Fatto, nascondi</button>`;
  q.hidden = false;
  $("#b-conf").onclick = () => scaricaTesto(`${r.nome}.conf`, r.conf);
  $("#b-fatto").onclick = () => { q.innerHTML = ""; q.hidden = true; };
  q.scrollIntoView({ block: "nearest" });
}

let vpnDaRifare = null;
document.addEventListener("click", (ev) => {
  const b = ev.target.closest("[data-vpn-file]");
  if (!b) return;
  vpnDaRifare = b.dataset.vpnFile;
  $("#f-vpn-nuovo").reset(); $("#vpn-nuovo").hidden = false; msg("#m-vpn-nuovo", "");
  $("#vpn-nuovo-titolo").textContent = `Nuovo file per ${b.dataset.nome}`;
  $("#f-vpn-nuovo").elements.codice.focus();
});
$("#f-vpn-nuovo").onreset = () => { $("#vpn-nuovo").hidden = true; };
$("#f-vpn-nuovo").onsubmit = async (ev) => {
  ev.preventDefault();
  const f = new FormData(ev.target), b = ev.target.querySelector("button");
  b.disabled = true; msg("#m-vpn-nuovo", "Creo le chiavi nuove su OPNsense…"); $("#vpn-qr").hidden = true;
  try {
    const r = await api(`/api/vpn/${encodeURIComponent(vpnDaRifare)}/nuovo-file`, { method: "POST",
      body: JSON.stringify({ tutto_traffico: f.get("tutto_traffico") === "on", codice: f.get("codice") }) });
    ev.target.reset();
    msg("#m-vpn", `Nuovo file per ${r.nome} pronto.`, "ok"); mostraConf(r); disegnaVPN();
  } catch (e) { msg("#m-vpn-nuovo", e.message, "err"); }
  b.disabled = false;
};

$("#f-vpn").onsubmit = async (ev) => {
  ev.preventDefault();
  const f = new FormData(ev.target), b = ev.target.querySelector("button");
  b.disabled = true; msg("#m-vpn", "Creo il dispositivo su OPNsense…"); $("#vpn-qr").hidden = true;
  try {
    const r = await api("/api/vpn", { method: "POST", body: JSON.stringify({ nome: f.get("nome"),
      tutto_traffico: f.get("tutto_traffico") === "on", codice: f.get("codice") }) });
    msg("#m-vpn", `Creato ${r.nome} (${r.indirizzo}).`, "ok"); ev.target.reset();
    mostraConf(r);
    disegnaVPN();
  } catch (e) { msg("#m-vpn", e.message, "err"); }
  b.disabled = false;
};

async function disegnaSistema() {
  let r;
  try { r = await api("/api/sistema"); } catch (e) { $("#fw").innerHTML = `<p class="err">${esc(e.message)}</p>`; return; }
  const f = r.firmware;
  const puo = f.stato === "update" && f.aggiornamenti > 0 && !f.in_corso;
  $("#fw").innerHTML = `<h4><span class="dot ${f.in_corso ? "warn" : puo ? "warn" : "ok"}"></span>OPNsense</h4>
    <div class="big">${esc(f.versione || "—")}</div>
    <dl><dt>Sistema</dt><dd>${esc(f.sistema || "—")}</dd><dt>Ultimo controllo</dt><dd>${esc(f.ultimo_controllo || "mai")}</dd>
    <dt>Stato</dt><dd>${f.in_corso ? "operazione in corso…" : esc(f.messaggio || "—")}</dd>
    ${f.aggiornamenti ? `<dt>Pacchetti</dt><dd>${f.aggiornamenti}${f.download ? ` · ${esc(f.download)}` : ""}</dd>
    <dt>Riavvio</dt><dd>${f.riavvio ? "sì, Internet si ferma qualche minuto" : "no"}</dd>` : ""}
    ${f.major ? `<dt>Nuova versione</dt><dd>${esc(f.major)} (da OPNsense)</dd>` : ""}</dl>
    <div class="azioni"><button class="btn grigio" id="b-cerca" ${f.in_corso ? "disabled" : ""}>Cerca aggiornamenti</button>
    ${puo ? `<form id="f-aggiorna"><label>Codice dell'app di autenticazione<input name="codice" inputmode="numeric" autocomplete="one-time-code" maxlength="7" required></label>
      <button class="btn rosso" type="submit">Installa aggiornamenti</button></form>` : ""}
    <p class="msg" id="m-fw"></p></div>`;
  $("#fw-ap").innerHTML = `<h4>Access point</h4><dl>${r.ap.map((a) =>
    `<dt><span class="dot ${a.online ? "ok" : "bad"}"></span>${esc(nomeAP(a.nome))}</dt><dd>${esc(a.versione || "offline")}${a.da_aggiornare ? `<span class="sub err">disponibile OpenWrt ${esc(a.ultima)}</span>` : ""}
      <div class="fw-ap" data-fw-ap="${esc(a.nome)}"></div></dd>`).join("")}</dl>
    <p class="muted nota">L'aggiornamento ricostruisce il firmware su sysupgrade.openwrt.org con gli stessi pacchetti: la configurazione resta, l'access point si riavvia (Wi‑Fi assente qualche minuto).</p>`;
  r.ap.filter((a) => a.online).forEach((a) => disegnaFirmwareAP(a.nome));
  $("#revisioni").innerHTML = r.revisioni.map((x) => `<tr><td>${data(x.ts)}</td><td>${esc(x.descrizione || "—")}</td>
    <td class="hide-s">${esc(x.utente || "—")}</td></tr>`).join("") || `<tr><td colspan="3" class="muted">Nessuna revisione.</td></tr>`;
  $("#b-cerca").onclick = async (ev) => {
    ev.target.disabled = true; msg("#m-fw", "Controllo in corso, richiede qualche secondo…");
    try {
      await api("/api/sistema/cerca", { method: "POST" });
      for (let i = 0; i < 30; i++) { await new Promise((ok) => setTimeout(ok, 3000)); const x = await api("/api/sistema"); if (!x.firmware.in_corso) break; }
    } catch (e) { msg("#m-fw", e.message, "err"); }
    disegnaSistema();
  };
  if (puo) $("#f-aggiorna").onsubmit = async (ev) => {
    ev.preventDefault();
    if (!confirm(`Installo ${f.aggiornamenti} aggiornamenti su OPNsense?${f.riavvio ? " Il router si riavvierà e Internet si fermerà per qualche minuto." : ""}`)) return;
    const b = ev.target.querySelector("button"); b.disabled = true; msg("#m-fw", "Aggiornamento avviato: segui l'avanzamento qui.");
    try { await api("/api/sistema/aggiorna", { method: "POST", body: JSON.stringify({ codice: new FormData(ev.target).get("codice") }) }); }
    catch (e) { msg("#m-fw", e.message, "err"); b.disabled = false; }
  };
}

// Fase 5b: certificati
function scadenza(c) {
  if (!c.scade) return "—";
  const cl = c.stato === "scaduto" ? "err" : c.stato === "presto" ? "warn-t" : "";
  const quando = c.automatico ? "si rinnova da solo" : c.giorni < 0 ? `scaduto da ${-c.giorni} giorni` : `tra ${c.giorni} giorni`;
  return `${data(c.scade).split(",")[0]}<span class="sub ${cl}">${quando}</span>`;
}
const puntino = (c) => `<span class="dot ${c.stato === "scaduto" ? "bad" : c.stato === "presto" ? "warn" : "ok"}"></span>`;

async function disegnaCertificati() {
  let r;
  try { r = await api("/api/certificati"); } catch (e) { $("#ca-casa").innerHTML = `<p class="err">${esc(e.message)}</p>`; return; }
  const ca = r.ca_casa;
  $("#ca-casa").innerHTML = `<h4>${puntino(ca)}CA di casa</h4>
    <dl><dt>Nome</dt><dd>${esc(ca.cn)}</dd><dt>Scade</dt><dd>${scadenza(ca)}</dd>
    <dt>Impronta SHA-256</dt><dd class="mono piccola">${esc(ca.impronta.match(/.{2}/g).join(":"))}</dd>
    <dt>In OPNsense</dt><dd>${ca.in_opnsense ? "sì, nel Trust" : "no"}</dd></dl>
    <p class="muted nota">Installala su PC e telefoni per aprire owlnest, OpenWISP e gli access point senza avvisi. Controlla che l'impronta coincida.</p>
    <div class="celle-btn"><a class="btn grigio" href="/api/certificati/ca-casa.crt" download>Scarica ca-casa.crt</a>
    ${ca.in_opnsense ? "" : `<button class="btn" id="b-ca-importa">Aggiungi al Trust di OPNsense</button>`}</div>`;
  $("#cert-servizi").innerHTML = r.servizi.map((c) => `<tr>
    <td>${c.errore && !c.scade ? `<span class="dot bad"></span>` : puntino(c)}</td>
    <td>${esc(c.nome)}<span class="sub mono">${esc(c.sni || c.host)}</span></td>
    <td class="hide-s">${esc(c.emittente || "—")}</td>
    <td>${c.scade ? scadenza(c) : `<span class="sub err">${esc(c.errore || "—")}</span>`}</td>
    <td class="hide-s">${c.verificato ? "sì" : `no<span class="sub">${esc(c.errore === "self-signed certificate" ? "autofirmato" : c.errore || "")}</span>`}</td></tr>`).join("");
  const opn = [...r.opnsense.ca, ...r.opnsense.certificati];
  $("#cert-opn").innerHTML = opn.map((c) => `<tr>
    <td>${puntino(c)}</td>
    <td>${esc(c.nome)}${c.in_uso ? `<span class="badge">in uso</span>` : ""}<span class="sub mono">${esc(c.cn || "")}</span></td>
    <td class="hide-s">${c.tipo === "ca" ? "autorità (CA)" : "certificato"}</td>
    <td class="hide-s">${esc(c.emittente)}</td>
    <td>${scadenza(c)}</td>
    <td>${c.tipo === "ca" && c.firma ? `<span class="sub">firma ${c.firma} certificat${c.firma > 1 ? "i" : "o"}</span>` : ""}${c.tipo === "ca" && c.modificabile && !c.in_uso && !c.firma ? `<button class="btn piccolo rosso" data-ca-del="${esc(c.uuid)}" data-nome="${esc(c.nome)}">Togli</button>` : ""}</td></tr>`).join("")
    || `<tr><td colspan="6" class="muted">Nessun certificato.</td></tr>`;
  const b = $("#b-ca-importa");
  if (b) b.onclick = async () => {
    b.disabled = true; msg("#m-cert", "Aggiungo la CA a OPNsense…");
    try { await api("/api/certificati/ca-casa/importa", { method: "POST", body: "{}" }); msg("#m-cert", "CA di casa aggiunta al Trust di OPNsense.", "ok"); }
    catch (e) { msg("#m-cert", e.message, "err"); }
    disegnaCertificati();
  };
  document.querySelectorAll("[data-ca-del]").forEach((x) => x.onclick = async () => {
    if (!confirm(`Tolgo "${x.dataset.nome}" dal Trust di OPNsense?`)) return;
    try { await api(`/api/certificati/ca/${encodeURIComponent(x.dataset.caDel)}/elimina`, { method: "POST", body: "{}" }); msg("#m-cert", "CA tolta.", "ok"); }
    catch (e) { msg("#m-cert", e.message, "err"); }
    disegnaCertificati();
  });
}

// Fase 5: firmware degli access point (owut sull'AP, lanciato via ubus)
async function disegnaFirmwareAP(nome, seguendo = false) {
  const el = document.querySelector(`[data-fw-ap="${CSS.escape(nome)}"]`);
  if (!el) return;
  let f;
  try { f = await api(`/api/ap/${encodeURIComponent(nome)}/firmware`); } catch (e) {
    if (seguendo) {  // dopo l'aggiornamento l'AP si riavvia: si riprova finché non risponde
      el.innerHTML = `<span class="sub">access point in riavvio…</span>`;
      setTimeout(() => location.hash === "#sistema" && disegnaFirmwareAP(nome, true), 10000);
    } else el.innerHTML = `<span class="sub err">${esc(e.message)}</span>`;
    return;
  }
  if (!f.disponibile) {
    if (seguendo) {  // durante il riavvio l'AP non risponde: si riprova
      el.innerHTML = `<span class="sub">access point in riavvio…</span>`;
      setTimeout(() => location.hash === "#sistema" && disegnaFirmwareAP(nome, true), 10000);
    } else el.innerHTML = `<span class="sub muted">aggiornamento da qui non attivo su questo AP</span>`;
    return;
  }
  const fase = f.fase === "aggiorna" ? "aggiornamento" : "controllo";
  let testo;
  if (f.in_corso) testo = `${fase} in corso… ${esc(f.ultima || "")}`;
  else if (!f.fase) testo = seguendo ? "riavviato: premi Controlla per verificare" : "mai controllato";
  else if (f.codice !== 0) testo = `${fase} fallito${f.errori.length ? ": " + esc(f.errori[0]) : f.ultima ? ": " + esc(f.ultima) : ""}`;
  else if (f.fase === "aggiorna") testo = `aggiornato ${data(f.fine)}`;
  else if (f.da_aggiornare) testo = f.da !== f.a ? `disponibile ${esc(f.a)}` : `${f.pacchetti_vecchi} pacchetti da aggiornare`;
  else testo = `aggiornato (controllo ${data(f.fine)})`;
  el.innerHTML = `<span class="sub ${f.da_aggiornare ? "err" : ""}">${testo}</span>
    ${f.in_corso ? "" : `<div class="celle-btn"><button class="btn piccolo grigio" data-fw-op="controlla">Controlla</button>
    ${f.da_aggiornare ? `<form class="riga" data-fw-form><input name="codice" inputmode="numeric" autocomplete="one-time-code" maxlength="7" placeholder="codice 2FA" required>
      <button class="btn piccolo rosso" type="submit">Aggiorna</button></form>` : ""}</div>`}`;
  const avvia = async (azione, corpo) => {
    try { await api(`/api/ap/${encodeURIComponent(nome)}/firmware/${azione}`, { method: "POST", body: JSON.stringify(corpo || {}) }); }
    catch (e) { el.insertAdjacentHTML("beforeend", `<span class="sub err">${esc(e.message)}</span>`); return; }
    disegnaFirmwareAP(nome, true);
  };
  el.querySelector("[data-fw-op]")?.addEventListener("click", () => avvia("controlla"));
  el.querySelector("[data-fw-form]")?.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const dove = f.da !== f.a ? `OpenWrt ${f.a}` : `${f.pacchetti_vecchi} pacchetti aggiornati`;
    if (!confirm(`Aggiorno ${nomeAP(nome)} (${dove})? L'access point si riavvia e il suo Wi‑Fi manca per qualche minuto.`)) return;
    avvia("aggiorna", { codice: new FormData(ev.target).get("codice") });
  });
  // durante un'operazione si ricontrolla ogni 5 s; dopo un aggiornamento l'AP sparisce per il riavvio
  if (f.in_corso) setTimeout(() => location.hash === "#sistema" && disegnaFirmwareAP(nome, true), 5000);
}

$("#f-backup").onsubmit = async (ev) => {
  ev.preventDefault();
  const b = ev.target.querySelector("button"); b.disabled = true; msg("#m-backup", "Scarico…");
  try {
    const r = await fetch("/api/backup", { method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-Owlnest": "1" }, body: JSON.stringify({ codice: new FormData(ev.target).get("codice") }) });
    if (r.status === 401) { mostraLogin(); return; }
    if (!r.ok) throw new Error((await r.json().catch(() => ({}))).detail || r.statusText);
    const nome = (r.headers.get("content-disposition") || "").match(/filename="([^"]+)"/)?.[1] || "config-opnsense.xml";
    scaricaTesto(nome, await r.blob(), "application/xml");
    msg("#m-backup", `Scaricato ${nome}.`, "ok"); ev.target.reset();
  } catch (e) { msg("#m-backup", e.message, "err"); }
  b.disabled = false;
};

document.addEventListener("click", async (ev) => {
  const e = ev.target.closest("button[data-porta],[data-vpn]");   // solo i pulsanti: anche le righe delle VLAN per porta hanno data-porta
  if (!e) return;
  const vpn = "vpn" in e.dataset, id = vpn ? e.dataset.vpn : e.dataset.porta, op = e.dataset.op;
  if (op === "elimina" && !confirm(vpn ? `Elimino ${e.dataset.nome} dalla VPN? Non potrà più collegarsi.` : "Chiudo questa porta?")) return;
  e.disabled = true;
  try {
    await api(`/api/${vpn ? "vpn" : "inoltri"}/${encodeURIComponent(id)}/${op}`, { method: "POST",
      body: JSON.stringify({ attivo: e.dataset.val === "1" }) });
  } catch (err) { alert(err.message); }
  vpn ? disegnaVPN() : disegnaPorte();
});

// --- fase 3: Wi‑Fi centralizzato e azioni sugli AP ----------------------------
function destinazioni(w) {
  return (dati?.ap || []).filter((a) => a.online).flatMap((a) => a.radio.map((r) => ({ ap: a.nome, ...r })))
    .filter((r) => r.ssid === w.ssid && !(r.ap === w.ap && r.iface === w.iface));
}

const tastoStampa = (qr, attr = "") => qr ? `<p><button class="btn piccolo grigio" type="button" data-stampa ${attr}>Stampa</button></p>` : "";

// foglio con nome, password e QR di UNA rete; tutto il resto della pagina non va in stampa
async function stampaRete(r) {
  const f = $("#foglio");
  f.innerHTML = `<p>Rete Wi‑Fi</p>${r.vlan ? `<p>VLAN ${esc(r.vlan)}</p>` : ""}<h1 translate="no">${esc(r.ssid)}</h1>
    <img alt="" src="data:image/svg+xml;base64,${btoa(r.qr)}">
    <p>Per collegare un telefono: inquadrare il QR con la fotocamera.</p>
    ${r.chiave ? `<p>Password</p><p class="codice" translate="no">${esc(r.chiave)}</p>` : `<p>rete aperta, senza password</p>`}
    ${r.nascosta ? `<p>Il nome di questa rete è nascosto: per collegarsi a mano va scritto esattamente così.</p>` : ""}`;
  await f.querySelector("img").decode().catch(() => {});
  document.body.classList.add("stampa-rete");
  window.print();
}
window.addEventListener("afterprint", () => { document.body.classList.remove("stampa-rete"); $("#foglio").innerHTML = ""; });

async function disegnaWifi() {
  let r;
  try { r = await api("/api/wifi"); } catch (e) { $("#wifi-centrale").innerHTML = `<h4>Rete Wi‑Fi principale</h4><p class="err">${esc(e.message)}</p>`; return; }
  const stato = (c) => c === "applied" ? "applicata" : c === "modified" ? "in applicazione…" : c === "error" ? "errore" : esc(c || "—");
  $("#wifi-centrale").innerHTML = `<h4>Rete Wi‑Fi principale</h4>
    <div class="big" translate="no">${esc(r.ssid)}</div>
    <dl><dt>Password</dt><dd class="pw"><span class="mono" translate="no" id="pw-testo">••••••••</span><button class="link" id="pw-mostra">mostra</button></dd>
    ${r.membri.map((m) => `<dt><span class="dot ${m.config === "applied" ? "ok" : "warn"}"></span>${esc(nomeAP(m.nome))}</dt><dd>${stato(m.config)}</dd>`).join("")
      || `<dt>Access point</dt><dd>nessuno nel gruppo</dd>`}</dl>
    ${r.qr ? `<p class="muted nota">Per collegare un telefono: inquadrare il QR con la fotocamera.</p>
      <img class="qr piccolo" alt="QR per collegarsi al Wi‑Fi" src="data:image/svg+xml;base64,${btoa(r.qr)}">` : ""}${tastoStampa(r.qr)}
    ${r.roaming ? `<p class="muted nota">Roaming veloce attivo (802.11r/k/v + usteer): i dispositivi passano da un AP all'altro senza perdere la connessione.</p>` : ""}`;
  $("#wifi-centrale [data-stampa]")?.addEventListener("click", () => stampaRete(r));
  $("#pw-mostra").onclick = (ev) => {
    const t = $("#pw-testo"), vis = t.textContent !== "••••••••";
    t.textContent = vis ? "••••••••" : r.chiave; ev.target.textContent = vis ? "mostra" : "nascondi";
  };
  if (r.membri.some((m) => m.config === "modified")) setTimeout(() => location.hash === "#ap" && disegnaWifi(), 15000);
}

async function scansione(nome, b) {
  b.disabled = true;
  $("#scansione").innerHTML = `<div class="card"><h4>Scansione di ${esc(nomeAP(nome))}</h4><p class="muted">Scansione in corso, qualche secondo…</p></div>`;
  try {
    const r = await api(`/api/wifi/ap/${encodeURIComponent(nome)}/scansione`);
    $("#scansione").innerHTML = r.radio.map((x) => {
      const max = Math.max(1, ...Object.values(x.per_canale));
      const canali = [...new Set([...Object.keys(x.per_canale).map(Number), x.canale, x.consigliato])].sort((a, b) => a - b);
      return `<div class="card"><h4>${esc(nomeAP(nome))} · ${esc(x.banda)}</h4>
        <p>Canale attuale <b>${esc(x.canale)}</b> · più libero <b>${esc(x.consigliato)}</b>${x.canale === x.consigliato ? " (sei già lì)" : ""}</p>
        <div class="barre-canali">${canali.map((c) => `<div class="${c === x.canale ? "tuo" : ""}"><span>canale ${c}</span>
          <i class="w${Math.round(((x.per_canale[c] || 0) / max) * 6)}"></i><span>${x.per_canale[c] || 0}</span></div>`).join("")}</div>
        <p class="muted nota">${x.reti.length} reti vicine${x.reti.length ? ": " + x.reti.slice(0, 8).map((n) => `${esc(n.ssid)} (${esc(n.canale)}, ${esc(n.segnale)} dBm)`).join(", ") : ""}.
        Il cambio canale arriverà con la gestione delle radio.</p></div>`;
    }).join("");
  } catch (e) { $("#scansione").innerHTML = `<div class="card err">${esc(e.message)}</div>`; }
  b.disabled = false;
}

document.addEventListener("click", async (ev) => {
  const s = ev.target.closest("[data-ap-scan]"), rv = ev.target.closest("[data-ap-riavvia]");
  if (s) return scansione(s.dataset.apScan, s);
  if (rv) {
    const nome = rv.dataset.apRiavvia;
    if (!confirm(`Riavvio ${nomeAP(nome)}? I dispositivi collegati a questo access point perdono il Wi‑Fi per circa un minuto.`)) return;
    rv.disabled = true;
    try { await api(`/api/wifi/ap/${encodeURIComponent(nome)}/riavvia`, { method: "POST" }); alert(`${nomeAP(nome)} si sta riavviando.`); }
    catch (e) { alert(e.message); rv.disabled = false; }
  }
});

async function disegnaRadio(nome) {
  const box = $("#scansione"), titolo = `<h4>Canale e potenza · ${esc(nomeAP(nome))}</h4>`;
  box.innerHTML = `<div class="card stretta">${titolo}<p class="muted">Carico…</p></div>`;
  let r;
  try { r = await api(`/api/wifi/ap/${encodeURIComponent(nome)}/radio`); } catch (e) { box.innerHTML = `<div class="card stretta">${titolo}<p class="err">${esc(e.message)}</p></div>`; return; }
  const scelta = (radio, campo, etichetta, valori, x) => `<label>${etichetta}<select data-radio="${esc(radio)}" data-campo="${campo}">
    <option value="">non gestito</option>${valori.map((v) => `<option value="${esc(v)}" ${String(x.scelta[campo]) === String(v) ? "selected" : ""}>${esc(v)}</option>`).join("")}</select></label>`;
  box.innerHTML = `<div class="card stretta">${titolo}<form id="f-radio">
    ${Object.entries(r.radio).map(([k, x]) => `<p><b>${esc(x.banda === "2g" ? "2,4 GHz" : x.banda === "5g" ? "5 GHz" : x.banda)}</b>
      <span class="sub mono">${esc(`${k} · ${x.attuale.channel} · ${x.attuale.htmode}`)}</span></p>
      ${scelta(k, "channel", "Canale", ["auto", ...x.canali], x)}
      ${scelta(k, "htmode", "Larghezza", x.larghezze, x)}
      ${scelta(k, "txpower", "Potenza (dBm)", [5, 8, 11, 14, 17, 20, 23], x)}`).join("")}
    <button class="btn" type="submit">Applica</button>
    <p class="muted nota">"Non gestito" lascia il valore dell'access point. Il Wi‑Fi di questo AP si riavvia per qualche secondo.</p>
    <p class="muted nota">Se la stessa rete è accesa su più access point, owlnest sceglie da solo il canale meno disturbato quando è "non gestito". Un canale scelto da te non lo cambia.</p>
    <p class="msg" id="m-radio"></p></form></div>`;
  $("#f-radio").onsubmit = async (ev) => {
    ev.preventDefault();
    const radio = {};
    ev.target.querySelectorAll("[data-radio]").forEach((s) => { (radio[s.dataset.radio] ||= {})[s.dataset.campo] = s.value; });
    msg("#m-radio", "Invio a OpenWISP…");
    try { await api(`/api/wifi/ap/${encodeURIComponent(nome)}/radio`, { method: "POST", body: JSON.stringify({ radio }) }); msg("#m-radio", "Salvato: gli access point la applicano entro circa 2 minuti.", "ok"); }
    catch (e) { msg("#m-radio", e.message, "err"); }
  };
}

document.addEventListener("click", (ev) => {
  const b = ev.target.closest("[data-ap-radio]");
  if (b) disegnaRadio(b.dataset.apRadio);
});

let listaEventi = [];
async function disegnaEventi() {
  try { listaEventi = (await api("/api/eventi")).eventi; } catch (x) { $("#eventi").innerHTML = `<tr><td colspan="3" class="err">${esc(x.message)}</td></tr>`; return; }
  filtraEventi();
}

document.querySelectorAll("#filtri-eventi button").forEach((b) => (b.onclick = () => {
  document.querySelectorAll("#filtri-eventi button").forEach((x) => x.classList.toggle("on", x === b));
  filtraEventi();
}));

function filtraEventi() {
  const tipo = $("#filtri-eventi .on").dataset.tipo;
  const e = listaEventi.filter((v) => !tipo || (tipo === "avviso") === (v.tipo === "avviso"));
  $("#eventi").innerHTML = e.map((v) => `<tr><td>${esc(new Date(v.ts * 1000).toLocaleString(window.LOCALE, { dateStyle: "short", timeStyle: "short" }))}</td>
    <td>${v.tipo === "avviso" ? esc(v.testo) : `<b>${esc(v.dispositivo)}</b> <span>${v.tipo === "collegato" ? "si è collegato" : "si è scollegato"}</span>`}</td>
    <td class="hide-s">${v.tipo === "avviso" ? "" : `${esc(v.ssid)}<span class="sub">${esc(v.ap)}</span>`}</td></tr>`).join("")
    || `<tr><td colspan="3" class="muted">Nessun evento.</td></tr>`;
}

// grafico del traffico WAN: due serie sulla stessa scala, valore esatto passando sopra, tabella sotto
let periodo = "24h";
async function disegnaTraffico() {
  const box = $("#traffico");
  let punti;
  try { punti = (await api(`/api/traffico?periodo=${periodo}`)).punti; } catch (e) { box.innerHTML = `<p class="err">${esc(e.message)}</p>`; return; }
  if (punti.length < 2) { box.innerHTML = `<p class="muted">Ancora nessun dato.</p>`; return; }
  const W = 800, H = 180, max = Math.max(1, ...punti.flatMap((p) => [p[1] || 0, p[2] || 0]));
  const x = (i) => (i * W) / (punti.length - 1), y = (v) => H - 4 - (v / max) * (H - 12);
  const linea = (k, classe) => `<path class="${classe}" d="${punti.map((p, i) => p[k] == null ? "" : `${i && punti[i - 1][k] != null ? "L" : "M"}${x(i).toFixed(1)},${y(p[k]).toFixed(1)}`).join("")}"/>`;
  const ora = (t) => new Date(t).toLocaleString(window.LOCALE, periodo === "24h" ? { hour: "2-digit", minute: "2-digit" } : { day: "numeric", month: "short", hour: "2-digit" });
  box.innerHTML = `<div class="grafico"><span class="scala muted">${esc(bps(max))}</span>
    <svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" role="img" aria-label="Traffico Internet">
      ${[4, H / 2, H - 4].map((g) => `<line class="griglia" x1="0" x2="${W}" y1="${g}" y2="${g}"/>`).join("")}
      ${linea(1, "serie-giu")}${linea(2, "serie-su")}<line class="mira" y1="0" y2="${H}" x1="-9" x2="-9"/></svg>
    <div class="asse muted"><span>${esc(ora(punti[0][0]))}</span><span>${esc(ora(punti[punti.length - 1][0]))}</span></div></div>`;
  const svg = box.querySelector("svg"), mira = box.querySelector(".mira"), testo = $("#traffico-punto");
  svg.onpointermove = (ev) => {
    const r = svg.getBoundingClientRect();
    const i = Math.max(0, Math.min(punti.length - 1, Math.round(((ev.clientX - r.left) / r.width) * (punti.length - 1))));
    mira.setAttribute("x1", x(i)); mira.setAttribute("x2", x(i));
    testo.textContent = `${ora(punti[i][0])} · ↓ ${bps(punti[i][1])} · ↑ ${bps(punti[i][2])}`;
  };
  svg.onpointerleave = () => { mira.setAttribute("x1", -9); mira.setAttribute("x2", -9); testo.textContent = ""; };
  $("#traffico-tabella").innerHTML = punti.slice().reverse().map((p) => `<tr><td>${esc(ora(p[0]))}</td><td>${esc(bps(p[1]))}</td><td>${esc(bps(p[2]))}</td></tr>`).join("");
}
$("#periodi").onclick = (ev) => {
  const b = ev.target.closest("[data-periodo]");
  if (!b) return;
  periodo = b.dataset.periodo;
  document.querySelectorAll("#periodi button").forEach((x) => x.classList.toggle("on", x === b));
  disegnaTraffico();
};

// --- fase 4: orari, protezione, rete ospiti, nuovi AP ------------------------
const GIORNI = ["L", "M", "M", "G", "V", "S", "D"];
const POPOLARI = ["tiktok", "instagram", "youtube", "facebook", "snapchat", "whatsapp", "telegram", "discord", "twitch",
  "roblox", "fortnite", "minecraft", "netflix", "disneyplus", "reddit", "x", "steam", "playstation", "xboxlive", "chatgpt"];
let servizi = null;

function rigaFascia(f = { giorni: [0, 1, 2, 3, 4], da: "21:30", a: "07:00" }) {
  return `<div class="fascia"><div class="giorni">${GIORNI.map((g, i) =>
    `<label><input type="checkbox" value="${i}" ${f.giorni.includes(i) ? "checked" : ""}>${g}</label>`).join("")}</div>
    <div class="ore">senza Internet dalle <input type="time" class="da" value="${esc(f.da)}"> alle <input type="time" class="a" value="${esc(f.a)}">
    <button type="button" class="link togli">togli</button></div></div>`;
}

const serviziNoti = async () => (servizi ||= await api("/api/adguard/servizi").then((r) => r.servizi).catch(() => null)) || [];

// campi protezione/servizi/orari, usati dal dispositivo e dai profili; restituisce chi ne legge i valori
function editorRegole(box, p, noti) {
  const cb = (x) => `<label><input type="checkbox" value="${esc(x.id)}" ${p.servizi.includes(x.id) ? "checked" : ""}>${esc(x.nome)}</label>`;
  box.innerHTML = `<label class="riga"><input type="checkbox" class="pr-prot" ${p.protezione ? "checked" : ""}> Protezione bambini: blocca siti per adulti e pericolosi, ricerca sicura (Google, YouTube…)</label>
    <div><b>App e siti bloccati</b> <button type="button" class="link pr-tutti">mostra tutti</button>
      <div class="servizi">${noti.filter((x) => POPOLARI.includes(x.id) || p.servizi.includes(x.id)).map(cb).join("")}</div></div>
    <div><b>Orari senza Internet</b><div class="modulo pr-fasce">${p.orari.map(rigaFascia).join("")}</div>
      <button type="button" class="link pr-aggiungi">+ aggiungi fascia</button></div>`;
  const $$ = (s) => [...box.querySelectorAll(s)];
  box.querySelector(".pr-tutti").onclick = (ev) => {
    p.servizi = $$(".servizi input:checked").map((i) => i.value);
    box.querySelector(".servizi").innerHTML = noti.map(cb).join(""); ev.target.remove();
  };
  box.querySelector(".pr-aggiungi").onclick = () => box.querySelector(".pr-fasce").insertAdjacentHTML("beforeend", rigaFascia());
  box.querySelector(".pr-fasce").onclick = (ev) => { if (ev.target.classList.contains("togli")) ev.target.closest(".fascia").remove(); };
  return () => ({
    protezione: box.querySelector(".pr-prot").checked,
    servizi: $$(".servizi input:checked").map((i) => i.value),
    orari: $$(".fascia").map((f) => ({ giorni: [...f.querySelectorAll(".giorni input:checked")].map((i) => +i.value),
      da: f.querySelector(".da").value, a: f.querySelector(".a").value })),
  });
}

async function caricaProfilo(mac) {
  const box = $("#profilo");
  let p, noti;
  try { [p, noti] = await Promise.all([api(`/api/dispositivo/${encodeURIComponent(mac)}/profilo`), serviziNoti()]); }
  catch (e) { box.innerHTML = `<p class="err">${esc(e.message)}</p>`; return; }
  box.innerHTML = `${p.in_pausa ? `<p class="avviso">Adesso è in pausa: niente Internet fino alla fine della fascia.</p>` : ""}
    <label>Profilo<select id="pr-modello"><option value="">Regole solo per questo dispositivo</option>
      ${p.modelli.map((m) => `<option value="${m.id}" ${p.modello === m.id ? "selected" : ""}>${esc(m.nome)}</option>`).join("")}</select></label>
    <div class="modulo" id="pr-regole"></div>
    <button class="btn" id="pr-salva">Salva</button>
    <p class="muted nota">Protezione e blocchi passano da AdGuard (DNS di casa); gli orari li applica owlnest bloccando Internet come il pulsante qui sopra. Un dispositivo che usa un DNS suo (DoH, VPN) aggira la protezione, non gli orari.</p>
    <p class="msg" id="m-profilo"></p>`;
  const leggi = editorRegole($("#pr-regole"), p, noti), sel = $("#pr-modello");
  (sel.onchange = () => { $("#pr-regole").hidden = !!sel.value; })();
  $("#pr-salva").onclick = async (ev) => {
    ev.target.disabled = true; msg("#m-profilo", "Applico…");
    try {
      const r = await api(`/api/dispositivo/${encodeURIComponent(mac)}/profilo`, { method: "POST",
        body: JSON.stringify(sel.value ? { modello: sel.value } : leggi()) });
      msg("#m-profilo", r.in_pausa ? "Salvato. È in una fascia senza Internet: bloccato adesso." : "Salvato.", "ok");
      aggiorna();
    } catch (e) { msg("#m-profilo", e.message, "err"); }
    ev.target.disabled = false;
  };
}

let profili = [], leggiProfilo = null;

async function disegnaProfili() {
  try { profili = (await api("/api/profili")).profili; } catch (e) { $("#profili").innerHTML = `<tr><td colspan="4" class="err">${esc(e.message)}</td></tr>`; return; }
  $("#profili").innerHTML = profili.map((m) => `<tr><td>${esc(m.nome)}</td>
    <td>${m.protezione ? `<span class="badge blu">protetto</span>` : ""}<span class="sub">${esc([m.servizi.join(", "), m.orari_testo].filter(Boolean).join(" · ") || "—")}</span></td>
    <td>${esc(m.dispositivi.join(", ") || "—")}</td>
    <td><div class="celle-btn"><button class="btn piccolo grigio" data-prof-mod="${m.id}">Modifica</button><button class="btn piccolo rosso" data-prof-del="${m.id}">Elimina</button></div></td></tr>`).join("")
    || `<tr><td colspan="4" class="muted">Nessun profilo. Creane uno, poi assegnalo dalla scheda di un dispositivo.</td></tr>`;
}

async function modificaProfilo(id) {
  const m = profili.find((x) => String(x.id) === id) || { id: "", nome: "", protezione: false, servizi: [], orari: [] };
  const noti = await serviziNoti(), f = $("#f-profilo");
  f.elements.id.value = m.id; f.elements.nome.value = m.nome;
  leggiProfilo = editorRegole($("#profilo-regole"), { ...m, servizi: [...m.servizi] }, noti);
  msg("#m-profili", ""); $("#profilo-modulo").hidden = false; f.elements.nome.focus();
}

$("#b-nuovo-profilo").onclick = () => modificaProfilo("");
$("#f-profilo").onreset = () => { $("#profilo-modulo").hidden = true; };
$("#f-profilo").onsubmit = async (ev) => {
  ev.preventDefault();
  const f = ev.target, b = f.querySelector("[type=submit]");
  b.disabled = true; msg("#m-profili", "Applico…");
  try {
    await api("/api/profili", { method: "POST", body: JSON.stringify({ id: f.elements.id.value, nome: f.elements.nome.value, ...leggiProfilo() }) });
    f.reset(); disegnaProfili(); aggiorna();
  } catch (e) { msg("#m-profili", e.message, "err"); }
  b.disabled = false;
};
$("#profili").onclick = async (ev) => {
  const m = ev.target.closest("[data-prof-mod]"), d = ev.target.closest("[data-prof-del]");
  if (m) return modificaProfilo(m.dataset.profMod);
  if (!d || !confirm("Elimino questo profilo?")) return;
  try { await api(`/api/profili/${d.dataset.profDel}/elimina`, { method: "POST", body: "{}" }); } catch (e) { alert(e.message); }
  disegnaProfili();
};

async function disegnaOspiti() {
  let r;
  try { r = await api("/api/ospiti"); } catch (e) { $("#ospiti").innerHTML = `<h4>Rete ospiti</h4><p class="err">${esc(e.message)}</p>`; return; }
  $("#ospiti").innerHTML = `<h4><span class="dot ${r.attiva ? "ok" : ""}"></span>Rete ospiti</h4>
    <div class="big" ${r.attiva ? `translate="no"` : ""}>${r.attiva ? esc(r.ssid) : "Spenta"}</div>
    ${r.attiva ? `<dl><dt>Password</dt><dd class="pw"><span class="mono" translate="no" id="po-testo">••••••••</span><button class="link" id="po-mostra">mostra</button></dd></dl>
      ${r.qr ? `<img class="qr piccolo" alt="QR della rete ospiti" src="data:image/svg+xml;base64,${btoa(r.qr)}">` : ""}${tastoStampa(r.qr)}` : ""}`;
  $("#ospiti [data-stampa]")?.addEventListener("click", () => stampaRete(r));
  if (r.attiva) $("#po-mostra").onclick = (ev) => {
    const t = $("#po-testo"), vis = t.textContent !== "••••••••";
    t.textContent = vis ? "••••••••" : r.chiave; ev.target.textContent = vis ? "mostra" : "nascondi";
  };
}

$("#b-nuovo-ap").onclick = async (ev) => {
  ev.target.disabled = true;
  try {
    const r = await api("/api/ap/nuovo", { method: "POST" });
    const box = $("#nuovo-ap");
    box.innerHTML = `<p>Collegati in SSH al nuovo access point come root e incolla:</p>
      <pre class="conf" id="cmd-ap">${esc(r.comando)}</pre>
      <button class="btn grigio" type="button" id="b-copia-ap">Copia</button>
      <p class="muted nota">Il comando scarica lo script, ne controlla l'impronta e lo esegue. Vale ${r.valido_minuti} minuti. Quando ha finito l'AP compare qui sopra; poi spuntalo nella riga della rete di casa.</p>`;
    box.hidden = false;
    $("#b-copia-ap").onclick = () => navigator.clipboard?.writeText(r.comando);
  } catch (e) { alert(e.message); }
  ev.target.disabled = false;
};

// password e QR delle altre reti accese (su VLAN, importate o configurate sull'access point)
async function disegnaAccessi() {
  const box = $("#wifi-altre");
  let r;
  try { r = await api("/api/reti/accessi"); } catch (e) { box.innerHTML = `<div class="card"><h4>Altre reti Wi‑Fi</h4><p class="err">${esc(e.message)}</p></div>`; return; }
  const password = (x, i) => x.tipo === "aperta" ? `<dd>rete aperta, senza password</dd>`
    : x.tipo === "altro" ? `<dd>accesso senza password condivisa</dd>`
    : !x.chiave ? `<dd>non leggibile dall'access point</dd>`
    : `<dd class="pw"><span class="mono" translate="no">••••••••</span><button class="link" data-pw="${i}">mostra</button></dd>`;
  box.innerHTML = r.reti.map((x, i) => `<div class="card"><h4>Rete Wi‑Fi</h4>
    <div class="big" translate="no">${esc(x.ssid)}</div>
    <dl>${x.vlan ? `<dt>VLAN</dt><dd>${x.vlan}</dd>` : ""}<dt>Password</dt>${password(x, i)}<dt>Access point</dt><dd>${esc(x.ap.map(nomeAP).join(", "))}</dd></dl>
    ${x.qr ? `<img class="qr piccolo" alt="${esc(`QR · ${x.ssid}`)}" src="data:image/svg+xml;base64,${btoa(x.qr)}">` : ""}${tastoStampa(x.qr, `data-i="${i}"`)}</div>`).join("")
    + (r.non_letti.length ? `<div class="card"><h4>Altre reti Wi‑Fi</h4><p class="muted nota">Access point che non rispondono: le reti configurate solo lì non compaiono.</p><p>${esc(r.non_letti.map(nomeAP).join(", "))}</p></div>` : "");
  box.onclick = (ev) => {
    const s = ev.target.closest("[data-stampa]"), b = ev.target.closest("[data-pw]");
    if (s) stampaRete(r.reti[s.dataset.i]);
    if (!b) return;
    const t = b.previousElementSibling, vis = t.textContent !== "••••••••";
    t.textContent = vis ? "••••••••" : r.reti[b.dataset.pw].chiave; b.textContent = vis ? "mostra" : "nascondi";
  };
}

let reti = null;

// 802.11r: una scelta per ogni rete, spenta di partenza. Ha effetto quando la stessa rete è accesa su almeno due AP
const notaRoaming = ({ roaming: { scelto, piano: p } }) => !scelto ? "" : `${!p ? `<span class="sub">parte quando la rete è accesa su due access point</span>` : ""}${p?.esclusi.length
  ? `<span class="sub">senza 802.11r, perché password, sicurezza o VLAN sono diverse o non leggibili:</span><span class="sub">${esc(p.esclusi.map(nomeAP).join(", "))}</span>` : ""}`;
const casellaRoaming = (r, fissa) => `<td><input type="checkbox" data-roaming="${esc(r.ssid)}" aria-label="${esc(`${r.ssid} · 802.11r`)}" ${r.roaming.scelto ? "checked" : ""} ${r.ssid ? "" : "disabled"}>${fissa ? "" : notaRoaming(r)}</td>`;

document.addEventListener("change", async (ev) => {
  const b = ev.target.closest("[data-roaming]");
  if (!b) return;
  if (!confirm(b.checked ? `Attivo 802.11r per ${b.dataset.roaming}? Il Wi‑Fi degli access point che la trasmettono si interrompe per qualche secondo. Alcuni dispositivi vecchi non si collegano più.`
    : `Spengo 802.11r per ${b.dataset.roaming}? Il Wi‑Fi degli access point che la trasmettono si interrompe per qualche secondo.`)) { b.checked = !b.checked; return; }
  b.disabled = true;
  try { await api("/api/reti/roaming", { method: "POST", body: JSON.stringify({ ssid: b.dataset.roaming, acceso: b.checked }) }); }
  catch (e) { alert(e.message); }
  inseguiReti();
});

async function disegnaReti() {
  disegnaAccessi();
  try { reti = await api("/api/reti"); } catch (e) { $("#reti").innerHTML = `<p class="err">${esc(e.message)}</p>`; return; }
  const casa = reti.fisse.find((f) => f.tipo === "casa");
  const fisse = reti.fisse.map((f) => `<tr><td>${esc(f.ssid)}<span class="sub">${f.tipo === "casa" ? "rete di casa" : "rete ospiti"}</span>${f.attiva === false ? `<span class="badge">spenta</span>` : ""}</td><td>—</td>${casellaRoaming(f, true)}
    ${reti.ap.map((a) => `<td>${f.tipo === "casa" ? `<input type="checkbox" aria-label="${esc(`${f.ssid} · ${nomeAP(a.nome)}`)}" data-casa="${esc(a.nome)}" ${casa.ap.includes(a.nome) ? "checked" : ""}>` : ""}${(f.tipo === "casa" ? casa : f).ap.includes(a.nome) ? caselle(f.ssid, a) : ""}</td>`).join("")}
    <td><button class="btn piccolo grigio" data-rete-mod="${f.tipo}">Modifica</button></td></tr>`).join("");
  const righe = reti.reti.map((r) => `<tr><td>${esc(r.ssid)}</td><td>${r.vlans ? `${esc(r.vlans.join(", "))}<span class="sub">una password per VLAN</span>` : r.vlan ?? `—<span class="sub">sulla LAN</span>`}${reti.note[r.vlan] ? `<span class="sub">${esc(reti.note[r.vlan])}</span>` : ""}</td>${casellaRoaming(r)}
    ${reti.ap.map((a) => `<td>${caselle(r.ssid, a, r)}</td>`).join("")}
    <td><div class="celle-btn"><button class="btn piccolo grigio" data-rete-mod="vlan" data-id="${esc(r.id)}">Modifica</button><button class="btn piccolo rosso" data-rete-del="${esc(r.id)}">Elimina</button></div></td></tr>`).join("");
  const altre = reti.altre.map((r) => `<tr><td>${esc(r.ssid)}<span class="sub">configurata sull'access point</span></td><td>—</td>${casellaRoaming(r)}
    ${reti.ap.map((a) => `<td>${caselle(r.ssid, a)}</td>`).join("")}<td><div class="celle-btn"><button class="btn piccolo grigio" type="button" data-importa="${esc(r.ssid)}">Importa in owlnest</button></div></td></tr>`).join("");
  $("#reti").innerHTML = `<div class="scorri"><table class="tab"><thead><tr><th>Rete</th><th>VLAN</th><th>802.11r<span class="sub">roaming veloce</span></th>
    ${reti.ap.map((a) => `<th>${esc(nomeAP(a.nome))}<span class="sub">config ${esc(a.config || "—")}</span></th>`).join("")}<th></th></tr></thead>
    <tbody>${fisse}${righe}${altre}</tbody></table></div>`;
  const tb = $("#reti tbody");  // per nome di rete, di qualunque specie
  tb.append(...[...tb.rows].sort((a, b) => a.cells[0].firstChild.textContent.localeCompare(b.cells[0].firstChild.textContent, undefined, { sensitivity: "base", numeric: true })));
  clearTimeout(timerReti);
  if (reti.ap.some((a) => a.config === "modified")) timerReti = setTimeout(() => location.hash === "#ap" && disegnaReti(), 15000);
}

// un solo modulo per le tre specie di rete: casa, ospiti, VLAN
async function modificaRete(tipo, id) {
  const f = $("#f-reti");
  let r = { ssid: "", sicurezza: "wpa2", banda: "", nascosta: false, isola: true };
  try {
    if (tipo === "casa") r = await api("/api/wifi");
    else if (tipo === "ospiti") r = await api("/api/ospiti");
    else if (id) r = reti.reti.find((x) => x.id === id);
  } catch (e) { alert(e.message); return; }
  f.reset();
  f.elements.tipo.value = tipo; f.elements.id.value = id || "";
  for (const k of ["ssid", "sicurezza", "banda"]) f.elements[k].value = r[k] ?? "";
  f.elements.vlan.value = r.vlan || "";
  f.nascosta.checked = !!r.nascosta; f.isola.checked = !!r.isola; f.attiva.checked = !!r.attiva;
  f.querySelectorAll("[data-solo]").forEach((x) => { x.hidden = x.dataset.solo !== tipo; });
  f.elements.vlan.required = tipo === "vlan" && !(id && r.vlan == null);
  // con una password per VLAN, VLAN e password restano quelle importate
  for (const k of ["vlan", "chiave", "sicurezza"]) f.elements[k].closest("label").hidden = !!r.vlans || (k === "vlan" && tipo !== "vlan");
  $("#rete-titolo").textContent = tipo === "casa" ? "Rete di casa" : tipo === "ospiti" ? "Rete ospiti" : id ? "Modifica la rete su VLAN" : "Nuova rete su VLAN";
  msg("#m-reti", ""); $("#rete-modulo").hidden = false; f.elements.ssid.focus();
}

$("#b-nuova-rete").onclick = () => modificaRete("vlan");

$("#reti").onchange = async (ev) => {
  const c = ev.target.closest("[data-casa]");
  if (!c) return;
  const nome = c.dataset.casa;
  if (nome && !confirm(c.checked ? `Aggiungo ${nomeAP(nome)} al Wi‑Fi di casa? Riceverà la rete principale (e quella ospiti se accesa) tramite OpenWISP. Serve che radio0 sia 2,4 GHz e radio1 5 GHz.`
    : `Tolgo ${nomeAP(nome)} dal Wi‑Fi di casa? OpenWISP gli toglierà le reti di owlnest.`)) { c.checked = !c.checked; return; }
  c.disabled = true;
  try {
    if (nome) await api(`/api/ap/${encodeURIComponent(nome)}/gruppo`, { method: "POST", body: JSON.stringify({ wifi: c.checked }) });
  } catch (e) { alert(e.message); }
  inseguiReti();
};

$("#reti").onclick = async (ev) => {
  const m = ev.target.closest("[data-rete-mod]"), d = ev.target.closest("[data-rete-del]");
  if (m) return modificaRete(m.dataset.reteMod, m.dataset.id);
  if (!d || !confirm("Elimino questa rete? Prima deve essere tolta da tutti gli access point.")) return;
  try { await api(`/api/reti/${encodeURIComponent(d.dataset.reteDel)}/elimina`, { method: "POST", body: "{}" }); } catch (e) { alert(e.message); }
  disegnaReti();
};

$("#f-reti").onreset = () => { $("#rete-modulo").hidden = true; };

$("#f-reti").onsubmit = async (ev) => {
  ev.preventDefault();
  const f = new FormData(ev.target), tipo = f.get("tipo"), id = f.get("id"), b = ev.target.querySelector("[type=submit]");
  const corpo = { ssid: f.get("ssid"), chiave: f.get("chiave"), sicurezza: f.get("sicurezza"), banda: f.get("banda"), nascosta: f.get("nascosta") === "on" };
  if (tipo === "casa" && !confirm("Applico le modifiche alla rete di casa su tutti gli access point del gruppo? I dispositivi collegati potrebbero doversi ricollegare.")) return;
  if (tipo === "ospiti") corpo.attiva = f.get("attiva") === "on";
  if (tipo === "vlan") Object.assign(corpo, { vlan: f.get("vlan"), isola: f.get("isola") === "on" });
  b.disabled = true; msg("#m-reti", "Invio a OpenWISP…");
  try {
    await api(tipo === "casa" ? "/api/wifi" : tipo === "ospiti" ? "/api/ospiti" : id ? `/api/reti/${encodeURIComponent(id)}` : "/api/reti", { method: "POST", body: JSON.stringify(corpo) });
    msg("#m-reti", "Salvato: gli access point la applicano entro circa 2 minuti.", "ok"); ev.target.elements.chiave.value = "";
    disegnaReti(); disegnaWifi(); disegnaOspiti();
  } catch (e) { msg("#m-reti", e.message, "err"); }
  b.disabled = false;
};

document.addEventListener("click", async (ev) => {
  const b = ev.target.closest("[data-ap-rinomina]");
  if (!b) return;
  const nome = b.dataset.apRinomina, etichetta = prompt("Nuovo nome per questo access point (vuoto = nome originale):", nomeAP(nome));
  if (etichetta === null) return;
  try { await api(`/api/ap/${encodeURIComponent(nome)}/rinomina`, { method: "POST", body: JSON.stringify({ etichetta }) }); mappaLista = null; await aggiorna(); }
  catch (e) { alert(e.message); }
});

function avvia() {
  pagina();
  aggiorna().then(() => location.hash === "#porte" && disegnaPorte());
  clearInterval(timer); timer = setInterval(aggiorna, 5000);
}
avvia();

document.querySelectorAll("button[data-lingua]").forEach((b) => {
  b.classList.toggle("on", b.dataset.lingua === window.LINGUA);
  b.onclick = () => window.cambiaLingua(b.dataset.lingua);
});

// volume dati: i periodi iniziano a mezzanotte nel fuso di chi guarda (settimana da lunedì)
async function disegnaVolume() {
  const giorno = (indietro) => { const d = new Date(); d.setHours(0, 0, 0, 0); d.setDate(d.getDate() - indietro); return d; };
  const primo = giorno(0); primo.setDate(1);
  const inizi = { oggi: giorno(0), ieri: giorno(1), settimana: giorno((new Date().getDay() + 6) % 7), mese: primo };
  const q = Object.entries(inizi).map(([k, d]) => `${k}=${d.getTime() / 1000}`).join("&");
  let p;
  try { p = (await api(`/api/volume?${q}`)).periodi; } catch (x) { $("#volume").innerHTML = `<tr><td colspan="4" class="err">${esc(x.message)}</td></tr>`; return; }
  const nomi = { oggi: "Oggi", ieri: "Ieri", settimana: "Questa settimana", mese: "Questo mese" };
  const data = (ms) => new Date(ms).toLocaleDateString(window.LOCALE, { day: "numeric", month: "short" });
  $("#volume").innerHTML = Object.entries(nomi).map(([k, n]) => {
    const v = p[k];
    const note = [v.dal ? `<span class="sub">dal ${esc(data(v.dal))}</span>` : "", v.ore_mancanti ? `<span class="sub">ore senza dati: ${esc(v.ore_mancanti)}</span>` : ""].join("");
    return `<tr><td>${n}${note}</td><td>${byte(v.giu)}</td><td>${byte(v.su)}</td><td>${byte(v.giu + v.su)}</td></tr>`;
  }).join("");
}

const ESITI = { ok: ["ok", "a posto"], attenzione: ["warn", "da controllare"], errore: ["bad", "errore"], info: ["", "informazione"] };
async function disegnaDiagnosi() {
  const b = $("#b-diagnosi"); b.disabled = true; $("#diagnosi-quando").textContent = "Verifico…";
  try {
    const { righe } = await api("/api/diagnosi");
    for (const [gruppo, id] of [["Funzionamento", "#diagnosi-funzionamento"], ["Sicurezza", "#diagnosi-sicurezza"]]) {
      $(id).innerHTML = righe.filter((r) => r.gruppo === gruppo).map((r) => `<li><a href="#${esc(r.vai)}"><span class="dot ${ESITI[r.esito][0]}" role="img" aria-label="${ESITI[r.esito][1]}" title="${ESITI[r.esito][1]}"></span><b>${esc(r.titolo)}</b><span class="muted">${esc(r.testo)}</span></a></li>`).join("");
    }
    $("#diagnosi-quando").textContent = `Verificato alle ${new Date().toLocaleTimeString(window.LOCALE, { timeStyle: "short" })}`;
  } catch (x) { $("#diagnosi-quando").textContent = `Errore: ${x.message}`; }
  b.disabled = false;
}
$("#b-diagnosi").onclick = disegnaDiagnosi;

// VLAN su OPNsense: si tolgono solo quelle create da owlnest; crearne o toglierne chiede il codice 2FA
async function disegnaVLAN() {
  let v;
  try { v = (await api("/api/vlan")).vlan; } catch (e) { $("#vlan-righe").innerHTML = `<tr><td colspan="5" class="err">${esc(e.message)}</td></tr>`; return; }
  $("#vlan-note").innerHTML = v.map((x) => `<option value="${esc(x.tag)}">${esc(x.nota || x.nome)}</option>`).join("");
  $("#vlan-righe").innerHTML = v.map((x) => `<tr><td>${esc(x.tag)}</td><td>${esc(x.nome || "—")}</td><td><input data-nota="${esc(x.tag)}" maxlength="60" value="${esc(x.nota)}" aria-label="${esc(`Commento VLAN ${x.tag}`)}"></td><td class="mono hide-s">${esc(x.indirizzo || "—")}</td>
    <td>${x.mia ? `<button class="btn piccolo rosso" type="button" data-vlan="${esc(x.tag)}">Elimina</button>` : `<span class="muted">da OPNsense</span>`}</td></tr>`).join("")
    || `<tr><td colspan="5" class="muted">Nessuna VLAN.</td></tr>`;
}

document.addEventListener("click", async (ev) => {
  const b = ev.target.closest("[data-vlan]");
  if (!b) return;
  const codice = prompt(`Elimino la VLAN ${b.dataset.vlan} da OPNsense, con DHCP e regole. Scrivi il codice dell'app di autenticazione.`);
  if (!codice) return;
  b.disabled = true; msg("#m-vlan", "Elimino la VLAN…");
  try {
    await api(`/api/vlan/${encodeURIComponent(b.dataset.vlan)}/elimina`, { method: "POST", body: JSON.stringify({ codice }) });
    msg("#m-vlan", "VLAN eliminata.", "ok");
  } catch (e) { msg("#m-vlan", e.message, "err"); }
  disegnaVLAN();
});

$("#f-vlan").onsubmit = async (ev) => {
  ev.preventDefault();
  const dati = Object.fromEntries(new FormData(ev.target)), b = ev.target.querySelector("button");
  b.disabled = true; msg("#m-vlan", "Creo la VLAN su OPNsense…");
  try {
    const r = await api("/api/vlan", { method: "POST", body: JSON.stringify(dati) });
    ev.target.reset(); msg("#m-vlan", `VLAN ${r.tag} creata (${r.indirizzo}).`, "ok"); disegnaVLAN();
  } catch (e) { msg("#m-vlan", e.message, "err"); }
  b.disabled = false;
};

// Range DHCP di OPNsense: la durata è in secondi nell'API, in ore qui
let rangeDHCP = [];
const numeroIP = (ip) => ip.split(".").reduce((n, x) => n * 256 + Number(x), 0);

async function disegnaIPv6() {
  let reti;
  try { reti = (await api("/api/ipv6")).reti; } catch (e) { $("#ipv6-reti").innerHTML = `<p class="err">${esc(e.message)}</p>`; return; }
  $("#ipv6-reti").innerHTML = reti.map((r) => `<div class="card stretta"><h4><span class="dot ${r.acceso ? "ok" : ""}"></span>${esc(r.nome)} <span class="muted mono">${esc(r.acceso ? r.indirizzo : "")}</span></h4>
    ${r.estraneo ? `<p class="muted">Si cambia da OPNsense.</p>` : `<form data-ipv6="${esc(r.interfaccia)}" data-acceso="${r.acceso ? 0 : 1}" data-nome="${esc(r.nome)}">
      <label>Codice dell'app di autenticazione<input name="codice" inputmode="numeric" autocomplete="one-time-code" maxlength="7" required></label>
      <button class="btn${r.acceso ? " grigio" : ""}" type="submit">${r.acceso ? "Spegni IPv6" : "Accendi IPv6"}</button></form>`}</div>`).join("");
}

document.addEventListener("submit", async (ev) => {
  const f = ev.target.closest("form[data-ipv6]");
  if (!f) return;
  ev.preventDefault();
  const acceso = f.dataset.acceso === "1";
  if (!confirm(`${acceso ? "Accendo" : "Spengo"} IPv6 su ${f.dataset.nome}. OPNsense riapplica l'interfaccia: quella rete può fermarsi per qualche secondo. Continuo?`)) return;
  const b = f.querySelector("button");
  b.disabled = true; msg("#m-ipv6", "Applico su OPNsense…");
  try {
    await api(`/api/ipv6/${encodeURIComponent(f.dataset.ipv6)}`, { method: "POST", body: JSON.stringify({ acceso, codice: new FormData(f).get("codice") }) });
    msg("#m-ipv6", acceso ? "IPv6 acceso." : "IPv6 spento.", "ok"); disegnaIPv6();
  } catch (e) { msg("#m-ipv6", e.message, "err"); b.disabled = false; }
});

async function disegnaDHCP() {
  try { rangeDHCP = (await api("/api/dhcp")).range; } catch (e) { msg("#m-dhcp", e.message, "err"); return; }
  $("#dhcp-reti").innerHTML = rangeDHCP.map((r) => {
    const righe = (v) => v.map((x) => `<tr><td class="mono">${esc(x.ip)}</td><td>${esc(x.nome || "—")}</td><td class="mono hide-s">${esc(x.mac)}</td></tr>`).join("");
    const no = r.modificabile ? "" : "disabled";
    return `<div class="card stretta"><h4>${esc(r.nome)} <span class="muted mono">${esc(r.indirizzo)}</span></h4>
      <form data-dhcp="${esc(r.uuid)}">
        <label>Primo indirizzo<input name="inizio" class="mono" required value="${esc(r.inizio)}" ${no}></label>
        <label>Ultimo indirizzo<input name="fine" class="mono" required value="${esc(r.fine)}" ${no}></label>
        <label>Durata in ore (vuota: 24)<input name="ore" type="number" min="0" step="any" value="${r.durata === "" ? "" : esc(Number(r.durata) / 3600)}" ${no}></label>
        ${r.modificabile ? `<label>Codice dell'app di autenticazione<input name="codice" inputmode="numeric" autocomplete="one-time-code" maxlength="7" required></label>
        <button class="btn" type="submit">Salva il range</button>` : `<p class="muted">Si cambia da OPNsense.</p>`}
      </form>
      <details><summary>Indirizzi in uso: ${r.attivi.length}</summary><table class="tab"><tbody>${righe(r.attivi)}</tbody></table></details>
      <details><summary>IP fissi: ${r.fissi.length}</summary><table class="tab"><tbody>${righe(r.fissi)}</tbody></table></details>
    </div>`;
  }).join("") || `<p class="muted">Nessun range DHCP.</p>`;
}

document.addEventListener("submit", async (ev) => {
  const f = ev.target.closest("form[data-dhcp]");
  if (!f) return;
  ev.preventDefault();
  const d = Object.fromEntries(new FormData(f)), r = rangeDHCP.find((x) => x.uuid === f.dataset.dhcp);
  const da = numeroIP(d.inizio.trim()), a = numeroIP(d.fine.trim());
  const fuori = r.attivi.filter((x) => !x.fisso && (numeroIP(x.ip) < da || numeroIP(x.ip) > a)).length;
  if (fuori && !confirm(`Indirizzi in uso fuori dal nuovo range: ${fuori}. Quei dispositivi cambieranno IP al prossimo rinnovo. Salvo lo stesso?`)) return;
  const durata = d.ore === "" ? "" : String(Math.round(Number(d.ore) * 3600));
  const b = f.querySelector("button");
  b.disabled = true; msg("#m-dhcp", "Salvo il range su OPNsense…");
  try {
    await api(`/api/dhcp/${encodeURIComponent(r.uuid)}`, { method: "POST", body: JSON.stringify({ inizio: d.inizio, fine: d.fine, durata, codice: d.codice }) });
    msg("#m-dhcp", "Range salvato.", "ok"); disegnaDHCP();
  } catch (e) { msg("#m-dhcp", e.message, "err"); b.disabled = false; }
});

document.addEventListener("change", async (ev) => {
  const i = ev.target.closest("[data-nota]");
  if (!i) return;
  try {
    await api(`/api/vlan/${encodeURIComponent(i.dataset.nota)}/nota`, { method: "POST", body: JSON.stringify({ nota: i.value }) });
    msg("#m-vlan", "Commento salvato.", "ok");
  } catch (e) { msg("#m-vlan", e.message, "err"); }
});

// Browser ricordato: il campo del codice sparisce, la password resta
async function chiediFidato() {
  const r = await fetch("/api/fidato").then((x) => x.json()).catch(() => ({}));
  const f = $("#login-form").elements;
  f.codice.required = !r.fidato;
  f.codice.closest("label").hidden = f.ricorda.closest("label").hidden = !!r.fidato;
}

$("#b-dimentica").onclick = async () => {
  try { await api("/api/fidati/dimentica", { method: "POST" }); msg("#m-dimentica", "Fatto: al prossimo accesso serve il codice.", "ok"); }
  catch (e) { msg("#m-dimentica", e.message, "err"); }
};

// Una casella per ogni radio dell'AP (2,4 · 5 · 6 GHz, anche doppie) su cui la rete si può avere.
// Grigia solo se l'AP non è raggiungibile dalla VLAN o non è in OpenWISP
const nomeBanda = (b) => ({ "2g": "2,4", "5g": "5", "6g": "6" })[b] || "?";
function caselle(ssid, a, modello) {
  const stato = (a.bande || {})[ssid], n = (b) => ["2g", "5g", "6g"].indexOf(b);
  const prevista = (r) => stato?.[r.nome] ? !stato[r.nome].fissa : !stato && !!modello?.radio.includes(r.nome);
  const radio = (a.radio || []).filter(prevista).sort((x, y) => n(x.banda) - n(y.banda) || x.nome.localeCompare(y.nome));
  return `<div class="bande">${radio.map((r) => {
    const c = stato?.[r.nome], doppia = radio.filter((x) => x.banda === r.banda).length > 1;
    const perche = !c && a.vlan_ok === false ? "non raggiungibile dalla VLAN" : "";
    const nome = `${nomeBanda(r.banda)}${doppia ? ` (${r.nome.replace("radio", "")})` : ""}`;
    return `<label title="${esc(perche)}"><input type="checkbox" data-banda="${esc(r.nome)}" data-ssid="${esc(ssid)}" data-ap="${esc(a.id)}" data-nome="${esc(`${nomeAP(a.nome)} ${nome} GHz`)}" aria-label="${esc(`${ssid} · ${nomeAP(a.nome)} · ${nome} GHz`)}" ${c?.acceso ? "checked" : ""} ${a.config && !perche ? "" : "disabled"}>${esc(nome)}</label>`;
  }).join("") || "—"}</div>`;
}

document.addEventListener("change", async (ev) => {
  const c = ev.target.closest("[data-banda]");
  if (!c) return;
  if (!c.checked && !confirm(`Spengo ${c.dataset.ssid} su ${c.dataset.nome}: i dispositivi collegati lì si disconnettono. Continuo?`)) { c.checked = true; return; }
  c.disabled = true;
  try { await api("/api/reti/banda", { method: "POST", body: JSON.stringify({ ssid: c.dataset.ssid, ap: c.dataset.ap, radio: c.dataset.banda, acceso: c.checked }) }); }
  catch (e) { alert(e.message); }
  inseguiReti();
});

// Copia in owlnest una rete configurata sull'AP; sull'AP non cambia niente
document.addEventListener("click", async (ev) => {
  const b = ev.target.closest("[data-importa]");
  if (!b) return;
  b.disabled = true;
  try { await api("/api/reti/importa", { method: "POST", body: JSON.stringify({ ssid: b.dataset.importa }) }); await disegnaReti(); }
  catch (e) { alert(e.message); b.disabled = false; }
});

// Dopo una spunta l'AP applica con calma: si ridisegna subito e poi ancora, finché ha avuto il tempo
let timerReti = null, inseguimento = [];
function inseguiReti() {
  inseguimento.forEach(clearTimeout);
  inseguimento = [0, 5, 12, 25, 45, 90].map((s) => setTimeout(() => {
    if (location.hash === "#ap") { disegnaReti(); disegnaWifi(); }
  }, s * 1000));
}
