// Interface language. Italian is the source text; i18n/<lang>.json maps it to other languages.
// Keys with {} are patterns ({} = any text, translated again if it is itself a known text); in the
// translation {} takes the values in order, {0} {1} pick them by position.
// Everything the page shows passes through here, including messages from the server.
(() => {
  const salvata = localStorage.getItem("owlnest-lingua");
  const predefinita = document.documentElement.dataset.lingua;
  const lingua = salvata || predefinita || ((navigator.language || "en").toLowerCase().startsWith("it") ? "it" : "en");
  window.LINGUA = lingua;
  window.LOCALE = lingua === "it" ? "it-IT" : "en-GB";
  document.documentElement.lang = lingua;
  window.cambiaLingua = (l) => { localStorage.setItem("owlnest-lingua", l); location.reload(); };
  window.t = (s) => s;
  if (lingua === "it") return;

  document.documentElement.classList.add("i18n-attesa");
  const esatte = new Map(), modelli = [];
  const norm = (s) => s.replace(/\s+/g, " ").trim();
  const escRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

  function riempi(modello, valori) {
    let i = 0;
    return modello.replace(/\{(\d*)\}/g, (_, n) => (n === "" ? valori[i++] : valori[+n]) ?? "");
  }

  function traduci(s, prof = 0) {
    const n = norm(s);
    if (!n || prof > 2) return null;
    const e = esatte.get(n);
    if (e !== undefined) return e;
    for (const [re, dest] of modelli) {
      const m = re.exec(n);
      if (m) return riempi(dest, m.slice(1).map((v) => traduci(v, prof + 1) ?? v));
    }
    return null;
  }
  window.t = (s) => traduci(s) ?? s;

  function nodoTesto(nd) {
    if (nd.parentElement?.closest('[translate="no"]')) return;  // nomi e password non si traducono
    const v = nd.nodeValue, tr = traduci(v);
    if (tr !== null && tr !== norm(v)) nd.nodeValue = v.match(/^\s*/)[0] + tr + v.match(/\s*$/)[0];
  }
  const ATTR = ["placeholder", "title", "aria-label", "alt"];
  function elemento(el) {
    for (const a of ATTR) if (el.hasAttribute && el.hasAttribute(a)) {
      const v = el.getAttribute(a), tr = traduci(v);
      if (tr !== null && tr !== v) el.setAttribute(a, tr);
    }
  }
  function albero(radice) {
    if (radice.nodeType === 3) return nodoTesto(radice);
    if (radice.nodeType !== 1 || radice.tagName === "SCRIPT" || radice.tagName === "STYLE") return;
    elemento(radice);
    const w = document.createTreeWalker(radice, NodeFilter.SHOW_TEXT | NodeFilter.SHOW_ELEMENT);
    for (let nd = w.nextNode(); nd; nd = w.nextNode()) {
      if (nd.nodeType === 3) {
        if (!["SCRIPT", "STYLE", "TEXTAREA"].includes(nd.parentNode.tagName)) nodoTesto(nd);
      } else elemento(nd);
    }
  }

  for (const nome of ["confirm", "alert", "prompt"]) {
    const orig = window[nome].bind(window);
    window[nome] = (m, ...r) => orig(m == null ? m : window.t(String(m)), ...r);
  }

  fetch(`/static/i18n/${lingua}.json`, { cache: "no-cache" }).then((r) => r.ok ? r.json() : {}).catch(() => ({})).then((cat) => {
    for (const [k, v] of Object.entries(cat)) {
      if (k.includes("{}")) modelli.push([new RegExp("^" + k.split("{}").map(escRe).join("(.+?)") + "$"), v]);
      else esatte.set(k, v);
    }
    modelli.sort((a, b) => b[0].source.length - a[0].source.length);  // the most specific first
    document.title = window.t(document.title);
    albero(document.body);
    new MutationObserver((mut) => {
      for (const m of mut) {
        if (m.type === "characterData") nodoTesto(m.target);
        else if (m.type === "attributes") elemento(m.target);
        else m.addedNodes.forEach(albero);
      }
    }).observe(document.body, { childList: true, subtree: true, characterData: true, attributes: true, attributeFilter: ATTR });
    document.documentElement.classList.remove("i18n-attesa");
  });
})();
