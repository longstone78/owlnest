"""Collect the Italian UI texts (source language) for the English catalog.

    python3 tools/i18n_estrai.py            # prints keys missing from app/owlnest/static/i18n/en.json
    python3 tools/i18n_estrai.py --tutte    # prints all keys as JSON

Sources: text nodes and attributes of index.html, text pieces of app.js (template literals are split at HTML
tags; ${...} becomes {}), and user-facing messages of the Python backend (ErroreAzione, HTTPException,
registro actions). A key with {} is a pattern: at runtime each {} matches any text.
"""
import ast
import json
import re
import sys
from html.parser import HTMLParser
from pathlib import Path

APP = Path(__file__).resolve().parent.parent / "app" / "owlnest"
LETTERA = re.compile(r"[A-Za-zÀ-ÿ]{2,}")
NON_TESTO = re.compile(r"^(#|\.|/|https?:|[a-z0-9_-]+$|[a-z-]+=|\{\}$)")  # selectors, paths, css classes, ids


def norm(s: str) -> str:
    return re.sub(r"\s+", " ", s).strip()


CODICE = re.compile(r";|=>|``|\('|'\)|\.innerHTML|\bawait |\bconst |\blet |document\.|\breturn\b|===|&&|\|\||^[,)\]:]|\bclassName\b|\bev\.|\$\(")


def buono(s: str) -> bool:
    s = norm(s)
    if s in ("msg err", "msg ok", "msg") or s.startswith("msg ") or CODICE.search(s) or s.startswith(("<", "}", "[")) or "class=" in s or "data-" in s:
        return False
    return bool(s) and bool(LETTERA.search(s)) and not NON_TESTO.match(s) and not re.fullmatch(r"[\w.-]+\.(js|css|json|crt|png|svg)", s)


class _H(HTMLParser):
    def __init__(self):
        super().__init__()
        self.out, self.salta = set(), 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self.salta += 1
        for k, v in attrs:
            if k in ("placeholder", "title", "aria-label", "alt") and v and buono(v):
                self.out.add(norm(v))

    def handle_endtag(self, tag):
        if tag in ("script", "style"):
            self.salta -= 1

    def handle_data(self, d):
        if not self.salta and buono(d):
            self.out.add(norm(d))


def da_html() -> set[str]:
    h = _H()
    h.feed((APP / "static" / "index.html").read_text())
    return h.out


def _pezzi_template(t: str) -> list[str]:
    # ${...} (anche annidati) -> {}
    out, i, prof = [], 0, 0
    buf = ""
    while i < len(t):
        if t.startswith("${", i) and prof == 0:
            prof, i = 1, i + 2
            buf += "\x00"
            continue
        if prof:
            if t[i] == "{":
                prof += 1
            elif t[i] == "}":
                prof -= 1
            i += 1
            continue
        buf += t[i]
        i += 1
    for pezzo in re.split(r"<[^>]*>", buf):
        pezzo = norm(pezzo.replace("\x00", "{}")).lstrip("> ")
        if LETTERA.search(pezzo.replace("{}", "")) and (buono(pezzo) or pezzo in PAROLE_MINUSCOLE):
            out.append(pezzo)
    return out


def _scansiona_js(src: str) -> tuple[list[str], list[str]]:
    """Template literals (also nested inside ${...}) with ${...} replaced by \\x00, and plain '...'/"..." strings."""
    templ, stringhe = [], []
    i, n = 0, len(src)

    def stringa(i, q):
        j, buf = i + 1, ""
        while j < n and src[j] != q:
            if src[j] == "\\":
                buf += src[j + 1] if j + 1 < n else ""
                j += 2
                continue
            buf += src[j]
            j += 1
        return j + 1, buf

    def template(i):  # src[i] == "`"
        j, buf = i + 1, ""
        while j < n and src[j] != "`":
            if src[j] == "\\":
                buf += src[j:j + 2]
                j += 2
            elif src.startswith("${", j):
                buf += "\x00"
                j = espressione(j + 2)
            else:
                buf += src[j]
                j += 1
        templ.append(buf)
        return j + 1

    def espressione(j):  # until the matching }
        prof = 1
        while j < n and prof:
            c = src[j]
            if c == "`":
                j = template(j)
                continue
            if c == "/" and not src.startswith("//", j) and e_regex(j):
                j = regex(j)
                continue
            if c in "\"'":
                j, b = stringa(j, c)
                stringhe.append(b)
                continue
            if c == "{":
                prof += 1
            elif c == "}":
                prof -= 1
            j += 1
        return j

    def regex(j):  # src[j] == "/" starting a regex literal
        j += 1
        classe = False
        while j < n and src[j] != "\n":
            c = src[j]
            if c == "\\":
                j += 2
                continue
            if c == "[":
                classe = True
            elif c == "]":
                classe = False
            elif c == "/" and not classe:
                return j + 1
            j += 1
        return j

    def prima_non_spazio(j):
        j -= 1
        while j >= 0 and src[j] in " \t\n":
            j -= 1
        return src[j] if j >= 0 else ""

    def e_regex(j):
        return prima_non_spazio(j) in "(,=:[!&|?{};+-*%<>~^" or src[max(0, j - 7):j].rstrip().endswith("return")

    while i < n:
        c = src[i]
        if c == "/" and not src.startswith("//", i) and not src.startswith("/*", i) and e_regex(i):
            i = regex(i)
        elif src.startswith("//", i):
            i = src.find("\n", i)
            i = n if i < 0 else i
        elif src.startswith("/*", i):
            i = src.find("*/", i) + 2
        elif c == "`":
            i = template(i)
        elif c in "\"'":
            i, b = stringa(i, c)
            stringhe.append(b)
        else:
            i += 1
    return templ, stringhe


PAROLE_UI_RE = re.compile(r"^[A-ZÀ-Ý][a-zà-ÿ']+[.…]?$")


def da_js() -> set[str]:
    src = (APP / "static" / "app.js").read_text()
    templ, stringhe = _scansiona_js(src)
    out = set()
    for t in templ:
        out.update(_pezzi_template(t.replace("\x00", "${x}")))
    for s in stringhe:
        if s in PAROLE_MINUSCOLE:
            out.add(s)
        elif (" " in s or PAROLE_UI_RE.match(s)) and buono(s):
            out.update(_pezzi_template(s))
    return out


# single lowercase words shown as status text (most lowercase literals in app.js are identifiers)
PAROLE_MINUSCOLE = {"adesso", "applicata", "mostra", "nascondi", "nessuno", "sospesa", "sospeso", "attiva", "attivo",
                    "aperta", "autofirmato", "mai", "sì", "no", "giorni", "protetto", "in pausa", "spenta", "accesa",
                    "errore", "chiusa"}


def _testo(n: ast.AST) -> str | None:
    if isinstance(n, ast.Constant) and isinstance(n.value, str):
        return n.value
    if isinstance(n, ast.JoinedStr):
        return "".join(v.value if isinstance(v, ast.Constant) else "{}" for v in n.values)
    if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):
        a, b = _testo(n.left), _testo(n.right)
        return (a or "{}") + (b or "{}") if (a or b) else None
    if isinstance(n, ast.IfExp):
        return None
    return None


def da_python() -> set[str]:
    out = set()
    for f in APP.glob("*.py"):
        if f.name in ("crea_admin.py",):
            continue
        for n in ast.walk(ast.parse(f.read_text())):
            if not isinstance(n, ast.Call):
                continue
            nome = getattr(n.func, "id", None) or getattr(n.func, "attr", None)
            cand = []
            if nome == "ErroreAzione" and n.args:
                cand.append(n.args[0])
            elif nome == "HTTPException" and len(n.args) > 1:
                cand.append(n.args[1])
            elif nome in ("esegui", "annota"):
                cand += [k.value for k in n.keywords if k.arg == "azione"]
                if nome == "esegui" and len(n.args) > 2:
                    cand.append(n.args[2])
            for c in cand:
                for sub in ast.walk(c):  # anche i rami di "a if x else b"
                    s = _testo(sub)
                    if s and buono(s.replace("{}", "")):
                        out.add(norm(s))
    return out


def tutte() -> list[str]:
    return sorted(da_html() | da_js() | da_python())


if __name__ == "__main__":
    chiavi = tutte()
    if "--tutte" in sys.argv:
        print(json.dumps(chiavi, ensure_ascii=False, indent=1))
    else:
        f = APP / "static" / "i18n" / "en.json"
        en = json.loads(f.read_text()) if f.exists() else {}
        mancanti = [k for k in chiavi if k not in en]
        print(json.dumps(mancanti, ensure_ascii=False, indent=1))
        print(f"{len(mancanti)} missing of {len(chiavi)}", file=sys.stderr)
