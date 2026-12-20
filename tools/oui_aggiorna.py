"""Rigenera app/owlnest/data/oui.tsv dall'elenco pubblico IEEE (MA-L). Uso: python3 tools/oui_aggiorna.py"""
import csv, io, re, urllib.request
URL = "https://standards-oui.ieee.org/oui/oui.csv"
req = urllib.request.Request(URL, headers={"User-Agent": "curl/8"})  # IEEE rifiuta lo user-agent di Python
righe = csv.reader(io.StringIO(urllib.request.urlopen(req, timeout=60).read().decode("utf-8")))
next(righe)
SUFFISSI = re.compile(r"[,.]?\s+(co\.?,?\s*ltd\.?|corporation|corp\.?|inc\.?|ltd\.?|gmbh|llc|s\.?a\.?|limited|technologies|technology)\s*$", re.I)
with open("app/owlnest/data/oui.tsv", "w", encoding="utf-8") as f:
    for r in righe:
        nome = r[2].strip()
        for _ in range(2):
            nome = SUFFISSI.sub("", nome)
        f.write(f"{r[1].lower()}\t{nome}\n")
