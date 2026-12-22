# Driver degli apparati

Un driver e' un file `.py` in questa cartella. Serve un `MANIFEST` e una funzione `leggi(ip, cred)`:

```python
MANIFEST = {"nome": "zyxel-xgs", "descrizione": "...", "riconosci": r"zyxel|xgs\d",   # espressione sul testo dell'apparato
            "credenziali": ["password"]}                                              # campi richiesti: "utente", "password"
def leggi(ip: str, cred: dict) -> dict: ...                  # solleva drivers.ErroreDriver("motivo leggibile")
```

Risultato (tutto facoltativo tranne cio' che si sa; `valida()` scarta il resto):

| chiave | contenuto |
|---|---|
| `info` | `{"modello", "firmware", "nome", "mac"}` (testi) |
| `porte` | `[{"n": 1, "nome": "1", "su": true, "velocita": "1 Gbps", "pvid": 10}]` |
| `vlan` | `[{"id": 10, "nome": "x", "porte": [1, 2]}]` |
| `fdb` | `[{"mac": "aa:bb:..", "porta": "3", "vlan": 10}]` tabella MAC: dice con certezza dove sta un dispositivo |
| `vicini` | `[{"porta": "24", "nome": "core", "porta_remota": "Gi1/0/1"}]` |
| `arp` | `[{"ip", "mac", "interfaccia"}]` |

Regole: solo lettura (niente modifiche, niente reset, niente riavvii); nessuna credenziale nei log o nel risultato;
un driver scritto da un LLM resta una bozza finche' una persona non lo ha letto e approvato.
