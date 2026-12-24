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
| `vlan[].tagged` | porte con tag in quella VLAN (le altre di `porte` sono senza tag) |
| `vlan_per_porta` | `true` se le VLAN lette valgono per porta (con 802.1Q spento `false` e `info.nota_vlan` spiega) |
| `scrive_vlan` | `true` se il driver sa scrivere le VLAN di una porta |
| `fdb` | `[{"mac": "aa:bb:..", "porta": "3", "vlan": 10}]` tabella MAC: dice con certezza dove sta un dispositivo |
| `vicini` | `[{"porta": "24", "nome": "core", "porta_remota": "Gi1/0/1"}]` |
| `arp` | `[{"ip", "mac", "interfaccia"}]` |

Regole: solo lettura (niente modifiche, niente reset, niente riavvii); nessuna credenziale nei log o nel risultato;
un driver scritto da un LLM resta una bozza finche' una persona non lo ha letto e approvato.

## Scrivere le VLAN di una porta (opzionale)

Il driver che lo supporta espone `imposta_porta(ip, cred, porta, pvid, tagged)`: `pvid` = VLAN senza tag, `tagged` = VLAN con tag. Usa `piano_porta()` di `__init__.py`, rilegge lo stato e alza `ErroreDriver` se la lettura non conferma. Il pannello la chiama solo se `scrive_vlan` è vero.
