# Web_Lab

Eigene Übungslabs zu den Themen der [PortSwigger Web Security Academy](https://portswigger.net/web-security). Jedes Lab enthält den verwundbaren Quellcode, die behobene Version und eine Erklärung, warum die Schwachstelle existiert.

**Achtung:** Die Labs sind absichtlich unsicher. Starte sie nur auf deinem eigenen Rechner (`127.0.0.1`) und stelle sie nie ins Internet.

## Labs

| Nr. | Thema | Ordner |
|---|---|---|
| 02 | JWT ohne Signaturpruefung (alg: none) | [labs/02-jwt-signaturpruefung](labs/02-jwt-signaturpruefung/README.md) |
| 03 | JWT Algorithm Confusion (RS256 zu HS256) | [labs/03-jwt-algorithm-confusion](labs/03-jwt-algorithm-confusion/README.md) |

Weitere Themen kommen nach und nach dazu.

## Einrichten

Du brauchst Python 3.9 oder neuer. Fuehre die Befehle im Hauptordner aus.

Windows (PowerShell):

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

macOS und Linux:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Wie du ein Lab startest, steht in seiner README.
