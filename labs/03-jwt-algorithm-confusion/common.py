"""Gemeinsame Teile fuer beide Versionen des Labs.

Dieses Lab benutzt ein asymmetrisches Verfahren: RS256.

- Der Server signiert Tokens mit dem PRIVATEN Schluessel (private.pem).
  Nur er kennt ihn.
- Jeder darf mit dem OEFFENTLICHEN Schluessel (public.pem) pruefen, ob eine
  Signatur echt ist. Der oeffentliche Schluessel ist absichtlich kein Geheimnis
  und wird hier unter /jwks veroeffentlicht.

Das ist der Normalfall fuer RS256. Interessant wird es, wenn der Server beim
Pruefen aus Versehen auch HS256 erlaubt. HS256 ist symmetrisch: derselbe
Schluessel signiert und prueft. Gibt der Server dann den oeffentlichen
Schluessel als HS256-Schluessel weiter, kann ein Angreifer damit selbst
signieren, denn den oeffentlichen Schluessel kennt er ja.

Die Schluessel in private.pem und public.pem gelten NUR fuer dieses Lab.
"""
from pathlib import Path

HERE = Path(__file__).resolve().parent
PRIVATE_KEY = (HERE / "private.pem").read_text()
PUBLIC_KEY = (HERE / "public.pem").read_text()

USERS = {
    "wiener": "lab-wiener-passwort",
    "admin": "lab-admin-passwort",
}

COOKIE = "session"
