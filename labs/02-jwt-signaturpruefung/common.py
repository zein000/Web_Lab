"""Gemeinsame Teile fuer beide Versionen des Labs.

Ein JWT (JSON Web Token) besteht aus drei Teilen, getrennt durch Punkte:

    base64(Header) . base64(Payload) . Signatur

- Header sagt, mit welchem Verfahren (alg) signiert wurde, z. B. "HS256".
- Payload enthaelt die Daten (hier: wer angemeldet ist).
- Signatur beweist, dass Header und Payload nicht veraendert wurden.
  Sie wird mit einem geheimen Schluessel berechnet.

Nur der Server kennt den Schluessel. Wer ihn nicht kennt, kann die Signatur
nicht neu berechnen. Deshalb MUSS der Server die Signatur bei jeder Anfrage
pruefen. Tut er das nicht, kann der Browser die Payload beliebig aendern.
"""

# In einer echten Anwendung kommt der Schluessel aus der Umgebung und ist lang
# und zufaellig. Fuer das Lab steht er hier fest.
SECRET = "lab-geheimer-schluessel-nicht-im-internet-benutzen"

# Testkonten. Nur "admin" darf auf die Admin-Seite.
USERS = {
    "wiener": "lab-wiener-passwort",
    "admin": "lab-admin-passwort",
}

COOKIE = "session"
