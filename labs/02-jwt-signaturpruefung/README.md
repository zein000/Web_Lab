# Lab 02: JWT ohne Signaturpruefung

Eine kleine Konto-Seite mit Anmeldung und einem Admin-Bereich. Nach der
Anmeldung bekommst du ein JWT (JSON Web Token) im Cookie `session`. Dieses
Token sagt dem Server, wer du bist. Nur `admin` darf in den Admin-Bereich.

| Datei | Inhalt |
|---|---|
| `vulnerable.py` | verwundbare Version, Port 5003 |
| `fixed.py` | behobene Version, Port 5004 |
| `common.py` | Schluessel und Testkonten (gemeinsam) |
| `test_lab.py` | prueft die Angriffe gegen beide Versionen |

## Starten

Richte zuerst die Umgebung ein (siehe [Haupt-README](../../README.md)). Oeffne
dann zwei Terminals in diesem Ordner, beide mit aktivierter Umgebung:

```bash
python vulnerable.py   # http://127.0.0.1:5003
python fixed.py        # http://127.0.0.1:5004
```

Mit `Strg+C` beendest du sie. Testkonto: `wiener` / `lab-wiener-passwort`.

## Was ist ein JWT?

Ein JWT besteht aus drei Teilen, getrennt durch Punkte:

```
base64(Header) . base64(Payload) . Signatur
```

- **Header**: mit welchem Verfahren signiert wurde, z. B. `{"alg":"HS256"}`.
- **Payload**: die Daten, hier `{"username":"wiener"}`.
- **Signatur**: beweist, dass Header und Payload nicht veraendert wurden.

Header und Payload sind nur Base64. Jeder kann sie lesen und aendern. Nur die
Signatur schuetzt sie, und nur der Server kennt den geheimen Schluessel, um sie
zu berechnen. Deshalb muss der Server die Signatur bei jeder Anfrage pruefen.

## Aufgabe

Versuche es zuerst selbst auf Port 5003: Komm in den Admin-Bereich, ohne das
Passwort von `admin` zu kennen. Melde dich dafuer als `wiener` an und veraendere
dann dein Token.

Zum Basteln am Token hilft die Seite [jwt.io](https://jwt.io) oder das Burp-Suite-Erweiterungsmodul
**JWT Editor**. Beides zeigt die drei Teile getrennt an.

<details><summary>Loesung A: Signatur faelschen</summary>

Melde dich als `wiener` an. Dekodiere das Cookie, aendere die Payload von
`"username":"wiener"` zu `"username":"admin"` und schicke das Token zurueck.
Die Signatur passt jetzt nicht mehr, aber die verwundbare Version prueft sie
nicht und laesst dich durch.

</details>

<details><summary>Loesung B: alg none</summary>

Es gibt einen Spezialfall `alg: none`, der "keine Signatur" bedeutet. Baue ein
Token mit Header `{"alg":"none"}`, Payload `{"username":"admin"}` und leerer
Signatur (also einfach ein Punkt am Ende, nichts dahinter):

```
<base64 header>.<base64 payload>.
```

Die verwundbare Version akzeptiert das, weil sie `none` in ihrer Liste erlaubt.

</details>

## Warum existiert die Schwachstelle?

In `vulnerable.py`:

```python
jwt.decode(
    token, SECRET,
    algorithms=["HS256", "none"],
    options={"verify_signature": False},
)
```

Zwei Fehler stecken darin:

1. **`verify_signature: False`** schaltet die Pruefung komplett ab. Der Server
   liest die Payload und glaubt ihr, egal welche Signatur dranhaengt. Damit ist
   das Token nur noch ein frei editierbarer Text im Browser des Benutzers.
2. **`none` in der Liste der Algorithmen** erlaubt zusaetzlich Tokens ganz ohne
   Signatur.

Die Ursache ist dieselbe wie bei SQL-Injection: Daten aus dem Browser werden
als vertrauenswuerdig behandelt. Der Sinn der Signatur ist gerade, dieses
Vertrauen zu pruefen, und genau das wird uebersprungen.

## Wie wird sie behoben?

In `fixed.py`:

```python
jwt.decode(token, SECRET, algorithms=["HS256"])
```

- Die Signatur wird geprueft (das ist der Normalfall von `jwt.decode`).
- `algorithms=["HS256"]` erlaubt **nur** HS256. Damit ist `none` ausgeschlossen.
- Eine geaenderte Payload hat keine gueltige Signatur mehr, `decode` wirft dann
  eine Ausnahme, und wir behandeln den Benutzer als nicht angemeldet.

Wichtig:

- **Immer die Algorithmen festlegen.** Verlaesst man sich auf den `alg` aus dem
  Header, kann der Angreifer ihn aussuchen (siehe Lab 03, Algorithm Confusion).
- **Nie eine reine "decode ohne Pruefung"-Funktion fuer Vertrauensentscheidungen
  benutzen.** Solche Funktionen gibt es nur zum Anschauen des Inhalts.
- Der geheime Schluessel muss lang, zufaellig und geheim sein (siehe das
  PortSwigger-Lab zu schwachen Schluesseln).

## Pruefen

```bash
python -m unittest -v
```

## Passend dazu bei PortSwigger

- [JWT attacks](https://portswigger.net/web-security/jwt)
- [Lab: JWT authentication bypass via unverified signature](https://portswigger.net/web-security/jwt/lab-jwt-authentication-bypass-via-unverified-signature) (Loesung A)
- [Lab: JWT authentication bypass via flawed signature verification](https://portswigger.net/web-security/jwt/lab-jwt-authentication-bypass-via-flawed-signature-verification) (Loesung B, alg: none)
