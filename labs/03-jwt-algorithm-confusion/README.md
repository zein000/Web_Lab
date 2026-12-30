# Lab 03: JWT Algorithm Confusion (RS256 zu HS256)

Dieselbe Konto-Seite wie in Lab 02, aber diesmal signiert der Server die Tokens
mit **RS256**. Nur `admin` darf in den Admin-Bereich.

| Datei | Inhalt |
|---|---|
| `vulnerable.py` | verwundbare Version, Port 5005 |
| `fixed.py` | behobene Version, Port 5006 |
| `common.py` | laedt die Schluessel und Testkonten |
| `private.pem` / `public.pem` | RSA-Schluesselpaar, **nur fuer dieses Lab** |
| `test_lab.py` | prueft den Angriff gegen beide Versionen |

## Starten

Richte zuerst die Umgebung ein (siehe [Haupt-README](../../README.md)). Oeffne
dann zwei Terminals in diesem Ordner, beide mit aktivierter Umgebung:

```bash
python vulnerable.py   # http://127.0.0.1:5005
python fixed.py        # http://127.0.0.1:5006
```

Mit `Strg+C` beendest du sie. Testkonto: `wiener` / `lab-wiener-passwort`.

## Symmetrisch gegen asymmetrisch

Es gibt zwei Arten, ein JWT zu signieren:

- **HS256 (symmetrisch):** EIN geheimer Schluessel signiert und prueft. Wer
  pruefen kann, kann auch signieren.
- **RS256 (asymmetrisch):** ein Schluesselpaar. Der **private** Schluessel
  signiert (nur der Server kennt ihn), der **oeffentliche** Schluessel prueft
  nur. Der oeffentliche Schluessel darf bekannt sein und steht hier unter
  [/jwks](http://127.0.0.1:5005/jwks).

Der Trick beim Angriff: Was passiert, wenn der Server den oeffentlichen
Schluessel, der eigentlich nur pruefen soll, als HS256-Geheimnis benutzt?

## Aufgabe

Versuche es zuerst selbst auf Port 5005: Komm in den Admin-Bereich, ohne den
privaten Schluessel oder das Passwort von `admin` zu haben.

<details><summary>Loesung: Algorithm Confusion</summary>

1. Hol dir den oeffentlichen Schluessel von `/jwks` (oder aus `public.pem`).
2. Baue ein Token mit Payload `{"username":"admin"}`, aber signiere es mit
   **HS256** und benutze dabei den oeffentlichen Schluessel als Geheimnis.
3. Setze es als Cookie `session` und rufe `/admin` auf.

In Burp Suite macht das der **JWT Editor** mit der Funktion "HMAC" und dem
eingelesenen oeffentlichen Schluessel. Von Hand (so wie `test_lab.py`) rechnet
man die HS256-Signatur selbst:

```python
import base64, hmac, hashlib, json
pub = open("public.pem", "rb").read()  # der oeffentliche Schluessel als Bytes
b64 = lambda d: base64.urlsafe_b64encode(d).rstrip(b"=").decode()
h = b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
p = b64(json.dumps({"username": "admin"}).encode())
sig = b64(hmac.new(pub, f"{h}.{p}".encode(), hashlib.sha256).digest())
token = f"{h}.{p}.{sig}"
```

Die verwundbare Version prueft mit demselben oeffentlichen Schluessel und
erlaubt HS256, also haelt sie dein Token fuer echt.

Warum von Hand? Moderne Bibliotheken wie PyJWT weigern sich inzwischen, einen
oeffentlichen Schluessel als HMAC-Geheimnis zu benutzen. `jwt.encode(...,
algorithm="HS256")` mit dem PEM wirft deshalb einen Fehler. Die Sperre greift
genau gegen diesen Angriff. Angreifer-Werkzeuge haben sie aber nicht, darum
zeigt das Lab den Angriff mit selbst berechneter Signatur.

</details>

## Warum existiert die Schwachstelle?

In `vulnerable.py` liest die Pruefung den Algorithmus aus dem Header und
richtet sich danach:

```python
alg = jwt.get_unverified_header(token)["alg"]
if alg == "RS256":
    ...   # mit dem oeffentlichen Schluessel pruefen
if alg == "HS256":
    ...   # HMAC mit dem oeffentlichen Schluessel als Geheimnis
```

Fuer beide Zweige dient derselbe Schluessel-Text: der oeffentliche Schluessel.

- Bei **RS256** ist das korrekt: oeffentlicher Schluessel = pruefen.
- Bei **HS256** wird derselbe oeffentliche Schluessel als geteiltes Geheimnis
  gelesen. Ein Geheimnis, das auf `/jwks` fuer alle sichtbar ist, ist aber
  keins mehr. Der Angreifer kennt es und kann damit selbst signieren.

Die Ursache ist, dass der Server dem Angreifer ueber den `alg`-Header die Wahl
des Verfahrens ueberlaesst und ein Verfahren zulaesst, das zu seinem Schluessel
nicht passt.

## Wie wird sie behoben?

In `fixed.py`:

```python
jwt.decode(token, PUBLIC_KEY, algorithms=["RS256"])
```

Es ist nur noch RS256 erlaubt. Ein mit HS256 signiertes Token wird abgelehnt,
weil der Algorithmus nicht in der Liste steht. Der oeffentliche Schluessel kann
damit nur pruefen, nicht mehr signieren.

Merksatz: **Lege immer genau die Algorithmen fest, die zu deinem Schlussel
passen, und mische nie symmetrische und asymmetrische Verfahren in einer
Pruefung.** Verlaesst man sich auf den `alg` aus dem Header, sucht ihn der
Angreifer aus.

## Pruefen

```bash
python -m unittest -v
```

## Passend dazu bei PortSwigger

- [Algorithm confusion attacks](https://portswigger.net/web-security/jwt/algorithm-confusion)
- [Lab: JWT authentication bypass via algorithm confusion](https://portswigger.net/web-security/jwt/algorithm-confusion/lab-jwt-authentication-bypass-via-algorithm-confusion)
- [Lab: JWT authentication bypass via algorithm confusion with no exposed key](https://portswigger.net/web-security/jwt/algorithm-confusion/lab-jwt-authentication-bypass-via-algorithm-confusion-with-no-exposed-key)
