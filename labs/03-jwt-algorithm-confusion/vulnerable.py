"""VERWUNDBARE Version. Nur zum Lernen, nur auf localhost starten.

Schwachstelle (Algorithm Confusion): Der Server liest den Algorithmus aus dem
Header des Tokens und prueft dann je nach Angabe mit RS256 ODER HS256 - immer
mit demselben oeffentlichen Schluessel. Weil der oeffentliche Schluessel
bekannt ist (/jwks), kann ein Angreifer damit ein HS256-Token selbst signieren.

Hinweis: Moderne Bibliotheken wie PyJWT weigern sich, einen oeffentlichen
Schluessel als HMAC-Geheimnis zu benutzen. Diese naive Eigenbau-Pruefung
bildet deshalb den klassischen Fehler aelterer oder selbst gebauter Loesungen
nach, damit die Schwachstelle ueberhaupt sichtbar wird.
"""
import base64
import hashlib
import hmac

import jwt
from flask import Flask, make_response, redirect, render_template, request

from common import COOKIE, PRIVATE_KEY, PUBLIC_KEY, USERS

app = Flask(__name__)
VERSION = "verwundbar"


def verify_naiv(token):
    """Prueft das Token je nach alg-Angabe im Header. Gibt die Claims zurueck
    oder wirft jwt.InvalidTokenError."""
    # SCHWACHSTELLE: Der Algorithmus kommt aus dem Header, den der Angreifer
    # kontrolliert. Wir richten uns danach, statt ihn festzulegen.
    header = jwt.get_unverified_header(token)
    alg = header.get("alg")
    if alg == "RS256":
        return jwt.decode(token, PUBLIC_KEY, algorithms=["RS256"])
    if alg == "HS256":
        # SCHWACHSTELLE: Hier wird der oeffentliche Schluessel als HMAC-Geheimnis
        # benutzt. Der ist aber nicht geheim, also kann ihn jeder nachrechnen.
        signing_input, _, sig = token.rpartition(".")
        expected = hmac.new(
            PUBLIC_KEY.encode(), signing_input.encode(), hashlib.sha256
        ).digest()
        got = base64.urlsafe_b64decode(sig + "=" * (-len(sig) % 4))
        if not hmac.compare_digest(expected, got):
            raise jwt.InvalidSignatureError("Signatur passt nicht.")
        return jwt.decode(token, options={"verify_signature": False})
    raise jwt.InvalidAlgorithmError(f"Unbekannter Algorithmus: {alg}")


def current_user():
    token = request.cookies.get(COOKIE)
    if not token:
        return None, None
    try:
        claims = verify_naiv(token)
    except jwt.InvalidTokenError:
        return None, token
    return claims.get("username"), token


@app.get("/jwks")
def jwks():
    # Der oeffentliche Schluessel ist kein Geheimnis und wird veroeffentlicht.
    return PUBLIC_KEY, 200, {"Content-Type": "text/plain; charset=utf-8"}


@app.get("/")
def home():
    user, token = current_user()
    return render_template("home.html", version=VERSION, user=user, token=token)


@app.post("/login")
def login():
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    if USERS.get(username) != password:
        user, token = current_user()
        return render_template(
            "home.html", version=VERSION, user=user, token=token,
            error="Benutzername oder Passwort falsch.",
        )
    token = jwt.encode({"username": username}, PRIVATE_KEY, algorithm="RS256")
    response = make_response(redirect("/"))
    response.set_cookie(COOKIE, token, httponly=True, samesite="Lax")
    return response


@app.post("/logout")
def logout():
    response = make_response(redirect("/"))
    response.delete_cookie(COOKIE)
    return response


@app.get("/admin")
def admin():
    user, token = current_user()
    if user != "admin":
        return render_template(
            "admin.html", version=VERSION, user=user, token=token, allowed=False
        ), 403
    return render_template(
        "admin.html", version=VERSION, user=user, token=token, allowed=True
    )


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5005)
