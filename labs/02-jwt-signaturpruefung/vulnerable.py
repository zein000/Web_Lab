"""VERWUNDBARE Version. Nur zum Lernen, nur auf localhost starten.

Schwachstelle: Der Server liest den Inhalt des JWT, prueft aber die Signatur
nicht. Damit kann jeder die Payload im Cookie aendern und sich als admin
ausgeben.
"""
import jwt
from flask import Flask, make_response, redirect, render_template, request

from common import COOKIE, SECRET, USERS

app = Flask(__name__)
VERSION = "verwundbar"


def current_user():
    """Liest den Benutzer aus dem Cookie, OHNE die Signatur zu pruefen."""
    token = request.cookies.get(COOKIE)
    if not token:
        return None, None
    try:
        # SCHWACHSTELLE 1: verify_signature=False schaltet die Pruefung ab.
        # Der Server glaubt der Payload einfach, egal wie die Signatur lautet.
        # SCHWACHSTELLE 2: algorithms=["HS256", "none"] erlaubt zusaetzlich
        # Tokens ganz ohne Signatur (alg: none).
        claims = jwt.decode(
            token,
            SECRET,
            algorithms=["HS256", "none"],
            options={"verify_signature": False},
        )
    except jwt.InvalidTokenError:
        return None, token
    return claims.get("username"), token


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
    # Der Server stellt ein korrekt signiertes Token aus. Das ist richtig.
    # Der Fehler steckt erst im Pruefen oben.
    token = jwt.encode({"username": username}, SECRET, algorithm="HS256")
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
    # 127.0.0.1: nur dieser Rechner kommt an das Lab heran.
    app.run(host="127.0.0.1", port=5003)
