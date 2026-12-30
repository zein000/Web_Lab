"""BEHOBENE Version. Gleiche Anwendung, aber die Signatur wird geprueft."""
import jwt
from flask import Flask, make_response, redirect, render_template, request

from common import COOKIE, SECRET, USERS

app = Flask(__name__)
VERSION = "behoben"


def current_user():
    """Liest den Benutzer aus dem Cookie und PRUEFT die Signatur."""
    token = request.cookies.get(COOKIE)
    if not token:
        return None, None
    try:
        # FIX: Die Signatur wird geprueft (Standard von jwt.decode).
        # algorithms=["HS256"] erlaubt NUR HS256. Damit ist alg: none
        # ausgeschlossen. Eine geaenderte Payload hat keine gueltige
        # Signatur mehr, decode wirft dann eine Ausnahme.
        claims = jwt.decode(token, SECRET, algorithms=["HS256"])
    except jwt.InvalidTokenError:
        # Ungueltiges oder manipuliertes Token: als "nicht angemeldet" behandeln.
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
    app.run(host="127.0.0.1", port=5004)
