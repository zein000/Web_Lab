"""BEHOBENE Version. Nur RS256 wird beim Pruefen erlaubt."""
import jwt
from flask import Flask, make_response, redirect, render_template, request

from common import COOKIE, PRIVATE_KEY, PUBLIC_KEY, USERS

app = Flask(__name__)
VERSION = "behoben"


def current_user():
    token = request.cookies.get(COOKIE)
    if not token:
        return None, None
    try:
        # FIX: Nur RS256 ist erlaubt. Ein HS256-Token (mit dem oeffentlichen
        # Schluessel signiert) wird abgelehnt, weil der erwartete Algorithmus
        # nicht passt. Der oeffentliche Schluessel kann so nur noch pruefen,
        # nicht signieren.
        claims = jwt.decode(token, PUBLIC_KEY, algorithms=["RS256"])
    except jwt.InvalidTokenError:
        return None, token
    return claims.get("username"), token


@app.get("/jwks")
def jwks():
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
    app.run(host="127.0.0.1", port=5006)
