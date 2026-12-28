import os
from pathlib import Path
import secrets

from flask import Flask, abort, render_template, request, session
import requests

from lab_policy import BLOGS, CATALOG, fetch_demo, valid_token

app = Flask(__name__)
app.config.update(SECRET_KEY=secrets.token_bytes(32), SESSION_COOKIE_HTTPONLY=True,
                  SESSION_COOKIE_SAMESITE="Lax", SESSION_COOKIE_NAME="rgr14_lab")


@app.before_request
def protect_forms():
    if request.method == "POST":
        origin = request.headers.get("Origin")
        if origin is not None and origin.rstrip("/") != request.host_url.rstrip("/"):
            abort(403)
        if not valid_token(session.get("csrf"), request.form.get("csrf_token")):
            abort(403)


@app.context_processor
def form_context():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return {"csrf_token": session["csrf"]}


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/lab1", methods=["GET", "POST"])
def lab1():
    content = "Read Blog About SSRF"
    if request.method == "POST":
        filename = BLOGS.get(request.form.get("blog"))
        if not filename:
            abort(400)
        content = (Path(app.root_path) / "blogs" / filename).read_text(encoding="utf-8")
    return render_template("lab1.html", blog=content)


@app.route("/lab2", methods=["GET", "POST"])
def lab2():
    if request.method == "GET":
        return render_template("lab2.html")
    choice = request.form.get("resource")
    if choice not in CATALOG or "url" in request.form:
        abort(400)
    try:
        with requests.Session() as client:
            content = fetch_demo(choice, client)
    except (requests.RequestException, ValueError):
        return render_template("lab2.html", error="Resource unavailable"), 502
    return render_template("lab2.html", response=content)


@app.route("/internal")
def internal():
    key = os.environ.get("LAB_INTERNAL_KEY")
    if not key or len(key) < 32 or not key.isascii() or not valid_token(
            key, request.headers.get("X-Lab-Key")):
        abort(403)
    return {"status": "authorized"}, 200, {"Cache-Control": "no-store"}


@app.route("/health")
def health_check():
    return "OK", 200


if __name__ == "__main__":
    host = os.environ.get("FLASK_BIND_HOST", "127.0.0.1")
    port = int(os.environ.get("FLASK_PORT", "5000"))
    app.run(host=host, port=port)
