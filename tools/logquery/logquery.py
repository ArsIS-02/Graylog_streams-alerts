#!/usr/bin/env python3
"""LogQuery — конструктор поисковых запросов Graylog (блоки → Lucene).

Входит в связку сервисов лаборатории с общим входом lab_sso
(exclusions, rule-tester, graylog-backup, sigmaconverter, logquery).

Запуск: python3 logquery.py  (переменные в logquery.env)
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from flask import (Flask, jsonify, redirect, render_template_string,
                   request, Response, session)

BASE_DIR = Path(__file__).resolve().parent


def load_env():
    cfg = {}
    path = os.environ.get("LOGQUERY_ENV") or BASE_DIR / "logquery.env"
    if os.path.exists(path):
        for line in open(path, encoding="utf-8"):
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                cfg[k.strip()] = v.strip().strip('"').strip("'")
    return cfg


CFG = load_env()
app = Flask(__name__, static_folder="static", static_url_path="/static")
app.secret_key = CFG.get("PANEL_SECRET") or secrets.token_hex(32)

GRAYLOG_URL = (CFG.get("GRAYLOG_URL") or os.environ.get("GRAYLOG_URL")
               or "http://127.0.0.1:9000").rstrip("/")
GRAYLOG_TOKEN = CFG.get("GRAYLOG_TOKEN") or os.environ.get("GRAYLOG_TOKEN", "")
ADMIN_USER = CFG.get("ADMIN_USER") or "admin"
ADMIN_PASSWORD = CFG.get("ADMIN_PASSWORD") or os.environ.get("ADMIN_PASSWORD", "")
MAX_LIMIT = int(CFG.get("MAX_LIMIT", "1000"))

# ----------------------------------------------------------------- SSO lab
LAB_SSO_SECRET = CFG.get("LAB_SSO_SECRET") or os.environ.get("LAB_SSO_SECRET", "")
LAB_SSO_TTL = 12 * 3600
LAB_SSO_DOMAIN = ".apps.monitoring.test"


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _b64ud(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def sso_issue(user: str) -> str:
    body = _b64u(json.dumps({"u": user, "exp": int(time.time()) + LAB_SSO_TTL},
                            separators=(",", ":")).encode())
    sig = _b64u(hmac.new(LAB_SSO_SECRET.encode(), body.encode(), hashlib.sha256).digest())
    return f"{body}.{sig}"


def sso_verify(token):
    if not LAB_SSO_SECRET or not token:
        return None
    try:
        body, sig = token.split(".", 1)
    except (ValueError, AttributeError):
        return None
    expected = _b64u(hmac.new(LAB_SSO_SECRET.encode(), body.encode(), hashlib.sha256).digest())
    if not hmac.compare_digest(sig, expected):
        return None
    try:
        payload = json.loads(_b64ud(body))
        if int(payload.get("exp", 0)) < time.time():
            return None
        user = payload.get("u")
        return str(user) if user else None
    except (ValueError, TypeError):
        return None


@app.before_request
def sso_gate():
    if not session.get("auth"):
        user = sso_verify(request.cookies.get("lab_sso"))
        if user:
            session["auth"] = True
            session["user"] = user


def auth_required():
    return not session.get("auth")


# ----------------------------------------------------------------- Graylog
def gl_headers():
    # token API (base64(token:token)) или логин:пароль для отладки
    cred = (GRAYLOG_TOKEN if ":" in GRAYLOG_TOKEN
            else f"{GRAYLOG_TOKEN}:token")
    raw = base64.b64encode(cred.encode()).decode()
    return {"Authorization": "Basic " + raw, "Accept": "application/json"}


def gl_get(path, params=None):
    url = GRAYLOG_URL + path
    if params:
        url += "?" + urllib.parse.urlencode(params)
    req = urllib.request.Request(url, headers=gl_headers())
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.load(r), None
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", "replace")[:800]
        try:
            msg = json.loads(body).get("message", body)
        except Exception:
            msg = body
        return None, {"status": e.code, "message": msg}
    except Exception as e:
        return None, {"status": 502, "message": str(e)}


# ----------------------------------------------------------------- routes
LOGIN_HTML = """<!DOCTYPE html><html lang="ru"><head><meta charset="utf-8">
<title>Вход — LogQuery</title><style>
body{background:#0b1220;color:#dbe4f5;font:14px/1.5 -apple-system,"Segoe UI",sans-serif;
display:flex;align-items:center;justify-content:center;height:100vh;margin:0}
.card{background:#101a2e;border:1px solid #233454;border-radius:14px;padding:32px 36px;width:330px}
h1{font-size:17px;margin:0 0 4px}.mark{color:#2f7cf6}p{color:#8496b8;font-size:12px;margin:0 0 20px}
input{width:100%;box-sizing:border-box;background:#16233c;border:1px solid #233454;color:#dbe4f5;
border-radius:8px;padding:10px 12px;margin-bottom:12px;font-size:13px;outline:none}
input:focus{border-color:#2f7cf6}
button{width:100%;background:#2f7cf6;border:0;color:#fff;border-radius:8px;padding:11px;
font-size:14px;font-weight:600;cursor:pointer}
.err{background:rgba(229,83,75,.12);color:#ff8a80;border-radius:8px;padding:9px 12px;
font-size:12px;margin-bottom:12px}</style></head><body>
<form class="card" method="post"><h1><span class="mark">⌕</span> LogQuery</h1>
<p>Конструктор поисковых запросов Graylog · monitoring.test</p>
{% if err %}<div class="err">{{ err }}</div>{% endif %}
<input name="login" placeholder="Логин" autocomplete="username" required>
<input name="password" type="password" placeholder="Пароль" autocomplete="current-password" required>
<button>Войти</button></form></body></html>"""


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        ok_user = request.form.get("login", "") == ADMIN_USER
        ok_pass = ADMIN_PASSWORD and hmac.compare_digest(
            request.form.get("password", ""), ADMIN_PASSWORD)
        if ok_user and ok_pass:
            session["auth"] = True
            session["user"] = ADMIN_USER
            resp = redirect("/")
            resp.set_cookie("lab_sso", sso_issue(ADMIN_USER), domain=LAB_SSO_DOMAIN,
                            max_age=LAB_SSO_TTL, httponly=True, secure=True, samesite="Lax")
            return resp
        return render_template_string(LOGIN_HTML, err="Неверный логин или пароль"), 401
    return render_template_string(LOGIN_HTML, err=None)


@app.route("/logout")
def logout():
    session.clear()
    resp = redirect("/login")
    resp.delete_cookie("lab_sso", domain=LAB_SSO_DOMAIN, path="/")
    return resp


@app.route("/")
def index():
    if auth_required():
        return redirect("/login")
    return app.send_static_file("index.html")


@app.route("/api/whoami")
def whoami():
    if auth_required():
        return jsonify({"auth": False}), 401
    return jsonify({"auth": True, "user": session.get("user", "admin"),
                    "graylog": GRAYLOG_URL})


@app.route("/api/streams")
def api_streams():
    if auth_required():
        return jsonify({"auth": False}), 401
    data, err = gl_get("/api/streams")
    if err:
        return jsonify(err), err["status"]
    streams = [{"id": s["id"], "title": s["title"]}
               for s in data.get("streams", []) if not s.get("disabled")]
    streams.sort(key=lambda s: s["title"])
    return jsonify({"streams": streams})


DEFAULT_FIELDS = ["timestamp", "source", "host", "severity", "message", "user",
                  "process_name", "win_event_id", "audit_type", "src_ip",
                  "dest_ip", "log_type", "stream", "action"]


@app.route("/api/fields")
def api_fields():
    if auth_required():
        return jsonify({"auth": False}), 401
    data, err = gl_get("/api/views/fields")
    if err:
        return jsonify({"fields": DEFAULT_FIELDS, "numeric": [], "warning": err["message"]})
    names = sorted({f["name"] for f in data if f.get("name")})
    numeric = sorted({f["name"] for f in data
                      if (f.get("type") or {}).get("type") in ("long", "double", "int")})
    present = set(names)
    for f in DEFAULT_FIELDS:  # гарантируем базовый набор
        if f not in present:
            names.append(f)
    ordered = list(DEFAULT_FIELDS) + [f for f in names if f not in set(DEFAULT_FIELDS)]
    return jsonify({"fields": ordered, "numeric": numeric})


@app.route("/api/search", methods=["POST"])
def api_search():
    if auth_required():
        return jsonify({"auth": False}), 401
    body = request.get_json(force=True) or {}
    q = (body.get("q") or "*").strip() or "*"
    stream_ids = body.get("streams") or []
    limit = min(int(body.get("limit") or 100), MAX_LIMIT)
    if body.get("from") and body.get("to"):
        return jsonify({"status": 400,
                        "message": "Произвольный интервал пока не поддержан, используйте окно в минутах"}), 400
    minutes = max(1, min(int(body.get("minutes") or 60), 60 * 24 * 30))

    parts = [q]
    for sid in stream_ids:
        parts.append(f"streams:{sid}")
    query = " AND ".join(f"({p})" for p in parts)

    data, err = gl_get("/api/search/universal/relative", {
        "query": query, "range": minutes * 60, "limit": limit,
    })
    if err:
        return jsonify(err), err["status"] if err["status"] in (400, 408) else 502

    messages = []
    for m in data.get("messages", []):
        msg = m.get("message", {})
        messages.append({"timestamp": msg.get("timestamp", ""),
                         "fields": msg})
    return jsonify({"total": data.get("total_results", len(messages)),
                    "took_ms": data.get("time", 0),
                    "from": data.get("from"), "to": data.get("to"),
                    "used_indices": data.get("used_indices", []),
                    "query": query, "messages": messages})


if __name__ == "__main__":
    port = int(os.environ.get("PORT", CFG.get("PORT", "8080")))
    app.run(host="0.0.0.0", port=port)
