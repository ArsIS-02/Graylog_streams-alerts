#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Панель управления исключениями детектов Graylog.

Вход по логину/паролю (PANEL_USER/PANEL_PASS в exclusions.env).
Исключения именованные: у каждого детекта может быть несколько наборов
факторов «поле:шаблон». Каждый набор не должен приводить к срабатыванию:
панель добавляет в запрос детекта суффикс «AND NOT (...)» через Graylog API
(идемпотентная замена и откат), событие таким факторам не рождается.
"""
import base64
import datetime
import functools
import json
import os
import re
import secrets
import urllib.parse
import urllib.request

from flask import (Flask, redirect, render_template_string, request, session,
                   url_for)

BASE = os.path.dirname(os.path.abspath(__file__))
ENV_FILE = os.path.join(BASE, "exclusions.env")
STORE_FILE = os.path.join(BASE, "knowledge", "exclusions.json")

app = Flask(__name__)


def load_env():
    cfg = {}
    with open(ENV_FILE) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                cfg[k.strip()] = v.strip()
    return cfg


CFG = load_env()
app.secret_key = CFG.get("PANEL_SECRET") or secrets.token_hex(32)


def login_required(view):
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("auth"):
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)
    return wrapped


def gl_request(method, path, body=None):
    auth = base64.b64encode(
        (CFG["GL_TOKEN"] + ":token").encode()).decode()
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        CFG["GL_URL"].rstrip("/") + path, data=data, method=method,
        headers={"Authorization": "Basic " + auth,
                 "X-Requested-By": "exclusions-panel",
                 "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        raw = resp.read().decode() or "{}"
    return json.loads(raw)


def load_store():
    if os.path.exists(STORE_FILE):
        with open(STORE_FILE) as f:
            return json.load(f)
    return {}


def save_store(store):
    tmp = STORE_FILE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(store, f, ensure_ascii=False, indent=2)
    os.replace(tmp, STORE_FILE)


FACTOR_RE = re.compile(r"^[A-Za-z0-9_.\-]+:.+$")


def parse_factors(text):
    """Текст из textarea (по одному фактору на строку) -> список dict."""
    factors = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        if not FACTOR_RE.match(line):
            raise ValueError(f"некорректный фактор: {line!r} (нужно поле:шаблон)")
        field, pattern = line.split(":", 1)
        pattern = pattern.strip().strip('"')
        if not pattern:
            raise ValueError(f"пустой шаблон в факторе: {line!r}")
        factors.append({"field": field.strip(), "pattern": pattern})
    return factors


def all_factors(entry):
    """Все факторы всех именованных исключений детекта."""
    return [f for exc in entry.get("exclusions", []) for f in exc["factors"]]


def build_suffix(factors):
    parts = []
    for f in factors:
        pattern = f["pattern"].replace("\\", "\\\\").replace('"', '\\"')
        parts.append(f'{f["field"]}:"{pattern}"')
    return " AND NOT (" + " OR ".join(parts) + ")"


def get_definition(def_id):
    return gl_request("GET", f"/api/events/definitions/{def_id}")


def put_query(definition, new_query):
    dto = {
        "id": definition["id"],
        "title": definition["title"],
        "description": definition.get("description") or "",
        "priority": definition.get("priority", 2),
        "config": definition["config"],
        "field_spec": definition.get("field_spec") or {},
        "key_spec": definition.get("key_spec") or [],
        "notification_settings": definition.get("notification_settings") or {},
        "notifications": definition.get("notifications") or [],
        "storage": definition.get("storage") or [],
        "alert": definition.get("alert", False),
    }
    dto["config"]["query"] = new_query
    gl_request("PUT", f"/api/events/definitions/{definition['id']}", dto)


def migrate(entry):
    """Старый формат (factors на верхнем уровне) -> именованные наборы."""
    if "factors" in entry and "exclusions" not in entry:
        entry["exclusions"] = [
            {"name": "(перенесено)", "factors": entry.pop("factors")}]
    return entry


PAGE = """<!doctype html>
<html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Исключения детектов — SOC</title>
<style>
body{margin:0;background:#11111b;color:#cdd6f4;font-family:Arial,Helvetica,sans-serif}
.wrap{max-width:1100px;margin:0 auto;padding:20px}
h1{font-size:20px;margin:0 0 4px}
.sub{color:#a6adc8;font-size:13px;margin:0 0 18px}
.msg{background:#313244;border-radius:8px;padding:10px 14px;margin:0 0 16px;font-size:14px}
.msg.err{border:1px solid #f38ba8;color:#f38ba8}
.det{background:#1e1e2e;border-radius:8px;margin:0 0 14px;overflow:hidden}
.det-head{background:#313244;padding:10px 16px;font-weight:bold;font-size:14px}
.det-body{padding:14px 16px}
pre{background:#181825;border-radius:6px;padding:10px 12px;font-size:12px;white-space:pre-wrap;word-break:break-all;color:#f9e2af}
pre .exc{color:#a6e3a1}
textarea,input[type=text],input[type=password]{width:100%;box-sizing:border-box;background:#181825;color:#cdd6f4;border:1px solid #45475a;border-radius:6px;padding:8px 10px;font-family:Menlo,Consolas,monospace;font-size:12px}
textarea{height:64px}
button{background:#89b4fa;color:#11111b;border:0;border-radius:6px;padding:8px 16px;font-weight:bold;font-size:13px;cursor:pointer}
button.del{background:#45475a;color:#f38ba8}
button.clear{background:#45475a;color:#cdd6f4}
button:hover{filter:brightness(1.1)}
.row{margin-top:10px;display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.hint{color:#6c7086;font-size:11px}
input[type=search]{width:320px;font-size:14px}
.exc-item{background:#181825;border-left:3px solid #a6e3a1;border-radius:6px;padding:8px 12px;margin:8px 0;font-size:13px}
.exc-item b{color:#a6e3a1}
.login{max-width:380px;margin:10vh auto;background:#1e1e2e;border-radius:10px;padding:28px}
.login h1{margin:0 0 18px;font-size:18px}
.login label{display:block;margin:12px 0 4px;font-size:13px;color:#a6adc8}
.login button{width:100%;margin-top:18px;padding:10px}
.logout{color:#6c7086;font-size:12px;float:right}
code{color:#f9e2af}
</style></head><body>
{% if session.get("auth") %}<div class="wrap">
<a class="logout" href="/logout">выйти</a>
<h1>🛡️ Исключения детектов Graylog</h1>
<p class="sub">Именованные наборы факторов, которые не должны приводить к срабатыванию. Формат фактора: <code>поле:шаблон</code>, по одному на строку (напр. <code>proctitle:"smk-t*"</code>). В запрос детекта добавляется суффикс <span style="color:#a6e3a1">AND NOT (...)</span> — событие с такими факторами не рождается.</p>
<form method="get"><input type="search" name="q" value="{{ q }}" placeholder="фильтр по названию…"> <button type="submit">Найти</button> <span class="hint">детектов: {{ total }}</span></form>
<p></p>
{% if ok %}<div class="msg">✅ {{ ok }}</div>{% endif %}
{% if err %}<div class="msg err">❌ {{ err }}</div>{% endif %}
{% for d in defs %}
<div class="det">
  <div class="det-head">{{ d.title }} <span class="hint">{{ d.state }}</span></div>
  <div class="det-body">
    <pre>{{ d.query_base }}<span class="exc">{{ d.query_exc }}</span></pre>
    {% for exc in d.exclusions %}
    <div class="exc-item"><b>{{ exc.name }}</b> · {{ exc.factors|length }} фактор(ов)
      <form method="post" action="/exclusions/{{ d.id }}/delete" style="display:inline;float:right">
        <input type="hidden" name="name" value="{{ exc.name }}">
        <button type="submit" class="del" onclick="return confirm('Удалить исключение «{{ exc.name }}»?')">удалить</button>
      </form>
      <div class="hint">{% for f in exc.factors %}{{ f.field }}:{{ f.pattern }}{% if not loop.last %} · {% endif %}{% endfor %}</div>
    </div>
    {% endfor %}
    <form method="post" action="/exclusions/{{ d.id }}">
      <input type="text" name="name" placeholder="Название исключения (напр. «smoke-тесты Jenkins»)" style="margin-bottom:6px">
      <textarea name="factors" placeholder="поле:шаблон — по одному на строку"></textarea>
      <div class="row">
        <button type="submit">Добавить исключение</button>
        {% if d.has_exc %}<button type="submit" class="clear" name="clear_all" value="1" onclick="return confirm('Убрать ВСЕ исключения детекта?')">Убрать все</button>{% endif %}
        <span class="hint">{% if d.updated %}обновлено: {{ d.updated }}{% endif %}</span>
      </div>
    </form>
  </div>
</div>
{% endfor %}
</div>
{% else %}
<div class="login">
<h1>🛡️ Исключения детектов</h1>
<form method="post" action="/login">
  {% if err %}<div class="msg err">❌ {{ err }}</div>{% endif %}
  <input type="hidden" name="next" value="{{ next }}">
  <label>Логин</label><input type="text" name="user" autofocus>
  <label>Пароль</label><input type="password" name="pass">
  <button type="submit">Войти</button>
</form>
</div>
{% endif %}
</body></html>"""


def fetch_definitions():
    items = []
    page = 1
    while page <= 10:
        batch = gl_request(
            "GET", f"/api/events/definitions?per_page=200&page={page}")
        part = batch.get("event_definitions") or []
        items.extend(part)
        if len(items) >= (batch.get("total") or 0) or not part:
            break
        page += 1
    return items


def apply_to_definition(def_id, entry):
    """Переписать суффикс исключений в запросе детекта по записи store."""
    definition = get_definition(def_id)
    query = (definition.get("config") or {}).get("query") or ""
    old_suffix = (load_store().get(def_id) or {}).get("applied_suffix") or ""
    if old_suffix and query.endswith(old_suffix):
        query = query[:-len(old_suffix)]
    factors = all_factors(entry)
    if factors:
        new_suffix = build_suffix(factors)
        put_query(definition, query + new_suffix)
        entry["applied_suffix"] = new_suffix
    else:
        put_query(definition, query)
        entry["applied_suffix"] = ""
    entry["updated"] = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    return entry


@app.route("/")
@login_required
def index():
    q = (request.args.get("q") or "").strip().lower()
    store = load_store()
    items = fetch_definitions()
    rows = []
    for e in items:
        title = e.get("title") or ""
        if q and q not in title.lower():
            continue
        cfg = e.get("config") or {}
        query = cfg.get("query") or ""
        st = migrate(store.get(e["id"]) or {})
        suffix = st.get("applied_suffix") or ""
        base, exc = (query[:-len(suffix)], suffix) if suffix and query.endswith(suffix) else (query, "")
        rows.append({
            "id": e["id"], "title": title, "state": e.get("state") or "",
            "query_base": base, "query_exc": exc,
            "exclusions": st.get("exclusions", []),
            "has_exc": bool(st.get("exclusions")),
            "updated": st.get("updated") or "",
        })
    return render_template_string(
        PAGE, defs=rows, q=request.args.get("q") or "", total=len(items),
        ok=request.args.get("ok") or "", err=request.args.get("err") or "",
        next=request.args.get("next") or "/")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        user = request.form.get("user", "")
        pw = request.form.get("pass", "")
        if secrets.compare_digest(user, CFG.get("PANEL_USER", "")) and \
           secrets.compare_digest(pw, CFG.get("PANEL_PASS", "")):
            session["auth"] = True
            nxt = request.form.get("next") or "/"
            if not nxt.startswith("/"):
                nxt = "/"
            return redirect(nxt)
        return render_template_string(
            PAGE, err="Неверный логин или пароль", defs=[], q="", total=0,
            ok="", next=request.form.get("next") or "/"), 401
    if session.get("auth"):
        return redirect("/")
    return render_template_string(
        PAGE, err="", defs=[], q="", total=0, ok="",
        next=request.args.get("next") or "/")


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/login")


def _redirect_err(msg):
    return redirect("/?err=" + urllib.parse.quote(str(msg)))


@app.route("/exclusions/<def_id>", methods=["POST"])
@login_required
def add(def_id):
    store = load_store()
    try:
        if request.form.get("clear_all"):
            store[def_id] = apply_to_definition(def_id, {"exclusions": []})
            save_store(store)
            return redirect("/?ok=" + urllib.parse.quote("Все исключения убраны"))
        name = (request.form.get("name") or "").strip() or "(без названия)"
        factors = parse_factors(request.form.get("factors"))
        entry = migrate(store.get(def_id) or {"exclusions": []})
        if any(x["name"] == name for x in entry["exclusions"]):
            raise ValueError(f"исключение «{name}» уже существует у этого детекта")
        entry["exclusions"].append({"name": name, "factors": factors})
        store[def_id] = apply_to_definition(def_id, entry)
        save_store(store)
        return redirect("/?ok=" + urllib.parse.quote(
            f"«{name}» добавлено ({len(factors)} факторов)"))
    except Exception as e:
        return _redirect_err(e)


@app.route("/exclusions/<def_id>/delete", methods=["POST"])
@login_required
def delete(def_id):
    store = load_store()
    try:
        name = request.form.get("name", "")
        entry = migrate(store.get(def_id) or {"exclusions": []})
        entry["exclusions"] = [x for x in entry["exclusions"] if x["name"] != name]
        store[def_id] = apply_to_definition(def_id, entry)
        save_store(store)
        return redirect("/?ok=" + urllib.parse.quote(f"«{name}» удалено"))
    except Exception as e:
        return _redirect_err(e)


@app.route("/healthz")
def healthz():
    return "ok"


if __name__ == "__main__":
    app.run(host=os.environ.get("HOST", "127.0.0.1"),
            port=int(os.environ.get("PORT", 8791)))
