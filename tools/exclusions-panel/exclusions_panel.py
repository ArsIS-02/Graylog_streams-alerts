#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Панель управления исключениями детектов Graylog (v3, конструктор критериев).

Вход по логину/паролю (PANEL_USER/PANEL_PASS в exclusions.env).
Исключения именованные: у каждого детекта может быть несколько наборов
критериев. Каждый критерий — поле + оператор + паттерн; набор критериев
объединяется И («все») или ИЛИ («любой»). Панель добавляет в запрос детекта
суффикс «AND NOT (...)» через Graylog API (идемпотентная замена и откат),
событие с такими факторами не рождается.

v2: master-detail (список детектов слева, детальный вид справа), фильтры,
кнопка «Проверить в Graylog» (было X → станет Y за сутки).

v3: конструктор критериев — выбор источника (стрим детекта), поля
(подгружаются из реальных сообщений стрима), оператора (равно/содержит/
начинается с/заканчивается на/не содержит/regex) и паттерна; кнопка «+»
добавляет строки; замок 🔒 фиксирует строку от изменений; блок «сырое
событие» разбирает JSON события и предлагает готовые критерии.

Хранение (knowledge/exclusions.json):
{def_id: {"exclusions": [{"name", "match": "all"|"any",
  "criteria": [{"field", "op", "pattern", "locked"}]}],
  "applied_suffix": str, "updated": str}}
Старые записи мигрируются: factors -> criteria с op="eq", match="any".
"""
import base64
import datetime
import functools
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import ssl
import time
import urllib.parse
import urllib.request

from flask import (Flask, jsonify, redirect, render_template_string, request,
                   session, url_for)

BASE = os.path.dirname(os.path.abspath(__file__))
ENV_FILE = os.path.join(BASE, "exclusions.env")
STORE_FILE = os.path.join(BASE, "knowledge", "exclusions.json")
# CA лаборатории: если бандл лежит рядом с env — доверяем ему (dev-запуск
# вне контейнера; в контейнере корень CA и так в системном хранилище).
CA_FILE = os.path.join(BASE, "lab-ca-bundle.crt")
SSL_CTX = ssl.create_default_context(cafile=CA_FILE) if os.path.exists(CA_FILE) else None

# Горизонт проверки «было → станет» (сутки).
CHECK_RANGE_SECONDS = int(os.environ.get("CHECK_RANGE_SECONDS", "86400"))
DEFAULT_STREAM_ID = "000000000000000000000001"  # All messages

OPS = {
    "eq": "равно (фраза)",
    "contains": "содержит",
    "startswith": "начинается с",
    "endswith": "заканчивается на",
    "not_contains": "не содержит",
    "regex": "regex",
}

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

# ------------------------------------------------------------------ SSO (общий вход лаборатории)
# Cookie lab_sso выдаётся любым дружественным сервисом после локального входа
# и принимается всеми: exclusions, rule-tester, graylog-backup, sigmaconverter.
# Формат: base64url(json{"u","exp"}).base64url(HMAC-SHA256(LAB_SSO_SECRET, body)).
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
    """Имя пользователя из валидной lab_sso или None."""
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
    except (ValueError, TypeError):
        return None
    try:
        if int(payload.get("exp", 0)) < time.time():
            return None
    except (TypeError, ValueError):
        return None
    user = payload.get("u")
    return str(user) if user else None


def _sso_set_cookie(resp, user):
    resp.set_cookie(
        "lab_sso", sso_issue(user), domain=LAB_SSO_DOMAIN, max_age=LAB_SSO_TTL,
        httponly=True, secure=True, samesite="Lax")
    return resp


@app.before_request
def sso_gate():
    if not session.get("auth"):
        user = sso_verify(request.cookies.get("lab_sso"))
        if user:
            session["auth"] = True


def login_required(view):
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("auth"):
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)
    return wrapped


def gl_request(method, path, body=None, timeout=30):
    auth = base64.b64encode(
        (CFG["GL_TOKEN"] + ":token").encode()).decode()
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        CFG["GL_URL"].rstrip("/") + path, data=data, method=method,
        headers={"Authorization": "Basic " + auth,
                 "X-Requested-By": "exclusions-panel",
                 "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout, context=SSL_CTX) as resp:
        raw = resp.read().decode() or "{}"
    return json.loads(raw)


def gl_search(query, range_seconds, limit=1, stream_id=None, timeout=60):
    """Views Search API (sync): словарь результатов search_types."""
    q = {"query": {"type": "elasticsearch", "query_string": query},
         "timerange": {"type": "relative", "range": int(range_seconds)},
         "search_types": [{"type": "messages", "limit": int(limit), "id": "st1"}]}
    if stream_id:
        q["filter"] = {"type": "stream", "id": stream_id}
    body = {"queries": [q]}
    data = json.dumps(body).encode()
    auth = base64.b64encode(
        (CFG["GL_TOKEN"] + ":token").encode()).decode()
    req = urllib.request.Request(
        CFG["GL_URL"].rstrip("/") + "/api/views/search/sync",
        data=data, method="POST",
        headers={"Authorization": "Basic " + auth,
                 "X-Requested-By": "exclusions-panel",
                 "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout, context=SSL_CTX) as resp:
        d = json.loads(resp.read().decode() or "{}")
    return d


def gl_count(query, range_seconds=CHECK_RANGE_SECONDS, timeout=60):
    d = gl_search(query, range_seconds, limit=1, timeout=timeout)
    return sum(int(st.get("total_results") or 0)
               for qr in (d.get("results") or {}).values()
               for st in (qr.get("search_types") or {}).values())


# --- кэш метаданных (потокобезопасность не нужна: Flask dev/wsgi процесс один) ---
_STREAMS_CACHE = {}
_FIELDS_CACHE = {}


def all_streams():
    """Все стримы лаборатории (кэш 1 ч): [{id, title}]."""
    now = time.time()
    hit = _STREAMS_CACHE.get("*all*")
    if hit and now - hit[0] < 3600:
        return hit[1]
    d = gl_request("GET", "/api/streams?per_page=100")
    streams = [{"id": s["id"], "name": s.get("title") or s["id"]}
               for s in d.get("streams") or []]
    _STREAMS_CACHE["*all*"] = (now, streams)
    return streams


SKIP_FIELD_PREFIXES = ("gl2_", "_")
SKIP_FIELDS = {"id", "index", "timestamp", "streams", "decorations"}


def fields_for(stream_id):
    """Поля стрима: union ключей последних сообщений (кэш 1 ч)."""
    now = time.time()
    hit = _FIELDS_CACHE.get(stream_id)
    if hit and now - hit[0] < 3600:
        return hit[1]
    fields = set()
    try:
        d = gl_search("*", 86400, limit=5, stream_id=stream_id)
        for qr in (d.get("results") or {}).values():
            for st in (qr.get("search_types") or {}).values():
                for m in st.get("messages") or []:
                    msg = (m.get("message") or {})
                    if isinstance(msg, dict):
                        fields.update(msg.keys())
    except Exception:
        pass
    clean = sorted(f for f in fields
                   if f not in SKIP_FIELDS
                   and not any(f.startswith(p) for p in SKIP_FIELD_PREFIXES))
    _FIELDS_CACHE[stream_id] = (now, clean)
    return clean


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


FIELD_RE = re.compile(r"^[A-Za-z0-9_.\-]+$")
RE_META = re.compile(r"([.^$*+?(){}\[\]\\|])")


def esc_phrase(p):
    return p.replace("\\", "\\\\").replace('"', '\\"')


def esc_re(p):
    """Экранирование литерала для Lucene-регулярки."""
    return RE_META.sub(r"\\\1", p)


def validate_criterion(c):
    if not isinstance(c, dict):
        raise ValueError("критерий должен быть объектом")
    field = str(c.get("field") or "").strip()
    op = str(c.get("op") or "eq").strip()
    pattern = str(c.get("pattern") or "").strip()
    if not FIELD_RE.match(field):
        raise ValueError(f"некорректное поле: {field!r}")
    if op not in OPS:
        raise ValueError(f"неизвестный оператор: {op!r}")
    if not pattern:
        raise ValueError(f"пустой паттерн у поля {field!r}")
    return {"field": field, "op": op, "pattern": pattern,
            "locked": bool(c.get("locked"))}


def parse_criteria(text):
    """JSON-строка из формы -> список проверенных критериев."""
    try:
        raw = json.loads(text or "[]")
    except json.JSONDecodeError as e:
        raise ValueError(f"некорректный JSON критериев: {e}")
    if not isinstance(raw, list):
        raise ValueError("критерии должны быть списком")
    criteria = [validate_criterion(c) for c in raw]
    if not criteria:
        raise ValueError("не указано ни одного критерия")
    return criteria


def criterion_query(c):
    op = c.get("op") or "eq"
    f, p = c["field"], c["pattern"]
    if op == "eq":
        return f'{f}:"{esc_phrase(p)}"'
    if op == "contains":
        return f"{f}:/.*{esc_re(p)}.*/"
    if op == "startswith":
        return f"{f}:/{esc_re(p)}/"
    if op == "endswith":
        return f"{f}:/{esc_re(p)}$/"
    if op == "not_contains":
        return f"NOT {f}:/.*{esc_re(p)}.*/"
    if op == "regex":
        body = p
        if body.startswith("/") and body.endswith("/") and len(body) > 1:
            body = body[1:-1]
        return f"{f}:/{body}/"
    raise ValueError(f"неизвестный оператор: {op!r}")


def build_suffix(criteria, match="all"):
    """Критерии -> суффикс AND NOT (...). Побайтовая совместимость со старым
    форматом: factors с op=eq, match=any дают тот же AND NOT (a OR b)."""
    parts = [criterion_query(c) for c in criteria]
    if not parts:
        return ""
    glue = " AND " if match == "all" else " OR "
    return " AND NOT (" + glue.join(parts) + ")"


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
    """Миграция старых форматов -> {exclusions: [{name, match, criteria}]}."""
    if "factors" in entry and "exclusions" not in entry:
        entry["exclusions"] = [
            {"name": "(перенесено)", "factors": entry.pop("factors")}]
    for exc in entry.get("exclusions", []):
        if "criteria" in exc:
            continue
        factors = exc.pop("factors", [])
        exc["match"] = exc.get("match") or "any"
        exc["criteria"] = [
            {"field": f["field"], "op": "eq", "pattern": f["pattern"],
             "locked": False} for f in factors]
    return entry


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


def split_query(query, applied_suffix):
    if applied_suffix and query.endswith(applied_suffix):
        return query[:-len(applied_suffix)], applied_suffix
    return query, ""


def entry_suffix(entry):
    parts = []
    for exc in entry.get("exclusions", []):
        suffix = build_suffix(exc.get("criteria", []), exc.get("match", "all"))
        if suffix:
            parts.append(suffix)
    return "".join(parts)


def apply_to_definition(def_id, entry):
    """Переписать суффикс исключений в запросе детекта по записи store."""
    definition = get_definition(def_id)
    query = (definition.get("config") or {}).get("query") or ""
    old_suffix = (load_store().get(def_id) or {}).get("applied_suffix") or ""
    if old_suffix and query.endswith(old_suffix):
        query = query[:-len(old_suffix)]
    new_suffix = entry_suffix(entry)
    put_query(definition, query + new_suffix)
    entry["applied_suffix"] = new_suffix
    entry["updated"] = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    return entry


def build_rows(items, store):
    rows = []
    for e in items:
        st = migrate(store.get(e["id"]) or {})
        suffix = st.get("applied_suffix") or ""
        query = (e.get("config") or {}).get("query") or ""
        base, exc = split_query(query, suffix)
        exclusions = st.get("exclusions", [])
        rows.append({
            "id": e["id"], "title": e.get("title") or "",
            "state": e.get("state") or "",
            "query_base": base, "query_exc": exc,
            "exclusions": exclusions,
            "n_exc": len(exclusions),
            "n_criteria": sum(len(x.get("criteria", [])) for x in exclusions),
            "has_exc": bool(exclusions),
            "updated": st.get("updated") or "",
        })
    return rows


FAVICON_SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="14" fill="#2f6fed"/><path d="M14 20h36M14 32h24M14 44h14" stroke="#fff" stroke-width="5" stroke-linecap="round"/><circle cx="46" cy="42" r="11" fill="none" stroke="#fff" stroke-width="5"/><path d="M38.5 49.5L53.5 34.5" stroke="#f9e2af" stroke-width="5" stroke-linecap="round"/></svg>"""

PAGE = """<!doctype html>
<html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="icon" type="image/svg+xml" href="/favicon.svg">
<title>Исключения детектов — SOC</title>
<style>
:root{--bg:#11111b;--panel:#1e1e2e;--panel2:#181825;--line:#313244;
--text:#cdd6f4;--muted:#6c7086;--dim:#a6adc8;--green:#a6e3a1;--yellow:#f9e2af;
--red:#f38ba8;--blue:#89b4fa;--border:#45475a}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);
font:14px/1.45 -apple-system,"Segoe UI",Arial,Helvetica,sans-serif}
a{color:var(--blue);text-decoration:none}
code{color:var(--yellow);font-family:Menlo,Consolas,monospace;font-size:12px}
header{display:flex;gap:14px;align-items:center;flex-wrap:wrap;
padding:12px 20px;border-bottom:1px solid var(--line);background:var(--panel);
position:sticky;top:0;z-index:5}
header h1{font-size:17px;margin:0;white-space:nowrap}
.sub{color:var(--dim);font-size:12px;margin:0;width:100%}
.toolbar{display:flex;gap:8px;align-items:center;flex-wrap:wrap;flex:1}
input,select,textarea{background:var(--panel2);color:var(--text);
border:1px solid var(--border);border-radius:6px;padding:7px 9px;font-size:13px}
input[type=search]{width:280px}
input[type=text].w-auto{width:auto}
main{display:flex;gap:0;align-items:stretch;min-height:calc(100vh - 110px)}
aside{width:340px;min-width:280px;border-right:1px solid var(--line);
overflow-y:auto;max-height:calc(100vh - 110px);background:var(--panel)}
.det-item{display:block;padding:9px 14px;border-bottom:1px solid var(--line);
color:var(--text)}
.det-item:hover{background:var(--panel2)}
.det-item.sel{background:var(--panel2);border-left:3px solid var(--blue);
padding-left:11px}
.det-item .t{font-size:13px;display:block}
.det-item .meta{font-size:11px;color:var(--muted);margin-top:2px;display:block}
.badge{display:inline-block;border-radius:10px;padding:0 8px;font-size:11px;
font-weight:bold;margin-left:6px;vertical-align:1px}
.badge.on{background:rgba(166,227,161,.15);color:var(--green)}
.badge.off{background:var(--line);color:var(--muted)}
.badge.st{background:var(--line);color:var(--dim);font-weight:normal}
section{flex:1;padding:18px 22px;overflow-x:auto}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;
padding:16px 18px;margin:0 0 14px}
h2{font-size:16px;margin:0 0 4px}
h3{font-size:14px;margin:14px 0 8px}
.query{position:relative}
pre{background:var(--panel2);border:1px solid var(--border);border-radius:8px;
padding:12px 14px;font:12px/1.5 Menlo,Consolas,monospace;white-space:pre-wrap;
word-break:break-all;color:var(--yellow);margin:8px 0}
pre .exc{color:var(--green)}
.copy{position:absolute;top:10px;right:10px;background:var(--line);
color:var(--dim);border:0;border-radius:6px;padding:4px 10px;font-size:11px;
cursor:pointer}
.copy:hover{color:var(--text)}
.exc-item{background:var(--panel2);border-left:3px solid var(--green);
border-radius:6px;padding:10px 14px;margin:8px 0;font-size:13px}
.exc-item b{color:var(--green)}
.exc-item form{float:right}
.exc-item .fl{margin-top:4px}
.hint{color:var(--muted);font-size:11px}
button{background:var(--blue);color:#11111b;border:0;border-radius:6px;
padding:8px 16px;font-weight:bold;font-size:13px;cursor:pointer}
button:hover{filter:brightness(1.1)}
button:disabled{opacity:.5;cursor:default}
button.del{background:var(--line);color:var(--red);padding:4px 10px;font-size:11px}
button.clear{background:var(--line);color:var(--text)}
button.ghost{background:var(--line);color:var(--dim)}
button.mini{padding:3px 9px;font-size:12px;font-weight:normal}
.row{margin-top:10px;display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.msg{background:var(--panel2);border-radius:8px;padding:10px 14px;margin:0 0 14px}
.msg.err{border:1px solid var(--red);color:var(--red)}
.check-result{margin-top:10px;font-size:13px;background:var(--panel2);
border-radius:8px;padding:10px 14px;display:none}
.check-result.show{display:block}
.check-result .nums{font-size:15px;margin-top:2px}
.check-result .down{color:var(--green);font-weight:bold}
.empty{color:var(--muted);padding:40px;text-align:center}
.filter{background:var(--panel2);color:var(--dim)}
.filter option{background:var(--panel2)}
/* конструктор критериев */
.crit{border:1px solid var(--border);border-radius:8px;padding:10px 12px;
margin-bottom:10px;background:var(--panel2)}
.crit-head{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.crit-head label{font-size:12px;color:var(--dim)}
.crit-head select{max-width:260px}
.crit-row{display:flex;gap:8px;align-items:center;margin-top:8px;flex-wrap:wrap}
.crit-row input.field{width:220px;font-family:Menlo,Consolas,monospace;font-size:12px}
.crit-row select.op{width:170px}
.crit-row input.pattern{flex:1;min-width:200px;font-family:Menlo,Consolas,monospace;font-size:12px}
.crit-row button.lock{background:var(--line);font-size:14px;padding:5px 9px}
.crit-row button.rmv{background:var(--line);color:var(--red);font-size:14px;
padding:5px 9px}
.crit-row.locked input,.crit-row.locked select{opacity:.55}
.crit-row.locked input:disabled,.crit-row.locked select:disabled{
background:var(--panel);color:var(--dim)}
.raw-box textarea{width:100%;height:90px;font-family:Menlo,Consolas,monospace;
font-size:12px}
.raw-pick{max-height:220px;overflow-y:auto;border:1px solid var(--border);
border-radius:6px;padding:6px 10px;margin-top:8px;background:var(--panel)}
.raw-pick label{display:flex;gap:8px;align-items:baseline;font-size:12px;
padding:2px 0;cursor:pointer}
.raw-pick .pv{color:var(--dim);font-family:Menlo,Consolas,monospace;
word-break:break-all}
.login{max-width:380px;margin:10vh auto;background:var(--panel);border-radius:10px;
padding:28px;border:1px solid var(--line)}
.login h1{margin:0 0 18px;font-size:18px}
.login label{display:block;margin:12px 0 4px;font-size:13px;color:var(--dim)}
.login input{width:100%}
.login button{width:100%;margin-top:18px;padding:10px}
@media(max-width:900px){
main{flex-direction:column}
aside{width:100%;max-height:220px;border-right:0;border-bottom:1px solid var(--line)}
input[type=search]{width:100%}
}
</style></head><body>
{% if session.get("auth") %}
<header>
  <h1>🛡️ Исключения детектов Graylog</h1>
  <div class="toolbar">
    <form method="get" style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
      <input type="hidden" name="sel" value="{{ sel }}">
      <input type="search" name="q" value="{{ q }}" placeholder="фильтр по названию…">
      <select name="filter" class="filter">
        <option value="all" {% if filter=="all" %}selected{% endif %}>все</option>
        <option value="with" {% if filter=="with" %}selected{% endif %}>с исключениями</option>
        <option value="without" {% if filter=="without" %}selected{% endif %}>без исключений</option>
      </select>
      <button type="submit">Найти</button>
      <span class="hint">детектов: {{ total }}{% if filtered != total %} · показано: {{ filtered }}{% endif %}</span>
    </form>
  </div>
  <a href="/logout" style="font-size:12px;color:var(--muted)">выйти</a>
  <p class="sub">Именованные наборы критериев, которые не должны приводить к срабатыванию. Панель добавляет в запрос детекта суффикс <span style="color:var(--green)">AND NOT (...)</span> — событие с такими критериями не рождается.</p>
</header>
{% if ok %}<div class="msg" style="margin:14px 20px 0">✅ {{ ok }}</div>{% endif %}
{% if err %}<div class="msg err" style="margin:14px 20px 0">❌ {{ err }}</div>{% endif %}
<main>
<aside>
  {% for d in defs %}
  <a class="det-item {% if sel == d.id %}sel{% endif %}"
     href="/?sel={{ d.id }}&q={{ q|urlencode }}&filter={{ filter }}">
    <span class="t">{{ d.title }}</span>
    <span class="meta">{{ d.state }}
      {% if d.n_exc %}<span class="badge on">{{ d.n_exc }} искл. · {{ d.n_criteria }} крит.</span>
      {% else %}<span class="badge off">0</span>{% endif %}
    </span>
  </a>
  {% else %}
  <div class="empty">Ничего не найдено</div>
  {% endfor %}
</aside>
<section>
{% if current %}
<div class="card">
  <h2>{{ current.title }} <span class="badge st">{{ current.state }}</span></h2>
  {% if current.updated %}<div class="hint">исключения обновлены: {{ current.updated }}</div>{% endif %}
  <div class="query">
    <pre id="fullquery">{{ current.query_base }}<span class="exc">{{ current.query_exc }}</span></pre>
    <button class="copy" onclick="copyQuery()">копировать</button>
  </div>
</div>
<div class="card">
  <h2 style="font-size:14px">Исключения {% if current.n_exc %}<span class="badge on">{{ current.n_exc }}</span>{% endif %}</h2>
  {% for exc in current.exclusions %}
  <div class="exc-item"><b>{% if exc.match == 'all' %}∀{% else %}∃{% endif %} {{ exc.name }}</b>
    · {{ exc.criteria|length }} критер. ({{ 'все' if exc.match == 'all' else 'любой' }})
    <form method="post" action="/exclusions/{{ current.id }}/delete"
          onsubmit="this.action+='?sel={{ current.id }}'">
      <input type="hidden" name="name" value="{{ exc.name }}">
      <button type="submit" class="del"
        onclick="return confirm('Удалить исключение «{{ exc.name }}»?')">удалить</button>
    </form>
    <div class="fl">{% for c in exc.criteria %}
      <div class="hint">{{ '🔒' if c.locked else '🔓' }} {{ c.field }} — {{ ops[c.op] }} — <code>{{ c.pattern }}</code></div>
    {% endfor %}</div>
  </div>
  {% else %}
  <div class="hint">Исключений нет — детект срабатывает на все события запроса.</div>
  {% endfor %}

  <h3>Новое исключение</h3>
  <form method="post" action="/exclusions/{{ current.id }}"
        onsubmit="return submitCriteria(this,'{{ current.id }}')">
    <input type="hidden" name="criteria" id="criteria-json">
    <input type="hidden" name="match" id="match-val" value="all">
    <input type="text" class="w-auto" style="width:100%;margin-bottom:8px" name="name"
           placeholder="Название исключения (напр. «smoke-тесты Jenkins»)">
    <div class="crit">
      <div class="crit-head">
        <label>Источник логов:</label>
        <select id="stream-sel" onchange="onStreamChange('{{ current.id }}')">
          <option value="">загрузка…</option>
        </select>
        <label style="margin-left:14px">Критерии:</label>
        <label><input type="radio" name="matchui" value="all" checked
              onchange="document.getElementById('match-val').value=this.value">
              все одновременно</label>
        <label><input type="radio" name="matchui" value="any"
              onchange="document.getElementById('match-val').value=this.value">
              любой из</label>
      </div>
      <div id="crit-rows"></div>
      <datalist id="fields-datalist"></datalist>
      <div class="row">
        <button type="button" class="mini" onclick="addCritRow()">+ добавить критерий</button>
      </div>
    </div>
    <div class="row">
      <button type="submit">Добавить исключение</button>
      <button type="button" class="ghost" id="checkbtn"
              onclick="checkCriteria('{{ current.id }}')">Проверить в Graylog (24 ч)</button>
      {% if current.has_exc %}
      <button type="submit" class="clear" name="clear_all" value="1"
        onclick="return confirm('Убрать ВСЕ исключения детекта?')">Убрать все</button>
      {% endif %}
    </div>
    <div class="check-result" id="checkres"></div>
  </form>

  <h3>Сырое событие → критерии</h3>
  <div class="raw-box">
    <textarea id="rawevent" placeholder='Вставьте JSON события из Graylog (раздел сообщения → "Show message"):&#10;{"proctitle":"smk-test run","source":"macminim2",...}'></textarea>
    <div class="row">
      <button type="button" class="mini" onclick="parseRawEvent()">Сформировать паттерны</button>
      <span class="hint" id="rawhint"></span>
    </div>
    <div class="raw-pick" id="rawpick" style="display:none"></div>
  </div>
</div>
{% else %}
<div class="empty">Выберите детект слева</div>
{% endif %}
</section>
</main>
{% if current %}
<script>
const DEF_ID = "{{ current.id }}";
let FIELD_LIST = [];
const OPS = ["eq","contains","startswith","endswith","not_contains","regex"];
const OP_TEXT = {eq:"равно (фраза)",contains:"содержит",startswith:"начинается с",
endswith:"заканчивается на",not_contains:"не содержит",regex:"regex"};

async function initStreams() {
  try {
    const r = await fetch("/api/streams?def_id=" + encodeURIComponent(DEF_ID));
    const d = await r.json();
    const sel = document.getElementById("stream-sel");
    sel.innerHTML = "";
    const linked = (d.streams || []).filter(s => s.linked);
    const rest = (d.streams || []).filter(s => !s.linked);
    const mk = (label, list) => {
      if (!list.length) return;
      const g = document.createElement("optgroup");
      g.label = label;
      list.forEach(s => {
        const o = document.createElement("option");
        o.value = s.id; o.textContent = s.name; g.appendChild(o);
      });
      sel.appendChild(g);
    };
    mk("Привязаны к детекту", linked);
    mk("Все стримы лаборатории", rest);
    if (sel.options.length) onStreamChange(DEF_ID, true);
  } catch (e) {
    document.getElementById("stream-sel").innerHTML =
      "<option value=''>стримы недоступны</option>";
    loadFieldList("");
  }
}
async function onStreamChange(defId, first) {
  const sid = document.getElementById("stream-sel").value || "";
  await loadFieldList(sid);
  if (first && !document.getElementById("crit-rows").children.length)
    addCritRow();
}
async function loadFieldList(sid) {
  try {
    const r = await fetch("/api/fields?stream_id=" + encodeURIComponent(sid));
    const d = await r.json();
    FIELD_LIST = d.fields || [];
  } catch (e) { FIELD_LIST = []; }
  const dl = document.getElementById("fields-datalist");
  dl.innerHTML = "";
  FIELD_LIST.forEach(f => {
    const o = document.createElement("option");
    o.value = f; dl.appendChild(o);
  });
}
function addCritRow(data) {
  data = data || {};
  const rows = document.getElementById("crit-rows");
  const row = document.createElement("div");
  row.className = "crit-row" + (data.locked ? " locked" : "");
  row.innerHTML =
    '<input class="field" list="fields-datalist" placeholder="поле" ' +
    'value="' + escHtml(data.field || "") + '"' + (data.locked ? " disabled" : "") + '>' +
    '<select class="op"' + (data.locked ? " disabled" : "") + '></select>' +
    '<input class="pattern" placeholder="паттерн (для regex — /.../)" ' +
    'value="' + escHtml(data.pattern || "") + '"' + (data.locked ? " disabled" : "") + '>' +
    '<button type="button" class="lock" title="зафиксировать строку">' +
    (data.locked ? "🔒" : "🔓") + '</button>' +
    '<button type="button" class="rmv" title="убрать строку">✕</button>';
  const op = row.querySelector(".op");
  OPS.forEach(k => {
    const o = document.createElement("option");
    o.value = k; o.textContent = OP_TEXT[k]; op.appendChild(o);
  });
  op.value = data.op || "eq";
  row.querySelector(".lock").onclick = function () {
    const locked = row.classList.toggle("locked");
    row.querySelectorAll("input,select").forEach(el => el.disabled = locked);
    this.textContent = locked ? "🔒" : "🔓";
  };
  row.querySelector(".rmv").onclick = function () { row.remove(); };
  rows.appendChild(row);
  return row;
}
function collectCriteria() {
  const out = [];
  document.querySelectorAll("#crit-rows .crit-row").forEach(row => {
    out.push({
      field: row.querySelector(".field").value.trim(),
      op: row.querySelector(".op").value,
      pattern: row.querySelector(".pattern").value.trim(),
      locked: row.classList.contains("locked"),
    });
  });
  return out.filter(c => c.field && c.pattern);
}
function validateCriteria(list) {
  const re = /^[A-Za-z0-9_.-]+:.+$/;
  return list.filter(c => !re.test(c.field + ":" + c.pattern) || !c.field || !c.pattern);
}
function submitCriteria(form, defId) {
  const list = collectCriteria();
  if (!list.length) { alert("Добавьте хотя бы один критерий"); return false; }
  document.getElementById("criteria-json").value = JSON.stringify(list);
  return true;
}
async function checkCriteria(defId) {
  const res = document.getElementById("checkres");
  const btn = document.getElementById("checkbtn");
  const list = collectCriteria();
  if (!list.length) { res.className = "check-result show";
    res.innerHTML = '<span style="color:var(--red)">Сначала добавьте критерии.</span>'; return; }
  const match = document.getElementById("match-val").value;
  btn.disabled = true;
  res.className = "check-result show";
  res.innerHTML = "Проверяю в Graylog… (два поиска за 24 ч, может занять до минуты)";
  try {
    const r = await fetch("/check", {method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({def_id: defId, criteria: list, match: match})});
    const d = await r.json();
    if (d.error) { res.innerHTML = '<span style="color:var(--red)">Ошибка: ' + d.error + '</span>'; }
    else {
      const delta = d.base - d.with_exc;
      res.innerHTML = 'События за 24 ч по этому детекту:<div class="nums">' +
        'было <b>' + d.base.toLocaleString("ru-RU") + '</b> → станет <b>' +
        d.with_exc.toLocaleString("ru-RU") + '</b>' +
        (delta > 0 ? ' <span class="down">−' + delta.toLocaleString("ru-RU") + '</span>' : '') +
        '</div><div class="hint">поиск занял ' + (d.ms/1000).toFixed(1) + ' с</div>';
    }
  } catch (e) {
    res.innerHTML = '<span style="color:var(--red)">Запрос не удался: ' + e + "</span>";
  }
  btn.disabled = false;
}
function parseRawEvent() {
  const ta = document.getElementById("rawevent");
  const pick = document.getElementById("rawpick");
  const hint = document.getElementById("rawhint");
  let obj;
  try { obj = JSON.parse(ta.value); }
  catch (e) { hint.textContent = "JSON не разобран: " + e; return; }
  const flat = {};
  flatten(obj, "", flat);
  const skip = ["gl2_", "_", "id", "index", "timestamp", "streams", "decorations"];
  const entries = Object.entries(flat).filter(([k, v]) =>
    v !== null && v !== undefined && String(v).length > 0 && String(v).length <= 160 &&
    !skip.some(s => k === s || k.startsWith(s)));
  hint.textContent = "найдено полей: " + entries.length;
  pick.innerHTML = "";
  pick.style.display = entries.length ? "block" : "none";
  entries.forEach(([k, v]) => {
    const id = "rp_" + Math.random().toString(36).slice(2);
    const lab = document.createElement("label");
    const good = String(v).length >= 2 && String(v).length <= 120;
    lab.innerHTML = '<input type="checkbox" id="' + id + '" data-field="' +
      escHtml(k) + '" data-value="' + escHtml(String(v)) + '"' + (good ? " checked" : "") + ">" +
      '<span>' + escHtml(k) + '</span><span class="pv">' + escHtml(String(v)) + "</span>";
    pick.appendChild(lab);
  });
  if (entries.length) {
    const b = document.createElement("button");
    b.type = "button"; b.className = "mini"; b.textContent = "Добавить выбранные как критерии";
    b.onclick = function () {
      let n = 0;
      pick.querySelectorAll("input[type=checkbox]:checked").forEach(cb => {
        addCritRow({field: cb.dataset.field, op: "eq",
                    pattern: cb.dataset.value, locked: false});
        n++;
      });
      hint.textContent = "добавлено критериев: " + n;
      pick.style.display = "none";
    };
    pick.appendChild(b);
  }
}
function flatten(obj, prefix, out) {
  for (const k of Object.keys(obj)) {
    const v = obj[k];
    const key = prefix ? prefix + "." + k : k;
    if (v && typeof v === "object" && !Array.isArray(v)) flatten(v, key, out);
    else out[key] = v;
  }
}
function escHtml(s) {
  return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;")
    .replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}
function copyQuery() {
  const q = document.getElementById("fullquery").innerText;
  navigator.clipboard.writeText(q).then(() => {
    const b = document.querySelector(".copy");
    b.textContent = "скопировано ✓";
    setTimeout(() => b.textContent = "копировать", 1500);
  });
}
initStreams();
</script>
{% endif %}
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


def current_from(rows, sel):
    for r in rows:
        if r["id"] == sel:
            return r
    return rows[0] if rows else None


@app.route("/")
@login_required
def index():
    q = (request.args.get("q") or "").strip().lower()
    flt = request.args.get("filter") or "all"
    store = load_store()
    items = fetch_definitions()
    rows = build_rows(items, store)
    total = len(rows)
    if q:
        rows = [r for r in rows if q in r["title"].lower()]
    if flt == "with":
        rows = [r for r in rows if r["has_exc"]]
    elif flt == "without":
        rows = [r for r in rows if not r["has_exc"]]
    sel = request.args.get("sel") or ""
    current = current_from(rows, sel)
    if current:
        sel = current["id"]
    return render_template_string(
        PAGE, defs=rows, current=current, sel=sel, q=request.args.get("q") or "",
        filter=flt, total=total, filtered=len(rows), ops=OPS,
        ok=request.args.get("ok") or "", err=request.args.get("err") or "",
        next=request.args.get("next") or "/")


@app.route("/api/streams")
@login_required
def api_streams():
    def_id = request.args.get("def_id") or ""
    try:
        definition = get_definition(def_id)
        linked_ids = ((definition.get("config") or {}).get("streams")) or []
        if not linked_ids:
            linked_ids = [DEFAULT_STREAM_ID]
        all_s = all_streams()
        names = {s["id"]: s["name"] for s in all_s}
        out = []
        seen = set()
        # привязанные к детекту — первыми, с пометкой
        for sid in linked_ids:
            out.append({"id": sid, "name": names.get(sid, sid), "linked": True})
            seen.add(sid)
        # остальные стримы лаборатории — для подсказок полей других систем
        for s in all_s:
            if s["id"] not in seen:
                out.append({"id": s["id"], "name": s["name"], "linked": False})
        return jsonify({"streams": out})
    except Exception as e:
        return jsonify({"error": str(e)}), 502


@app.route("/api/fields")
@login_required
def api_fields():
    stream_id = request.args.get("stream_id") or DEFAULT_STREAM_ID
    return jsonify({"fields": fields_for(stream_id)})


@app.route("/check", methods=["POST"])
@login_required
def check():
    """Проверка критериев «вживую»: было X → станет Y за CHECK_RANGE_SECONDS."""
    try:
        payload = request.get_json(force=True) or {}
        def_id = str(payload.get("def_id") or "")
        criteria = [validate_criterion(c) for c in (payload.get("criteria") or [])]
        if not criteria:
            return jsonify({"error": "нет ни одного критерия"}), 400
        match = payload.get("match") or "all"
        if match not in ("all", "any"):
            return jsonify({"error": "match должен быть all/any"}), 400
        definition = get_definition(def_id)
        query = (definition.get("config") or {}).get("query") or ""
        old_suffix = (load_store().get(def_id) or {}).get("applied_suffix") or ""
        base, _ = split_query(query, old_suffix)
        t0 = time.time()
        n_base = gl_count(base)
        n_new = gl_count(base + build_suffix(criteria, match))
        return jsonify({"base": n_base, "with_exc": n_new,
                        "ms": int((time.time() - t0) * 1000)})
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    except Exception as e:
        return jsonify({"error": f"Graylog: {e}"}), 502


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
            resp = redirect(nxt)
            if LAB_SSO_SECRET:
                _sso_set_cookie(resp, user)
            return resp
        return render_template_string(
            PAGE, err="Неверный логин или пароль", defs=[], current=None,
            sel="", q="", filter="all", total=0, filtered=0, ops=OPS, ok="",
            next=request.form.get("next") or "/"), 401
    if session.get("auth"):
        return redirect("/")
    return render_template_string(
        PAGE, err="", defs=[], current=None, sel="", q="", filter="all",
        total=0, filtered=0, ops=OPS, ok="",
        next=request.args.get("next") or "/")


@app.route("/logout")
def logout():
    session.clear()
    resp = redirect("/login")
    resp.delete_cookie("lab_sso", domain=LAB_SSO_DOMAIN, path="/")
    return resp


@app.route("/favicon.svg")
def favicon():
    return app.response_class(
        FAVICON_SVG, mimetype="image/svg+xml",
        headers={"Cache-Control": "public, max-age=86400"})


def _back(msg, is_err=False, sel=""):
    args = {}
    args["err" if is_err else "ok"] = str(msg)
    if sel:
        args["sel"] = sel
    return redirect("/?" + urllib.parse.urlencode(args))


@app.route("/exclusions/<def_id>", methods=["POST"])
@login_required
def add(def_id):
    sel = request.args.get("sel") or def_id
    store = load_store()
    try:
        if request.form.get("clear_all"):
            store[def_id] = apply_to_definition(def_id, {"exclusions": []})
            save_store(store)
            return _back("Все исключения убраны", sel=sel)
        name = (request.form.get("name") or "").strip() or "(без названия)"
        criteria = parse_criteria(request.form.get("criteria"))
        match = request.form.get("match") or "all"
        if match not in ("all", "any"):
            raise ValueError("match должен быть all/any")
        entry = migrate(store.get(def_id) or {"exclusions": []})
        if any(x["name"] == name for x in entry["exclusions"]):
            raise ValueError(f"исключение «{name}» уже существует у этого детекта")
        entry["exclusions"].append(
            {"name": name, "match": match, "criteria": criteria})
        store[def_id] = apply_to_definition(def_id, entry)
        save_store(store)
        return _back(f"«{name}» добавлено ({len(criteria)} критериев)", sel=sel)
    except Exception as e:
        return _back(e, is_err=True, sel=sel)


@app.route("/exclusions/<def_id>/delete", methods=["POST"])
@login_required
def delete(def_id):
    sel = request.args.get("sel") or def_id
    store = load_store()
    try:
        name = request.form.get("name", "")
        entry = migrate(store.get(def_id) or {"exclusions": []})
        entry["exclusions"] = [x for x in entry["exclusions"] if x["name"] != name]
        store[def_id] = apply_to_definition(def_id, entry)
        save_store(store)
        return _back(f"«{name}» удалено", sel=sel)
    except Exception as e:
        return _back(e, is_err=True, sel=sel)


@app.route("/healthz")
def healthz():
    return "ok"


if __name__ == "__main__":
    app.run(host=os.environ.get("HOST", "127.0.0.1"),
            port=int(os.environ.get("PORT", 8791)))
