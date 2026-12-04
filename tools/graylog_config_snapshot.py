#!/usr/bin/env python3
"""Снапшот логической конфигурации Graylog в git (config-as-code).

Экспортирует через REST API: streams, pipeline rules/pipelines/connections,
event definitions + notifications, lookup tables/adapters/caches, views,
index sets, inputs — в graylog-config/<kind>/<name>--<id>.json (sorted keys,
indent 2), чтобы git-diff показывал осмысленные изменения.

Назначение — трекинг изменений («кто что поменял»), НЕ disaster recovery
(для DR есть GraylogBackup, глава 18).

ENV: GRAYLOG_URL (https://graylog.apps.monitoring.test), GRAYLOG_TOKEN.
Запуск: python3 tools/graylog_config_snapshot.py [корень репо]
"""
from __future__ import annotations

import base64
import json
import os
import re
import ssl
import sys
import urllib.parse
import urllib.request

BASE = sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(BASE, "graylog-config")

CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE

SENSITIVE = ("password", "secret", "token", "api_key", "apikey", "credential", "private_key")


def api(path: str):
    url = os.environ["GRAYLOG_URL"].rstrip("/") + path
    token = os.environ["GRAYLOG_TOKEN"]
    req = urllib.request.Request(url, headers={
        "Authorization": "Basic " + base64.b64encode(f"{token}:token".encode()).decode(),
        "Accept": "application/json",
    })
    with urllib.request.urlopen(req, timeout=60, context=CTX) as r:
        return json.loads(r.read().decode())


def paged(path: str, key: str, per_page: int = 200):
    """Постраничная выгрузка Graylog API (page/per_page + total)."""
    items, page = [], 1
    while True:
        sep = "&" if "?" in path else "?"
        data = api(f"{path}{sep}page={page}&per_page={per_page}")
        chunk = data.get(key) or []
        items.extend(chunk)
        total = data.get("total") or data.get("count") or 0
        if len(items) >= total or not chunk:
            return items
        page += 1


def redact(obj):
    """Рекурсивно замаскировать значения чувствительных ключей."""
    if isinstance(obj, dict):
        return {k: ("***REDACTED***" if any(s in k.lower() for s in SENSITIVE) and v else redact(v))
                for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact(v) for v in obj]
    return obj


def safe_name(obj) -> str:
    title = (obj.get("title") or obj.get("name") or "untitled")[:60]
    slug = re.sub(r"[^A-Za-zА-Яа-я0-9._-]+", "-", title).strip("-") or "untitled"
    oid = obj.get("id") or obj.get("_id") or "noid"
    return f"{slug}--{oid}"


def dump(kind: str, items: list) -> int:
    d = os.path.join(OUT, kind)
    os.makedirs(d, exist_ok=True)
    seen = set()
    for obj in items:
        name = safe_name(obj) + ".json"
        seen.add(name)
        with open(os.path.join(d, name), "w", encoding="utf-8") as f:
            json.dump(redact(obj), f, ensure_ascii=False, indent=2, sort_keys=True)
            f.write("\n")
    removed = 0
    for old in os.listdir(d):
        if old.endswith(".json") and old not in seen:
            os.remove(os.path.join(d, old))
            removed += 1
    return len(items), removed


def main() -> None:
    stats = {}
    stats["streams"] = dump("streams", api("/api/streams").get("streams", []))
    stats["pipeline-rules"] = dump("pipeline-rules", api("/api/system/pipelines/rule"))
    stats["pipelines"] = dump("pipelines", api("/api/system/pipelines/pipeline"))
    stats["pipeline-connections"] = dump("pipeline-connections", api("/api/system/pipelines/connections"))
    stats["event-definitions"] = dump("event-definitions", paged("/api/events/definitions", "event_definitions"))
    stats["event-notifications"] = dump("event-notifications", paged("/api/events/notifications", "notifications"))
    stats["lookup-tables"] = dump("lookup-tables", api("/api/system/lookup/tables?per_page=200").get("lookup_tables", []))
    stats["lookup-adapters"] = dump("lookup-adapters", api("/api/system/lookup/adapters?per_page=200").get("data_adapters", []))
    stats["lookup-caches"] = dump("lookup-caches", api("/api/system/lookup/caches?per_page=200").get("caches", []))
    stats["views"] = dump("views", paged("/api/views", "views"))
    stats["index-sets"] = dump("index-sets", api("/api/system/indices/index_sets?skip_default_index_set=false").get("index_sets", []))
    stats["inputs"] = dump("inputs", api("/api/system/inputs").get("inputs", []))
    for kind, (n, removed) in stats.items():
        print(f"{kind:22} выгружено: {n:4}  удалено устаревших: {removed}")
    print("снапшот ->", OUT)


if __name__ == "__main__":
    main()
