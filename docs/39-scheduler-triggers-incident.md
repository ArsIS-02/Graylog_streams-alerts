# 39. Инцидент: чистка «сиротских» триггеров планировщика (10.12.2026)

Разбор инцидента, при котором ручная чистка коллекции `scheduler_triggers`
в MongoDB Graylog удалила вместе с настоящими «сиротами» триггеры десяти
**живых** правил детекта. Следствия: правила молчали около полутора суток,
а API Graylog начал отдавать 500 на `/api/events/definitions`, из-за чего
падал Jenkins-снапшот конфигурации. Восстановление выполнено из бэкапа,
сделанного перед обновлением Graylog 7.3 (глава 27).

> Подробный runbook — в HomeWiki: «Инцидент: чистка триггеров планировщика
> Graylog (10.12.2026)».

## Хронология

| Время (YEKT) | Событие |
|---|---|
| 10.12, день | Чистка «сиротских» триггеров в `scheduler_triggers`: удалено 30 документов. Позднее выяснилось: 20 — действительно сироты (jobdef от уже удалённых правил), 10 — триггеры живых правил |
| 10.12, вечер | Jenkins-джоба `graylog-config-snapshot` падает (сборки #7, #8 — FAILURE): `GET /api/events/definitions` → 500 |
| 11.12, утро | Алерты IRIS #2203, #2222 (Jenkins FAILURE). Диагностика: без триггеров 10 правил не исполняются; `EventDefinitionContextService.schedulerContext` падает с NPE |
| 11.12, утро | Восстановление 30 триггеров из бэкапа `~/backups/mongodump-pre-7.3.0-20261209` через pymongo → API 200, сборка #9 SUCCESS |
| 11.12 | Доиграл бэклог сработок (алерты #2226 SOC-canary, #2227 grafana-спайк) — закрыты как отложенные |

## Пострадавшие правила (10 шт.)

| Правило | event definition id |
|---|---|
| LNX - Использование sudo | 6ad2f614f79a5f5fc59ed46e |
| macOS - Выгрузка паролей из Keychain | 6ad30abbcc18050c4f1d7e70 |
| Контейнеры: всплеск ошибок | 6ad46833cc18050c4f225c18 |
| Windows - Подбор пароля с успешным входом | 6ae6329ebb96dbe5087a1478 |
| LNX - Вход по SSH ночью | 6ae6329ebb96dbe5087a148f |
| HEALTH - Тишина: Keenetic | 6ae632a0bb96dbe5087a14e7 |
| HEALTH - Тишина: macOS | 6ae632a0bb96dbe5087a1515 |
| HEALTH - Тишина: MacBook-Pro | 6ae6351fbb96dbe5087a23dc |
| HOMEREPO - Деградация | 6af085b461b983feab68b92a |
| HEALTH - SOC canary | 6afc557a61b983feab7da245 |

## Корневая причина

`scheduler_triggers` — это расписания планировщика, связанные с определениями
через `scheduler_job_definitions`. Удаление триггера живого правила даёт два
эффекта:

1. Правило перестаёт исполняться (расписания физически нет).
2. `EventDefinitionContextService.schedulerContext` строит контекст через
   `Map.get(jobDefinitionId)`; для jobdef без триггера получается `null` →
   `NullPointerException` (строка 117) → 500 на весь список определений.

## Что не сработало

- **disable/enable определения** через `PUT /api/events/definitions/{id}` —
  триггер не пересоздаётся.
- **`PUT /api/events/definitions/{id}/schedule`** — отвечает 200, но поле
  `scheduler: null`, триггер в Mongo не появляется.

## Восстановление

Локальный `mongo-shell` на redos-server непригоден (SIGILL — бинарник
несовместим с CPU), поэтому восстановление выполнено через `pymongo`:

1. Из бэкапа выгружены документы `scheduler_triggers`
   (`bsondump --quiet`, парсинг через `bson.json_util`).
2. `insert_many` — вставлено 30 документов (20 сирот + 10 живых), чтобы
   вернуть коллекцию в пред-инцидентное состояние.
3. Проверка: API 200, Jenkins сборка #9 SUCCESS, правила исполняются.

## Изменения после инцидента

- `tools/graylog_config_snapshot.py` захарднен: сбой одного endpoint'а
  фиксируется в сводке и завершает джобу кодом 1, но остальные разделы
  выгружаются (ранее один 500 валил весь снапшот).

## Меры на будущее

- **«Сирота» ≠ «нет jobdef»**. Перед удалением триггера проверять, что
  jobdef действительно не связан с существующим event definition
  (связка `trigger → jobdef → event_definition`).

## Закрытие хвостов (11.12.2026)

- ✅ `tools/graylog_config_snapshot.py` захарднен (см. выше).
- ✅ Установлен `mongosh` 2.14.4 (`/usr/local/bin/mongosh`) на redos-server —
  штатный mongo-shell падает с SIGILL на этом CPU (AMD A10 PRO-7800B).
- ✅ Вычищены 20 инертных jobdef от удалённых ранее правил вместе с их
  триггерами (40 документов). Перед удалением — свежий бэкап
  `~/backups/mongodump-scheduler-cleanup-20261211` + манифест
  `DELETED-ORPHANS.txt`; после: сирот 0, все 269 живых правил с триггерами,
  API `/api/events/definitions` → 200.
