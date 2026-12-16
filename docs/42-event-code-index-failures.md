# Graylog: ошибки индексирования event_code (текстовые значения Linux-audit из Wazuh)

Дата разбора и исправления в лаборатории: **16.12.2026**. Хост: `redos-server.monitoring.test`.
Связанные документы: [40 — hex FILETIME](40-windows-filetime-index-failures.md), [38 — Jenkins-автоматизация](38-jenkins-automation.md).

## Симптом

На странице System → Indices → Indexer failures счётчик рос каждую секунду и достиг
**107 451** записей вида:

```text
mapper_parsing_exception: failed to parse field [event_code] of type [long]
in document with id '…'. Preview of field's value: 'SYSCALL'
nested: illegal_argument_exception: For input string: "SYSCALL"
```

Значения поля: `SYSCALL`, `USER_START`, `USER_END`, `SERVICE_START`, `BPF`, `PROCTITLE` —
это типы записей Linux-audit. Целевой индекс — `graylog_13` (default index set).
Джоба Jenkins `index-failures-watch` стабильно красная.

## Причина

Wazuh-агенты хостов лаборатории пересылают audit-события (`/var/log/audit/audit.log`,
journald audit) на Wazuh-менеджер, тот переправляет их в Graylog через GELF TCP **12208**
с полем `_event_code` (текст типа записи audit). Сообщения маршрутизируются правилом
`tool=wazuh` в поток **Wazuh** (`6af6b43661b983feab741352`), который пишет в тот же
default index set (`graylog_13`), где mapping поля `event_code` — `long` (закреплён
Windows-событиями).

Ключевая деталь: **у потока Wazuh не было подключённых пайплайнов вообще** — как и у
ещё 8 потоков default index set. Единственная страховка (guard) от нечислового
`event_code` жила в пайплайне Default Stream, куда эти сообщения не попадают
(совпадение с кастомным потоком исключает Default Stream).

Ложный след, который стоит помнить: тестовый GELF-пакет без контейнерных полей в порт
12202 индексировался нормально (попадал в Default Stream и обрабатывался стражем), —
это создавало впечатление, что «вход и пайплайн работают». Диагностика только точным
поиском по `_all`-индексам и tcpdump по всем портам входов дала истинный маршрут.

## Установленное исправление

1. **Правило `default: event_code type guard`** (`6b22c55ba631cfe6bea7593c`) —
   нечисловой `event_code` переименовывается в `audit_event_code`, конфликта с mapping
   больше нет:

   ```
   rule "default: event_code type guard"
   when
     has_field("event_code")
     AND regex("^[0-9]+$", to_string($message.event_code)).matches == false
   then
     set_field("audit_event_code", to_string($message.event_code));
     remove_field("event_code");
   end
   ```

2. **Общий пайплайн `shared: event_code type guard`** (`6b22cb94a631cfe6bea89eff`)
   привязан **ко всем 16 потокам default index set** (9 потоков получили пайплайн
   впервые: Wazuh, Lab Score, Cowrie, LogAtlas, DiffWatch, TrafficLens, ZaSlon, Sandbox,
   Canary — список по коллекции `pipeline_processor_pipelines_streams`).

3. **Очистка счётчика:** `db.index_failures.deleteMany({})` в MongoDB (`107 451` записей).

### Нюансы внедрения (важно для повторения)

- REST API Graylog 7.3 не позволяет менять pipeline-connections (`POST/PUT
  /system/pipelines/connections` → 405, только чтение). Привязка выполнена напрямую
  в MongoDB, коллекция `pipeline_processor_pipelines_streams`
  (`{stream_id, pipeline_ids}`). Запись в БД сама по себе **не подхватывается**
  работающим сервером (кэш без cluster-event) — нужен `systemctl restart graylog-server`.
- Вставляемые документы обязаны иметь `_id` типа **ObjectId**: строковый `_id`
  валит старт сервера миграцией `V20251222123500_CreatePipelineMetadata`
  (`ValueInstantiationException: Expected an ObjectId to deserialise to string`).
  На уникальный индекс `stream_id` — удалять старый документ до вставки нового.
- Проверка после рестарта: `db.index_failures` не растёт; документы с
  `audit_event_code` появляются в потоке Wazuh
  (`_exists_:audit_event_code` в поиске graylog_13).

## Верификация (16.12.2026, UTC)

- Последняя ошибка индексации: 17:45:35 (до рестарта); контрольные замеры 17:47–17:59 —
  новых ошибок нет.
- Поток Wazuh: 982+ документов с `audit_event_code` (свежие `SYSCALL`/`PROCTITLE`).
- Jenkins `index-failures-watch` #1150 — **SUCCESS**.

## Если ошибки появились снова

1. System → Indices → Indexer failures → имя поля и preview значения.
2. Определить поток: точный поиск значения через OpenSearch `_all/_search?q="…"`
   (внимание: query-string с дефисами без кавычек матчит всё подряд).
3. Проверить, что у целевого потока есть пайплайн-страж:
   `db.pipeline_processor_pipelines_streams.find({stream_id:"…"})`.
4. Добавить поле в правило-страж или создать аналогичный guard для нового поля.
5. Очистить `index_failures`, перезапустить сервер, перезапустить джобу
   `index-failures-watch`.
