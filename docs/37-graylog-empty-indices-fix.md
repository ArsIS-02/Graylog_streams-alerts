# Graylog 7.2.2: ошибка CSV/scroll на интервале без индексов

Дата разбора и исправления в лаборатории: **04.12.2026**. Хост: `redos-server.monitoring.test`.

## Симптом

Legacy Universal Search API возвращает HTTP 500 `Unable to perform scroll search`, если CSV-запрос
обращается к абсолютному интервалу, который не пересекается ни с одним диапазоном индексов. Обычный
JSON-поиск для того же интервала возвращает HTTP 200 и `total_results: 0`.

В логе OpenSearch виден некорректный корневой запрос:

```text
Incorrect HTTP method for uri
[/?typed_keys=true&ignore_unavailable=true&expand_wildcards=open&allow_no_indices=true&scroll=1m]
and method [POST], allowed: [HEAD, DELETE, GET]
```

Это не ошибка входов, поля `timestamp`, пересчитанных диапазонов индексов или несовместимость с
«OpenSearch 3». В лаборатории установлены Graylog `7.2.2+94adc86` и OpenSearch `2.19.5`;
`storage.opensearch3` — название клиентского модуля.

## Причина

`Searches.scroll()` использует `Scroll.java`. При пустом наборе индексов безусловный вызов
`builder.index(new LinkedList<>(indices))` приводил к `POST /` вместо `POST /_search`. Обычный поиск в
`SearchesAdapterOS.search()` имеет отдельную обработку пустых `IndexRange`, а scroll-путь её не имел.
Аналогичный участок присутствовал в `PaginationOS.java`.

## Установленное исправление

В обоих классах список индексов передаётся только когда он непустой:

```java
if (!indices.isEmpty()) {
    builder.index(new LinkedList<>(indices));
}
```

Исходная версия: тег `7.2.2`, коммит `94adc868e62dcd94c0837730b7246df93fcd3879`.
Патч и регрессионные проверки находятся в
[`patches/graylog-7.2.2-empty-indices.patch`](patches/graylog-7.2.2-empty-indices.patch).
Тесты проверяют не только пустой `request.index()`, но и фактический маршрут `/_search`: одной проверки
списка недостаточно, поскольку исходный класс также мог вернуть пустой список при уже заданном корневом
маршруте.

Изменённый файл:

```text
/usr/share/graylog-server/plugin/graylog-storage-opensearch3-7.2.2.jar
```

SHA-256 до исправления:

```text
65bab04dd7af97c6b7ec3e3abd1aa655e842ae2a759bb61cd4d987378e711343
```

SHA-256 после исправления:

```text
c88e33a8423afec898469b63c9f21714c989153d4f56398b64a6b5f42c72da55
```

В JAR изменились только `Scroll.class` и `PaginationOS.class`; байткод Java 21 (major 65), как и в
исходном модуле. Локальная проверка подтвердила, что исходный байткод строит корневой endpoint, а
исправленный использует `/_search` и сохраняет непустой набор индексов.

## Проверка после установки

- CSV на относительном интервале с данными: HTTP 200, одна запрошенная строка.
- JSON на том же интервале: HTTP 200, сообщения доступны.
- CSV на абсолютном интервале `2020-01-01`—`2020-01-02` без данных: **HTTP 200, 0 строк**.
- JSON на том же пустом интервале: HTTP 200, `total_results: 0`.
- Выполнение актуального Views search: HTTP 201, ошибок выполнения нет.
- Все 13 входов доступны; 12 имеют свежие сообщения. `rule-tester` просто не получает новых событий —
  это не ошибка доставки.
- `graylog-server` и `ticketbridge`: `active`, `NRestarts=0`; новых ошибок scroll в журнале нет.
- TicketBridge: 253 модульных теста прошли. Его Graylog-выборки дополнительно переведены на явный
  `Accept: application/json`, поэтому пустой replay-интервал не приводит к потере контекста алерта.

Старый идентификатор дашборда `6aea1b5dbb96dbe508806405` больше не существует и возвращает 404;
для регрессионной проверки использовался актуальный Views dashboard из `/api/dashboards`.

## Резервная копия и откат

Оригинальный JAR сохранён на сервере:

```text
/usr/share/graylog-server/plugin/graylog-storage-opensearch3-7.2.2.jar.before-empty-indices-fix-20261204
```

Откат:

```bash
sudo systemctl stop graylog-server
sudo cp /usr/share/graylog-server/plugin/graylog-storage-opensearch3-7.2.2.jar.before-empty-indices-fix-20261204 \
  /usr/share/graylog-server/plugin/graylog-storage-opensearch3-7.2.2.jar
sudo chown root:root /usr/share/graylog-server/plugin/graylog-storage-opensearch3-7.2.2.jar
sudo chmod 0644 /usr/share/graylog-server/plugin/graylog-storage-opensearch3-7.2.2.jar
sudo systemctl start graylog-server
```

После запуска проверить HTTP API, CSV на интервале с данными, актуальный дашборд и доставку сообщений.
Откат вернёт исходный дефект пустого CSV-интервала.

## Важно при обновлении Graylog

Это локальный патч конкретного RPM `graylog-server-7.2.2-2.x86_64`. Обновление пакета может перезаписать
JAR и вернуть дефект. Не переносить старый бинарный JAR на новую версию: для неё нужно заново сверить
исходный код, собрать совместимый модуль и повторить все проверки. Перед обновлением сохранить новую
оригинальную резервную копию; не заменять её прежним бэкапом.
