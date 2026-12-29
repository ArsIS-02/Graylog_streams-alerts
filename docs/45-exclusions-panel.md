# 45. Панель исключений детектов

> Именованные whitelist-факторы, гасящие срабатывания детектов, — без ручной
> правки запросов в интерфейсе Graylog. Код: [tools/exclusions-panel](../tools/exclusions-panel/).

## Зачем

Детект стабильно палит легитимную активность — smoke-тесты Jenkins, резервное
копирование, учётки сервисов. До панели исключение оформлялось руками в
запросе правила: правка размазана по десяткам детектов, причина гашения
терялась, откат делался из памяти. Теперь факторы оформляются именованным
исключением через веб-панель: событие с такими факторами просто не рождается,
а журнал «что погашено и почему» хранится отдельно от Graylog.

## Как работает

Исключение — набор факторов в формате `поле:шаблон` (синтаксис поисковых
запросов Graylog), по одному на строку, например `proctitle:"smk-t*"` или
`source:jenkins`. Панель дописывает в запрос детекта суффикс
`AND NOT (фактор1 OR фактор2 ...)` через Graylog API
(`PUT /api/events/definitions/{id}`):

- применение **идемпотентно** — повторное «Добавить исключение» заменяет свой
  же суффикс, чужие правки запроса не трогает;
- «Убрать все» возвращает запрос детекта в исходный вид;
- несколько исключений на один детект складываются в один суффикс;
- хранилище наборов — JSON (`knowledge/exclusions.json`), это журнал
  исключений по ID детектов, а не безымянная правка запроса.

Список детектов листается по страницам Graylog API (284 определения на
момент внедрения), есть фильтр по названию. Вход в панель — по паре
логин/пароль (сессии, `secrets.compare_digest`).

## Размещение в лаборатории

- Адрес: `https://exclusions.apps.monitoring.test/` (карточка «Исключения
  детектов» в Atrium, группа Security).
- Контейнер podman на redos-server: образ собирается из
  `tools/exclusions-panel/Containerfile`, контейнер `exclusions` живёт только
  в сети `n8n-net` (порт наружу не опубликован), наружу его отдаёт Caddy зоны
  `apps.monitoring.test`. Автозапуск — `--restart=always`.
- DNS: wildcard роутера покрывает `exclusions.apps.monitoring.test`
  (192.168.1.137), отдельная запись не нужна.
- Панель работает только с API Graylog (`GL_URL` + токен `GL_TOKEN` в
  `exclusions.env`, права 600). Других зависимостей нет.
- TLS к Graylog доверен через `lab-ca-bundle.crt` (промежуточный + корень CA
  лаборатории): Graylog не отдаёт промежуточный сертификат, проверка цепочки
  без явного bundle падает.

## Эксплуатация

Файлы на хосте (`/home/redos/exclusions-panel/`):

| Файл | Назначение |
|---|---|
| `exclusions_panel.py` | приложение Flask (источник — `tools/exclusions-panel/` этого репозитория) |
| `Containerfile` | образ `python:3.11-slim` + flask |
| `exclusions.env` | `GL_URL`, `GL_TOKEN`, `PANEL_USER`, `PANEL_PASS`, `PANEL_SECRET` |
| `knowledge/exclusions.json` | хранилище исключений по детектам |
| `lab-ca-bundle.crt` | доверенная цепочка CA лаборатории |

Пересборка после обновления кода:

```bash
cd /home/redos/exclusions-panel
podman build -t localhost/exclusions-panel:$(date +%Y%m%d) -f Containerfile .
podman rm -f exclusions
podman run -d --name exclusions --restart=always --network n8n-net \
  -e SSL_CERT_FILE=/etc/ssl/lab-ca-bundle.crt \
  -v /home/redos/exclusions-panel/knowledge:/app/knowledge:Z \
  -v /home/redos/exclusions-panel/exclusions.env:/app/exclusions.env:ro,Z \
  -v /home/redos/exclusions-panel/lab-ca-bundle.crt:/etc/ssl/lab-ca-bundle.crt:ro,Z \
  localhost/exclusions-panel:$(date +%Y%m%d)
```

Проверки в Atrium («бэкенд» и «сертификат») зелёные только в такой схеме:
бэкенд `exclusions:8791` доступен из контейнера Atrium по имени контейнера,
а проверка сертификата работает строго для доменов зоны `apps.monitoring.test`.

## Границы применения

- Исключение меняет только поисковый запрос детекта: уже созданные алерты и
  инциденты оно не трогает.
- Ошибка в шаблоне гасит больше, чем планировалось; набор стоит называть
  осмысленно («smoke-тесты Jenkins», а не «тест»).
- Ручная правка запроса детекта в интерфейсе Graylog **перезапишет** суффикс
  панели: правьте детекты через панель или заново примените исключение.

Внедрено 29.12.2026 (исторический адрес `exclusions.macminim2.local` на mDNS
Mac mini выведен из эксплуатации — панель переехала в контейнер на
redos-server). Статья в HomeWiki: «Панель исключений детектов Graylog».
