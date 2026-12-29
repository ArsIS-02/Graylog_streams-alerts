# Панель исключений детектов Graylog

Именованные наборы факторов `поле:шаблон` (синтаксис поисковых запросов
Graylog), которые не должны приводить к срабатыванию детектов. Панель
дописывает в запрос детекта суффикс `AND NOT (фактор1 OR фактор2 ...)` через
Graylog API (`PUT /api/events/definitions/{id}`):

- применение идемпотентно — повторное применение заменяет свой же суффикс,
  чужие правки запроса детекта не трогает;
- «Убрать все» возвращает запрос в исходный вид;
- несколько исключений на один детект складываются в один суффикс;
- наборы хранятся в JSON-хранилище — журнал «что погашено и почему».

Подробности: [docs/45-exclusions-panel.md](../../docs/45-exclusions-panel.md).

## Конфигурация (exclusions.env)

```ini
GL_URL=https://graylog.apps.monitoring.test     # URL Graylog API
GL_TOKEN=<token>                                 # токен доступа к API
PANEL_USER=admin                                 # логин панели
PANEL_PASS=<password>                            # пароль панели
PANEL_SECRET=<hex>                               # секрет сессий Flask
```

Файл читается приложением из своего каталога, права 600.

## Запуск

Локально (разработка):

```bash
pip install flask==3.1.3
python exclusions_panel.py            # 127.0.0.1:8791
```

Контейнер podman (эксплуатация в лаборатории):

```bash
podman build -t localhost/exclusions-panel:$(date +%Y%m%d) -f Containerfile .
podman run -d --name exclusions --restart=always --network <net> \
  -e SSL_CERT_FILE=/etc/ssl/lab-ca-bundle.crt \
  -v $PWD/knowledge:/app/knowledge:Z \
  -v $PWD/exclusions.env:/app/exclusions.env:ro,Z \
  -v $PWD/lab-ca-bundle.crt:/etc/ssl/lab-ca-bundle.crt:ro,Z \
  localhost/exclusions-panel:$(date +%Y%m%d)
```

`SSL_CERT_FILE` нужен, если Graylog отдаёт цепочку без промежуточного
сертификата: тогда в `lab-ca-bundle.crt` кладут промежуточный и корень CA.
Порты наружу не публикуются — наружу сервис отдаёт reverse proxy
(`exclusions.apps.monitoring.test` через Caddy зоны лаборатории).

## Хранилище

`knowledge/exclusions.json` — исключения по ID детектов Graylog:
`{detect_id: {exclusions: [{name, factors}], applied_suffix, updated}}`.
Удаление файла не откатывает уже применённые суффиксы — откат делается кнопкой
«Убрать все» в интерфейсе.
