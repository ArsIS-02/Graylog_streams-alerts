# Обновление Graylog 7.2.2 → 7.3.0-alpha.2 (09.12.2026)

Протокол обновления с полным откатом. Выполнено на redos-server.monitoring.test.

## Резервный комплект (перед обновлением)

| Что | Команда / способ | Куда |
| --- | --- | --- |
| Конфигурация (дашборды, стримы, правила, пользователи) | `mongodump --db graylog --out ~/backups/mongodump-pre-7.3.0-20261209` | 8,4 МБ |
| `/etc/graylog` (server.conf, `password_secret`, сертификаты) | `sudo tar czf ~/backups/graylog-etc-20261209.tar.gz -C /etc graylog` | 26 МБ |
| RPM для отката | `graylog-server-7.2.2-2.x86_64.rpm`, проверка `rpm -K` | `~/backups/` |
| Все индексы OpenSearch (логи, 249 ГБ) | FS-снапшот `_snapshot/pre-upgrade/snap-pre-7.3.0-20261209`, `include_global_state: true` | см. ниже |

### Снапшот OpenSearch

1. `path.repo: ["/mnt/nvme/opensearch-snapshots"]` в `opensearch.yml`, перезапуск
   (после перезапуска кластер RED 1–2 минуты — догон шардов, это норма).
2. Репозиторий: `PUT _snapshot/pre-upgrade {"type":"fs","settings":{"location":..., "compress":true}}`.
3. Снапшот: `PUT _snapshot/pre-upgrade/snap-pre-7.3.0-20261209?wait_for_completion=false`,
   контроль `_status` до `state: SUCCESS` (249 ГБ ≈ 2 часа, 38/38 шардов, 0 failures).

**Не повторять нашу ошибку:** снапшот первоначально лёг на тот же NVMe,
что и `path.data`, и поднял диск до 92 % (urgent-уведомления watermark).
После завершения снапшот перенесён на `/mnt/hdd/opensearch-snapshots`
(`rsync -a`, затем `path.repo` обновлён, OpenSearch перезапущен, репозиторий
перерегистрирован на новый путь). SELinux на HDD не мешал: служба
opensearch работает в unconfined-домене, достаточно `setfacl -m u:opensearch:x /mnt/hdd`
и `chown opensearch:` на каталог.

## Обновление

```bash
sudo systemctl stop graylog-server
sudo rpm -Uvh /tmp/graylog-server-7.3.0-3.alpha.2.x86_64.rpm
sudo systemctl start graylog-server
```

- `server.conf` сохраняется, новый образец — `server.conf.rpmnew`.
- Старт: 98 миграций STANDARD + 2 PREFLIGHT, ~60 секунд до `up and running`.
- Проверка: API `:9000` 200, веб 200, OpenSearch green, прирост документов
  в активном индексе, отсутствие ERROR в `server.log`.

## Откат (если потребуется)

```bash
sudo systemctl stop graylog-server
sudo rpm -Uvh --oldpackage ~/backups/graylog-server-7.2.2-2.x86_64.rpm
mongorestore --drop --db graylog ~/backups/mongodump-pre-7.3.0-20261209/graylog
sudo tar xzf ~/backups/graylog-etc-20261209.tar.gz -C /etc   # при порче конфигов
sudo systemctl start graylog-server
# данные логов не трогаем; при катастрофе — restore из снапшота:
# POST _snapshot/pre-upgrade/snap-pre-7.3.0-20261209/_restore
```

## Найденные при обновлении дефекты (не связаны с версией)

1. **Правило «macOS - Bi.Zone: новый элемент автозагрузки»** падало ~9 тыс. раз/сутки
   с момента создания (04.12): невалидный Lucene-запрос
   (`asep_file_path:\/Library\/...*` — wildcard после экранированных слэшей ломает
   лексер) плюс пустые `series`/`conditions`. Правило пересоздано через API 10.12
   (новый id `6b1a0ef6e0624c37fa21fa49`, источники обновлены). **Второй слой
   проблемы вскрылся уже после пересоздания:** синтаксис полуоткрытого диапазона
   `asep_file_age:<86400` корректно валидируется OpenSearch напрямую, но ломает
   PivotAggregationSearch (`query_shard_exception - Failed to parse query`,
   retry каждые 5 с). Рабочая формулировка — закрытый диапазон
   `asep_file_age:[0 TO 86400]`; диагностика по кускам: wildcard-части
   не виноваты (проверено отключением). Учесть при ревизии прочих запросов:
   `usr_tgt_id:>=500` в правиле «новый пользователь» — тот же синтаксис,
   но с нижней границей; там ошибок нет, оставлено как есть.
2. **`scheduler_triggers.job_definition_id` ≠ `_id` правила** — триггер хранит
   `ObjectId правила + 1`. При прямых правках в Mongo это легко проглядеть:
   удаление «сиротских» триггеров `…904d`/`…905a` на самом деле отключало
   расписание рабочих правил `…904c`/`…9059`. Триггеры восстановлены из дампа.
   Вывод: правила и триггеры трогать только через UI/API, прямые правки Mongo —
   последнее средство, с дампом.
3. Ошибки REST «Node cannot be found among active nodes» после перезапуска —
   устаревшая сессия браузера, лечится обновлением страницы.
4. API-токен ticketbridge (`TB_GRAYLOG_TOKEN`) к моменту обновления был
   недействителен (401) — перевыпустить при следующей ротации.

## Особенности API 7.3.0-alpha.2 (проверено 10.12)

- `POST /api/events/definitions` принимает обёртку `{"entity": {...}}` —
  без неё 400 «entity cannot be null».
- `PUT /api/events/definitions/{id}` принимает сущность напрямую, **без**
  обёртки — с обёрткой 400 «Unable to map property entity».
- Перед созданием правила из сохранённого JSON удалить `_id` и `updated_at`;
  `state: ENABLED` и `notifications` переносятся как есть, триггер
  планировщика создаётся автоматически (ид = ObjectId правила + 1).
- Полуоткрытый диапазон `:<86400` в запросе агрегации ломает Pivot-поиск
  (см. дефект №1) — использовать `[0 TO ...]`.
- Замедление правил правкой `config.execute_every_ms` в Mongo подхватывается
  планировщиком без перезапуска, но перезапуск сервиса — надёжнее.

## Состояние после (уточнено 10.12)

- Graylog 7.3.0-alpha.2, 13 инпутов, 274 event definitions, все стримы на месте.
- Уведомления (33, в т.ч. 2 urgent watermark) разобраны и очищены.
- Снапшот хранится на HDD; NVMe возвращён к ~63 %.
- Удалены 30 сиротских `scheduler_triggers` (правила удалены ранее, таймеры
  продолжали исполняться); 258 валидных триггеров сверены с `event_definitions`.
- Очищены очереди RabbitMQ коннекторов URLhaus (308 тыс.) и ThreatFox (12 тыс.)
  — самовосстановимые; очередь OTX (~484 тыс.) оставлена на дожатие.
- 8 правил стрима macOS замедлены с 5 до 15 минут для разгрузки CPU.
- Правило Bi.Zone пересоздано через API и стабильно (0 ошибок за цикл наблюдения).
