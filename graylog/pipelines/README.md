# Правила pipeline

Правила, которые в лаборатории работают на сервере Graylog 7.2.2. Здесь они лежат файлами,
чтобы их можно было восстановить на новом сервере и не вспоминать, что где менялось.

Текст каждого правила в этом каталоге совпадает с боевым. Сверено с работающим Graylog.

## Что внутри

| Файл | Правило | Зачем | Pipeline, стадия |
|---|---|---|---|
| `collectors-drop-kaspersky-flow-noise.rule` | `collectors: drop kaspersky flow noise` | Отбрасывает шум сетевого расширения Касперского на Маках (глава 11) | `Collector logs`, стадия 0 |
| `collectors-hostname-as-source.rule` | `collectors: hostname as source` | Короткое имя хоста вместо IP в `source` (глава 11) | `Collector logs`, стадия 1 |
| `containers-normalize-fields.rule` | `containers: normalize fields` | `CONTAINER_NAME` → `container_name`, `container_id`, `image_name` (глава 8) | `Container logs`, стадия 0 |
| `containers-log-new-expiration-text.rule` | `containers: log_new_expiration в строку` | Caddy шлёт дату строкой, а в индексе поле `long`: документ отбрасывается ([troubleshooting, п. 12](../../docs/troubleshooting.md)) | `Container logs`, стадия 1 |
| `keenetic-lockout-ban-ip.rule` | `keenetic: lockout ban IP` | Достаёт IP, действие и службу из бана Keenetic (`kn_ban_ip`, `kn_lockout_action`, `kn_lockout_service`), глава 19 | pipeline разбора Keenetic, до Geo-Location Processor |
| `trafficlens-ioc-keenetic-ban-ip.rule`, `trafficlens-ioc-linux-login-src-ip.rule`, `trafficlens-ioc-windows-src-ip.rule` | `trafficlens: ioc …` | Сверяют `kn_ban_ip`, `src_ip` и `IpAddress` с базой IOC TrafficLens (таблица `trafficlens-iocs`, адаптер DSV по HTTP), ставят `tl_ioc_hit`, `tl_ioc_ip`, `tl_ioc_info`; глава 20 | отдельный pipeline `trafficlens: ioc match`, стадия после разбора полей; потоки `Syslog Logs`, `RedOS auditd Logs`, `WindowsLogs` |
| `inventory-host-os-hostdeck.rule`, `inventory-host-os-homerepo.rule`, `inventory-host-profile.rule`, `inventory-windows-src-host-hostdeck.rule`, `inventory-windows-src-host-homerepo.rule` | `inventory: …` | Подставляют `host_os`, `host_profile` и `src_host` из инвентаря HostDeck и HomeRepo (таблицы `hostdeck-*`, `homerepo-*`, DSV по HTTP), только если ручные справочники молчат; глава 21 | отдельный pipeline `inventory: fallback`, стадии 3 (HostDeck) и 4 (HomeRepo); те же потоки, что у `homelab: host info` |
| `lookup-trusted-hosts-flag.rule` | `homelab: пометить доверенные хосты` | Ставит `trusted_host=true`, если хост есть в Lookup Table (см. ниже) | отдельный pipeline `homelab: trusted hosts`, стадия 2, поток Collectors |
| `macos-truncate-cmdline.rule` | `macos: обрезать слишком длинный cmdline` | Командная строка osquery длиннее 32766 байт отбрасывается индексом ([п. 20](../../docs/troubleshooting.md)) | `macOS Log Processing`, стадия 0 |
| `macos-truncate-columns.rule` | `macos: обрезать слишком длинный columns` | То же для исходного поля `columns`; ставит `columns_truncated=true` ([п. 20](../../docs/troubleshooting.md)) | `macOS Log Processing`, стадия 0 |
| `macos-truncate-eventmessage.rule` | `macos: обрезать слишком длинный eventMessage` | То же для `macos_eventMessage`, который создаёт парсер Unified Log; ставит `eventMessage_truncated=true` ([п. 20](../../docs/troubleshooting.md)) | `macOS Log Processing`, стадия 2, в конце |
| `windows-preserve-process-creation-time.rule` | `Windows: Preserve hex ProcessCreationTime` | Сохраняет HEX FILETIME в `win_process_creation_time_hex` и убирает конфликт с date mapping ([п. 24](../../docs/troubleshooting.md)) | `Windows Logs`, стадия 0 |
| `windows-convert-filetime-iso.rule` | `Windows: Convert hex FILETIME to ISO` | Добавляет ISO UTC и epoch ms, сохраняя исходный HEX ([п. 24](../../docs/troubleshooting.md)) | `Windows Logs`, стадия 1 |

Базовые правила Маков (`macOS 00` … `macOS 08`), остальные правила Windows, Keenetic и FreeIPA
сюда не входят: они описаны в главах 3, 5 и 6, а правила `collectors: source <имя Мака>`
привязаны к идентификатору агента и у каждого свои.

## Как восстановить

1. Если нужно, пересобрать `rules.json` из файлов (первая строка `// description: ...`
   становится описанием правила, в источник она не попадает):

   ```bash
   python3 build_rules_json.py
   ```

2. Открыть Graylog в браузере (залогиниться), F12 → Console. Вставить `import-rules.js` целиком,
   затем `const SPEC = [...];` с содержимым `rules.json`.

3. Сначала пробный запуск, он ничего не записывает и показывает, что будет создано,
   обновлено или останется как есть:

   ```js
   await importRules(SPEC, {dryRun: true})
   ```

   Если Graylog открыт не с корня (`https://host/graylog/`), добавить `{base: '/graylog'}`.

4. Запись:

   ```js
   await importRules(SPEC)
   ```

   Правила находятся по названию. Если правило с таким названием есть, оно обновляется, если
   текст совпадает, остаётся без изменений.

5. Подключить правила к стадиям pipeline вручную: **System → Pipelines → нужный pipeline →
   Edit → Add new stage / rule**. Стадии из таблицы выше.

Скрипт нарочно не трогает сами pipeline. Запись pipeline через API заменяет его целиком и
стирает стадии, которых нет в теле запроса (см. главу 11, «Грабли», п. 4).

## HostDeck maintenance для availability

Правило [`rules/availability-hostdeck-maintenance.rule`](rules/availability-hostdeck-maintenance.rule)
и отдельный pipeline `hostdeck: availability maintenance` добавляют только в явно
распознанные availability-сообщения поля `maintenance_active`,
`maintenance_until` и `maintenance_reason`. Это Zabbix `PROBLEM`, heartbeat
HostDeck/HomeRepo, HomeRepo `agent_silent` и сообщения `Cannot contact any KDC`.
Для `agent_silent` ключ lookup — `hr_agent_name`, потому что `source` у такого
сообщения обозначает саму панель. Security-сообщения не изменяются.

Две lookup tables, `hostdeck-maintenance-until` и `hostdeck-maintenance-reason`,
читают CSV HostDeck через свои HTTP DSV adapters с общим кэшем. Секретный URL
остаётся в переменной окружения и не выводится скриптом. Истёкшее окно HostDeck
экспортирует как `until=0`.

Синхронизатор [`sync_availability_maintenance.py`](sync_availability_maintenance.py)
создаёт cache, adapters, tables, rule и pipeline, подключает pipeline к выбранным
потокам и добавляет maintenance-поля только в перечисленные event definitions.
Существующие `pipeline_ids`, query, key_spec, notifications, priority и state
сохраняются. У aggregation-правила Zabbix поля добавляются и в `group_by`, и в
`field_spec`. Перед записью создаётся частный backup в
`~/graylog-maintenance-backups/<timestamp>/before.json`.

```bash
export GRAYLOG_URL='http://127.0.0.1:9000'
export GRAYLOG_TOKEN='<access-token>'
export HOSTDECK_CSV_URL='http://127.0.0.1:8080/api/export/hosts.csv?token=<export-token>&key=name&header=0'
export MAINTENANCE_STREAM_IDS='stream-zabbix,stream-hostdeck,stream-homerepo,stream-auditd'
export MAINTENANCE_DEFINITION_IDS='definition-kdc,definition-agent-silent,definition-homerepo-degradation,definition-hostdeck-degradation'
export ZABBIX_DEFINITION_ID='definition-zabbix-problem'
python3 sync_availability_maintenance.py          # обязательный dry-run
python3 sync_availability_maintenance.py --apply  # backup и запись
```

ID и имена выше вымышленные. Проверено на Graylog 7.2.2: pipeline создаётся с
обязательным `source`, подключение выполняется через
`/api/system/pipelines/connections/to_stream`, правило дополнительно проходит
штатный parser. Lookup обновляется примерно раз в 60 секунд.

**Ограничение silence.** У события «тишины» нет исходного heartbeat, поэтому
pipeline не может восстановить hostname. Такие definition_id обогащаются позже в
TicketBridge по отдельной явной карте fallback hostname. Агрегированные алерты
нескольких хостов нельзя привязывать к одному окну. Pipeline добавляет только
контекст и не скрывает алерты. Во втором этапе TicketBridge/IRIS при активном окне
подавляется только email `alert_created`; алерт, severity/status и in-app
уведомление сохраняются. Мгновенные email Graylog у выбранных availability-правил
отключены отдельным проверяемым `sync_graylog_mail.py`; webhook и дайджесты
сохраняются.

## Порядок внутри стадии

- Правила, меняющие поле (`abbreviate`, `set_field`), ставят **после** тех, что это поле
  создают. Обрезку `eventMessage` поэтому поставили в последнюю стадию macOS-pipeline.
- Если правило читает поле, созданное другим правилом, одной стадии недостаточно: условия всех
  правил стадии оцениваются до выполнения их действий. Поэтому сохранение Windows FILETIME находится
  в стадии 0, а преобразование в ISO — в стадии 1.
- Режим стадии (`match all`, `match either`, `match pass`) определяет только то, перейдёт ли
  обработка к следующей стадии. Правила, у которых условие сработало, выполняются в любом
  режиме. В лаборатории `Container logs` и `macOS Log Processing` работают в режиме `either`,
  `Collector logs` в режиме `pass`.

## Списки исключений: Lookup Tables

Проверено на Graylog 7.2.1. Идея: не перечислять хосты `OR`-цепочкой в запросе каждого алерта, а
держать список в одном файле. Правило pipeline помечает сообщения от хостов из списка, а запрос
алерта исключает помеченные: `... AND NOT trusted_host:true`.

**Что умеет и чего не умеет.** Таблица ищет по **точному совпадению ключа** (регистр не важен, если
включён `case_insensitive_lookup`). Это подходит для имён хостов, IP и пользователей. Подстроки
в тексте сообщения она не заменяет: список вида `message:("hostdeck.apps.monitoring.test" OR ...)`
в запросе так и остаётся запросом.

**Как собрано в лаборатории:**

1. Файл списка на сервере Graylog ([`lookups/trusted-hosts.csv.example`](lookups/trusted-hosts.csv.example)),
   команды создания в начале `import-lookup.js`. Ключи: короткие имена, какими их видит `source`
   у сообщений Collectors. Правка `server.conf` (`allowed_auxiliary_paths`) в нашей установке не
   понадобилась.
2. Кэш, адаптер и таблица `homelab-trusted-hosts`: `import-lookup.js` (так же, как `import-rules.js`:
   сначала `{dryRun: true}`).
3. Правило `homelab: пометить доверенные хосты` ([`rules/lookup-trusted-hosts-flag.rule`](rules/lookup-trusted-hosts-flag.rule))
   в **отдельном** pipeline `homelab: trusted hosts`, стадия 2, подключённом к потоку Collectors
   (рядом с `Collector logs`, а не вместо него).
4. Проверка: запрос к таблице
   `/api/system/lookup/tables/homelab-trusted-hosts/query?key=server` возвращает `trusted`, для
   неизвестного хоста значение пустое; в поиске `trusted_host:true`.

**Почему стадия 2.** Pipeline, подключённые к одному потоку, выполняются общими стадиями:
сначала стадия 0 всех pipeline, потом стадия 1 и так далее. Имя хоста в `source` подставляет
`collectors: hostname as source` в стадии 1 pipeline `Collector logs`. В стадии 0 правило видело ещё
IP и не срабатывало ни разу: метрики показали `matched = 0` при растущем `not-matched` (за несколько
минут 2568). После переноса в стадию 2 все новые сообщения двух хостов получили метку, а другие
хосты нет. Метрики правила см. в главе 11, раздел «Проверка и диагностика».

**Что не сделано.**

- Ни одно определение события пока не использует `trusted_host`: в запросы алертов
  `AND NOT trusted_host:true` не добавлялось.
- Контейнерные логи из Fluent Bit (поток Containers) не помечаются. Для них в `source`
  полное имя (`host.monitoring.test`), поэтому в списке нужны ключи с полными именами, а pipeline нужно
  подключить и к этому потоку. Не проверялось.
- Правка файла списка после создания адаптера не проверялась: адаптер перечитывает файл раз в
  `check_interval` (в нашей настройке 60 секунд).

## Справочники Windows: коды событий и типы входа

Таблицы, которые делают алерты и дашборды читаемыми: вместо `4625` в событии появляется
`event_name = Неудачная попытка входа`, вместо `LogonType 10` поле `logon_type_name = RemoteInteractive (RDP)`.

| Таблица | Файл | Ключ → значение | Правило pipeline | Поле в сообщении |
|---|---|---|---|---|
| `homelab-windows-events` | [`lookups/windows-events.csv`](lookups/windows-events.csv) | EventID → название (Security, Sysmon, PowerShell, службы) | `homelab: windows event_name` | `event_name` |
| `homelab-windows-logon-types` | [`lookups/windows-logon-types.csv`](lookups/windows-logon-types.csv) | LogonType → смысл | `homelab: windows logon_type_name` | `logon_type_name` |

**Как поставить.**

1. Скопировать CSV на сервер Graylog и создать таблицы: команды и запуск в начале
   [`import-lookup-tables.js`](import-lookup-tables.js) (сначала `{dryRun: true}`).
2. Загрузить правила: `python3 build_rules_json.py`, затем `import-rules.js` (см. «Как восстановить»).
3. Создать **отдельный** pipeline `homelab: windows enrichment` (как для `trusted hosts`: запись
   pipeline через API заменяет его целиком), стадия 0, оба правила, и подключить его к потоку
   `WindowsLogs` рядом с `Windows Logs`. Проверено по живым событиям 4625: поля
   `winlogbeat_winlog_event_id` и `winlogbeat_winlog_event_data_LogonType` есть сразу, значения
   строковые (`"4625"`, `"3"`), поэтому порядок стадий не важен. Нормализованное `win_event_id`
   (его ставит ваш pipeline) тоже содержит код, но зависит от стадий, поэтому правила берут исходное поле.
4. Проверка: `/api/system/lookup/tables/homelab-windows-events/query?key=4625` возвращает
   «Неудачная попытка входа»; в поиске `event_name:"Неудачная попытка входа"`.

**Ограничения.** Ключ только по коду, без учёта канала: коды Sysmon (1–25) и Security (4xxx)
не пересекаются, но у других каналов бывают свои коды, которых в таблице нет. Для них поле не
добавляется. Новые коды добавляются строкой в CSV, адаптер перечитывает файл раз в минуту.

## Справочники для всех потоков

Данные собраны по живому Graylog (7 дней): какие `source` есть в каждом потоке, какие `level`,
`facility`, `type`, `kn_event_type`, `Status`/`SubStatus` встречаются. Все таблицы создаёт один скрипт
[`import-lookup-tables.js`](import-lookup-tables.js), CSV лежат в [`lookups/`](lookups/).

| Таблица | Ключ → значение | Правило (поле в сообщении) | Куда подключать |
|---|---|---|---|
| `homelab-windows-events` | EventID → название | `homelab: windows event_name` (`event_name`) | `WindowsLogs` |
| `homelab-windows-logon-types` | LogonType → смысл | `homelab: windows logon_type_name` (`logon_type_name`) | `WindowsLogs` |
| `homelab-windows-status` | Status/SubStatus → причина отказа | `homelab: windows fail_reason` (`fail_reason`, для 4625) | `WindowsLogs` |
| `homelab-ip-names` | IP → имя хоста | `homelab: windows src_host` (`src_host`) | `WindowsLogs` |
| `homelab-subnets` | IP → сеть (поиск по CIDR) | `homelab: windows src_zone` (`src_zone`) | `WindowsLogs` |
| `homelab-host-roles` | `source` → роль хоста | `homelab: host_role` (`host_role`) | все потоки с хостами |
| `homelab-host-os` | `source` → ОС | `homelab: host_os` (`host_os`) | все потоки с хостами |
| `homelab-syslog-severity` | `level` 0–7 → emergency … debug | `homelab: level_name` (`level_name`) | `FreeIPA Logs`, `Syslog Logs`, `Containers` |
| `homelab-auditd-types` | `type` → описание записи | `homelab: auditd type_name` (`type_name`) | `RedOS auditd Logs` |
| `homelab-keenetic-events` | `kn_event_type` → название | `homelab: keenetic kn_event_name` (`kn_event_name`) | `Syslog Logs` |
| `homelab-collector-agents` | `agent_id` → имя хоста | `collectors: source from agent_id` | **не подключено** (см. ниже) |
| `hostdeck-host-os`, `hostdeck-host-profile`, `hostdeck-ip-names` | имя → ОС, профиль; адрес → имя (HostDeck, DSV по HTTP, раз в 15 мин) | `inventory: …` | глава 21 |
| `homerepo-host-os`, `homerepo-ip-names` | имя → ОС; адрес → имя (HomeRepo, DSV по HTTP, раз в 15 мин) | `inventory: …` | глава 21 |
| `trafficlens-iocs` | адрес или домен → описание IOC (DSV по HTTP из TrafficLens, раз в час) | `trafficlens: ioc …` (`tl_ioc_hit`, `tl_ioc_info`) | `Syslog Logs`, `RedOS auditd Logs`, `WindowsLogs`; глава 20 |

**Три отдельных pipeline**, чтобы не трогать существующие (запись pipeline через API заменяет его
целиком и стирает стадии):

1. `homelab: windows enrichment`, стадия 0, правила `windows event_name`, `logon_type_name`,
   `fail_reason`, `src_host`, `src_zone`; поток `WindowsLogs`.
2. `homelab: host info`, **стадия 2** (имя хоста в `source` для Collectors ставится в стадии 1),
   правила `host_role` и `host_os`; потоки `Collectors`, `MacOS Logs`, `BiZone_macOS`, `Containers`,
   `FreeIPA Logs`, `RedOS auditd Logs`, `Syslog Logs`, `WindowsLogs`.
3. `homelab: syslog enrichment`, стадия 0, правила `level_name`, `auditd type_name`,
   `keenetic kn_event_name`; потоки `FreeIPA Logs`, `Syslog Logs`, `Containers`, `RedOS auditd Logs`.
   Правила не мешают друг другу: каждое срабатывает только при своём поле.

**Что в данных.**

- В `Collectors` 11 агентов, их `agent_id` → имя лежат в `homelab-collector-agents.csv`. Таблицу и
  правило `collectors: source from agent_id` можно использовать вместо отдельных правил
  `collectors: source <имя Мака>`, но сейчас они не подключены: замена потребует убрать старые правила.
- `Containers` присылает `source` с доменом (`server-01.example.test`), поэтому в таблицах хостов
  есть оба варианта имени.
- `facility` в `FreeIPA Logs` и `Syslog Logs` уже текстовый (`system daemon`, `user-level`), для него
  таблица не нужна. `level` числовой, для него `homelab-syslog-severity`.
- `homelab-subnets` использует поиск по CIDR (`cidr_lookup`), диапазоны в нём не пересекаются.

**Инвентарь.** Роли, ОС и IP в `homelab-host-roles.csv`, `homelab-host-os.csv` и `homelab-ip-names.csv`, а также
подсети и `agent_id` в репозитории даны примерами на вымышленных данных (адреса из RFC 5737, имена `*.example.test`,
см. [`lookups-example/`](lookups-example/README.md)); замените их своими устройствами. Новое устройство добавляется
строкой в CSV, адаптер перечитывает файл раз в минуту. Подсети в `homelab-subnets.csv` не должны пересекаться.

## Один хост, два имени источника

Поле `source` у одного и того же хоста может отличаться в зависимости от канала:

| Канал | Что в `source` | Пример |
|---|---|---|
| Collectors | короткое имя (правило `collectors: hostname as source`) | `wazuh-homelab` |
| Fluent Bit → GELF | полное имя из `HOSTNAME` | `wazuh-homelab.monitoring.test` |

Из-за этого запрос `source:wazuh-homelab` не находит контейнерные логи, а запрос по полному
имени не находит логи агента. Если нужно одно имя, добавьте такое же правило в pipeline
`Container logs`. В лаборатории это не включено: на полное имя завязаны существующие запросы,
дашборды и группировки алертов по `source`, и менять их все разом без проверки не стали.
