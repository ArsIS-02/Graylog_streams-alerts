# Troubleshooting — грабли при настройке мониторинга macOS

Здесь собраны проблемы, с которыми я столкнулся на практике, и их решения.

---

## 1. `unified.json.log` растёт бесконечно (до 14 ГБ)

**Симптом:** файл `/var/log/unified.json.log` растёт до десятков гигабайт,
диск заполняется, `log stream` пишет без остановки.

**Причина:** `log stream` пишет в файл через перенаправление stdout из
LaunchDaemon `com.user.logstream`. Штатный `newsyslog` про этот файл
ничего не знает и не ротирует его.

**Решение:** связка wrapper + newsyslog:

1. `/etc/newsyslog.d/unified.json.conf` — правила ротации (50 МБ, 7 архивов)
2. `/usr/local/bin/logstream-wrapper.sh` — перезапускает `log stream`,
   когда файл превышает порог
3. `/Library/LaunchDaemons/com.user.logstream.plist` — запускает wrapper

Файлы лежат в каталоге `macos/logstream/` этого репозитория.

**Почему wrapper:** `log stream` держит файл открытым (file descriptor).
Даже если `newsyslog` переименует файл, процесс продолжит писать
в старый inode. Единственный способ — перезапустить процесс.

---

## 2. Дубли команд в `commands.log` и в Graylog

**Симптом:** каждая команда в терминале появляется в Graylog **дважды**.

**Причина:** в `~/.zshrc` одновременно оказались **оба** варианта
логирования — через `add-zsh-hook` и через `preexec()` напрямую.

**Решение:** оставить только `add-zsh-hook`:

```bash
function log_command() {
    echo "$(date '+%Y-%m-%d %H:%M:%S') | $(whoami) | $(pwd) | $1" >> ~/.local/log/commands.log
}
autoload -Uz add-zsh-hook
add-zsh-hook preexec log_command
```

---

## 3. Kaspersky засоряет unified logs

**Симптом:** в `/var/log/unified.json.log` тысячи записей
`Sandbox: System Toolkit ...` и `Entitlement ... com.kaspersky ... is ignored`.

**Причина:** Kaspersky for Mac генерирует много сообщений
о sandbox-блокировках. Если включить `Sandbox` или `incorrect`
в `include_lines` Filebeat — поток вырастет в 10 раз без пользы.

**Решение:** не включать эти паттерны. Оставить только точные:

```yaml
include_lines:
  - 'AirDrop'
  - 'TCC'
  - 'hostNotificationUSB'
  - 'kernel panic'
  - 'SIP'
  - 'FileVault'
  - 'Gatekeeper'
```

Проверка перед добавлением нового паттерна:

```bash
sudo grep -c "паттерн" /var/log/unified.json.log*
```

Если счётчик тысяч — паттерн шумный.

---

## 4. `include_lines` — подстрочный поиск, не regex

**Причина:** `include_lines` в Filebeat — простой поиск подстроки.
Не поддерживает regex и логические операторы.

**Решение:** для сложной логики — processors с `drop_event`:

```yaml
processors:
  - drop_event:
      when:
        and:
          - contains:
              message: "Sandbox"
          - contains:
              message: "kaspersky"
```

---

## 5. macOS APFS snapshots держат "удалённые" данные

**Симптом:** удалил файл, а `df -h` показывает, что место не освободилось.

**Причина:** macOS создаёт локальные snapshots APFS (Time Machine).

**Проверка и очистка:**

```bash
tmutil listlocalsnapshots /
sudo tmutil deletelocalsnapshots /
```

---

## 6. `nc -w 1` рвёт соединение до окончания потока (BiZone)

**Симптом:** `bzt-stream.sh` завершается за 10 секунд вместо 20–25,
в Graylog ничего не приходит.

**Причина:** флаг `-w 1` в BSD `nc` (macOS) означает «закрыть
соединение после 1 секунды тишины». `bz_triage` первые 5–8 секунд
собирает данные молча, `nc` закрывается раньше.

**Решение:**

```bash
# Было
nc -G 5 -w 1 "$GRAYLOG_HOST" "$GRAYLOG_PORT"

# Стало
nc -G 5 -w 180 "$GRAYLOG_HOST" "$GRAYLOG_PORT"
```

---

## 7. Filebeat не может прочитать `audit.log` (Linux/RedOS)

**Симптом:** Filebeat запускается, но данные в Graylog не идут.

**Причина:** пользователь `filebeat` не имеет прав на
`/var/log/audit/audit.log` (владелец `root:root`, права `0600`).

**Решение:** либо запускать Filebeat от root (`User=root`
в systemd-юните), либо дать права через `setfacl`:

```bash
sudo setfacl -m u:filebeat:rx /var/log/audit/
sudo setfacl -m u:filebeat:r /var/log/audit/audit.log
```

На RedOS `setfacl` может не работать — тогда проще запускать
Filebeat от root.

---

## 8. Порт Beats input занят / не слушается

**Симптом:** Filebeat шлёт на 5040/5046, получает connection refused.

**Проверка:**

```bash
sudo ss -tlnp | grep 5044
nc -zv <graylog-ip> 5044
```

**Причина:** либо input не создан, либо SELinux блокирует bind.

**Решение:** проверить состояние input через API:

```bash
curl -s -u admin:admin -H "X-Requested-By: cli" \
  "http://localhost:9000/api/system/inputs" | python3 -c "
import json, sys
d = json.load(sys.stdin)
for inp in d.get('inputs', []):
    print(f\"{inp.get('title')}: state={inp.get('state')}, port={inp.get('attributes',{}).get('port')}\")
"
```

Если `state=FAILED` — смотреть лог:

```bash
sudo tail -50 /var/log/graylog-server/server.log | grep -iE "bind|error"
```

---

## 9. Диагностика «идут ли вообще данные?»

Три команды для быстрой проверки:

```bash
# 1. Что Filebeat отправил за последние 5 минут
sudo log show --predicate 'process == "filebeat"' --last 5m --info | \
  grep -iE "events.sent|connection|error"

# 2. Сколько в Graylog за 5 минут
curl -s "http://<graylog>:9200/graylog_0/_count?pretty" -H 'Content-Type: application/json' -d '{
  "query": {"range": {"timestamp": {"gte": "now-5m"}}}
}' | grep count

# 3. Лог Filebeat
sudo tail -20 /usr/local/filebeat/logs/filebeat.log
```

---

## 10. Алерты не создаются, список Event Definitions падает с `IOException encountered while parsing`

**Симптом:** страница Alerts → Event Definitions пустая или с ошибкой, событий нет,
в `server.log` бесконечно повторяется:

```
ERROR [EventProcessorExecutionJob] Event processor <...> failed to execute ... (retry in 5000 ms)
Caused by: UnrecognizedPropertyException: Unrecognized field "type"
  (class ...NotificationParameters$FallbackParameters)
```

**Причина:** версия Graylog в памяти не совпадает с версией, которая записала документы
в MongoDB (в нашем случае поверх пакета `rc.1` вручную подложили `graylog.jar` и
storage-плагины от `beta.3`). Один нечитаемый алерт ломает весь список.

**Проверка:**

```bash
rpm -V graylog-server                 # "S.5" у graylog.jar = файл подменён
curl -s http://<graylog>:9000/api/     # какая версия реально запущена
```

**Решение:** вернуть файлы пакета (`dnf reinstall graylog-server`, лишние jar из
`plugin/` убрать), в битых алертах сбросить `notification_parameters` в `null`
через pymongo и перезапустить Graylog.

---

## 11. `Limit of total fields [1000] has been exceeded`

**Симптом:** в System → Overview растёт счётчик failed indexing attempts,
часть сообщений и все события алертов не попадают в индекс.

**Причина:** auditd, macOS (osquery `columns_*`) и Windows (winlogbeat) пишут
в один `graylog_*` индекс, и суммарно полей больше 1000. Плюс стримы
«All events» / «All system events» были привязаны к Default index set.

**Решение:**

- отдельный index set на источник: `redos-auditd`, `macos`, `windows`;
- «All events» → `gl-events`, «All system events» → `gl-system-events`;
- ротировать наборы (System → Indices → Rotate active write index);
- при необходимости поднять лимит на текущем индексе:
  `PUT /<index>/_settings {"index.mapping.total_fields.limit": 2000}`.

---

## 12. `failed to parse field [level] of type [long] ... 'warn'`

**Причина:** одно и то же поле приходит то числом (GELF/syslog level), то строкой
(`warn` из unified log). Тип поля в индексе задаёт первый документ.

**Решение:** зафиксировать тип в Graylog (System → Indices → набор → Field types →
`level` = String) и ротировать индекс. Так же сделано для `macos_event_time`.

**Вариант, когда тип фиксировать нельзя.** Caddy пишет `log_new_expiration` то числом
(время в секундах), то строкой с датой, и числовой тип нужен для остальных документов.
Тогда строковые значения выносят в соседнее поле правилом pipeline, а числовые оставляют:

```
rule "containers: log_new_expiration в строку"
when
  has_field("log_new_expiration")
  AND NOT to_bool(regex("^[0-9]+$", to_string($message.log_new_expiration)).matches)
then
  set_field("log_new_expiration_text", to_string($message.log_new_expiration));
  remove_single_field("log_new_expiration");
end
```

Правило лежит в [graylog/pipelines](../graylog/pipelines/README.md) и подключается к pipeline
`Container logs` второй стадией.

![Баннер о неудачных попытках индексации в Graylog](images/ts-index-failures.png)
*Баннер о неудачных попытках индексации в Graylog (воссоздано по реальным данным лаборатории).*


---

## 13. После создания index set: `deflector_exists_as_index`, ротация падает

**Причина:** сообщения пришли раньше, чем Graylog создал алиас `<prefix>_deflector`,
и OpenSearch автоматически создал *индекс* с этим именем.

**Решение:** перенести документы и атомарно заменить индекс алиасом:

```bash
curl -XPOST "$OS/_reindex?refresh=true" -H 'Content-Type: application/json' \
  -d '{"source":{"index":"<prefix>_deflector"},"dest":{"index":"<prefix>_0"}}'
curl -XPOST "$OS/_aliases" -H 'Content-Type: application/json' \
  -d '{"actions":[{"remove_index":{"index":"<prefix>_deflector"}},
                  {"add":{"index":"<prefix>_0","alias":"<prefix>_deflector"}}]}'
```

Затем ротировать набор в Graylog.

---

## 14. Fluent Bit: `could not open the Journal: Permission denied (error=-13)`

**Симптом:** контейнер fluent-bit запущен, но input `systemd` падает при инициализации,
в журнале сервиса повторяется `failed initialize input systemd.0`.

**Причина:** SELinux блокирует доступ контейнера к файлам журнала. Так было на одном из
хостов РЕД ОС; на остальных с тем же конфигом проблемы не было.

**Решение:** отключить SELinux-метки только для этого контейнера:

```ini
# /etc/containers/systemd/fluent-bit.container, секция [Container]
SecurityLabelDisable=true
```

```bash
sudo systemctl daemon-reload && sudo systemctl restart fluent-bit
```

Это ослабляет изоляцию именно контейнера fluent-bit. Остальная система остаётся под SELinux.

---

## 15. Fluent Bit: `statfs /var/log/journal: no such file or directory`

**Симптом:** контейнер не стартует, `podman` пишет `Error: statfs /var/log/journal`.

**Причина:** journald на хосте работает в volatile-режиме, каталога `/var/log/journal` нет,
журнал лежит только в `/run/log/journal`.

**Решение:** читать `/run/log/journal`. В Quadlet убрать монтирование `/var/log/journal`,
в конфиге Fluent Bit заменить `Path`:

```bash
sudo sed -i '/\/var\/log\/journal:\/var\/log\/journal/d' /etc/containers/systemd/fluent-bit.container
sudo sed -i 's#/var/log/journal#/run/log/journal#' /etc/fluent-bit/fluent-bit.conf
sudo systemctl daemon-reload && sudo systemctl restart fluent-bit
```

Важно: на хостах с постоянным журналом (`/var/log/journal` есть) конфиг должен читать именно
`/var/log/journal`. Путь `/run/log/journal` там покажет только текущую загрузку, новые записи
в него не попадут.

---

## 16. Extractor ломает обработку: `Could not apply extractor ... Unrecognized token`

**Симптом:** в Graylog растёт счётчик processing errors, у сообщений поле
`gl2_processing_error: Could not apply extractor <... JSON from message ...> - Unrecognized token 'chown'`.

**Причина:** JSON-extractor применяется ко всем сообщениям входа, а строки вида
`chown: changing ownership ...` и `level=warn ...` не JSON. Ошибка разбора отмечает
сообщение, и обработка для него нарушается.

**Решение:** задать условие на extractor: тип условия **regex**, значение `^\{`.
Тогда extractor обрабатывает только сообщения, которые начинаются с `{`.

---

## 17. Regex extractor: `named capturing group is missing trailing '>'`

**Симптом:** создание extractor-а через API или UI падает с этой ошибкой.

**Причина:** имена групп в Java-регулярках допускают только латинские буквы и цифры.
`(?<chown_path>...)` с подчёркиванием не проходит.

**Решение:** `(?<chownpath>...)`. Имя группы становится именем поля в Graylog.
Тип extractor-а `key_value` в Graylog 7.2 API не существует (ошибка `No enum constant
KEY_VALUE`): для `key=value` используем regex-extractor-ы на отдельные поля.

---

## 18. OpenSearch упал: `OutOfMemoryError: Java heap space`

**Симптом:** в Graylog не работают поиск и дашборды (`Failed to obtain results`), в System →
Overview «Opensearch cluster is not available», API `/api/system/indexer/cluster/health`
отвечает 500, а `/api/system/indexer/overview` 503. Алерты при этом не приходят: Graylog не
может сообщить о собственной проблеме. `systemctl status opensearch` показывает `failed`, в
журнале:

```
java.lang.OutOfMemoryError: Java heap space
fatal error in thread [opensearch[...][search][T#1]], exiting
```

Строка `Unable to create data: File exists` рядом ни на что не влияет: OpenSearch не смог
сохранить дамп памяти.

**Причина:** кучи в 4 ГиБ (`-Xms4g -Xmx4g`) не хватило под тяжёлые запросы при непрерывной
индексации. Процесс завершился, а автоперезапуска у штатного юнита нет.

**Решение:** поднять кучу и включить автоперезапуск. Куча не больше половины оперативной
памяти и не выше примерно 31 ГиБ, остальное нужно Graylog и файловому кэшу (на нём держится
скорость поиска). На хосте с 31 ГиБ поставили 8 ГиБ:

```bash
sudo sed -i -E 's/^-Xm([sx])4g/-Xm\18g/' /etc/opensearch/jvm.options

sudo mkdir -p /etc/systemd/system/opensearch.service.d
sudo tee /etc/systemd/system/opensearch.service.d/restart.conf <<'EOT'
[Service]
Restart=on-failure
RestartSec=30
TimeoutStartSec=300
EOT
sudo systemctl daemon-reload && sudo systemctl restart opensearch
```

Проверка: `ps -o args= -C java | tr ' ' '\n' | grep -E '^-Xm[sx]'`. Процессов Java два (второй, скорее
всего, сам Graylog со своей кучей, у нас 2 ГиБ), поэтому строк с `-Xm` две пары. Кластер после запуска на
минуту-две остаётся красным, пока восстанавливается последний шард.

Перезапуск занимает минуту-две, и в это время Graylog не индексирует.

---

## 19. OpenSearch не поднимается после перезагрузки хоста

**Симптом:** после перезагрузки Graylog запускается, а OpenSearch нет, пока его не запустить
вручную. Данные OpenSearch лежат на отдельном диске (`path.data: /mnt/nvme/opensearch` в
`/etc/opensearch/opensearch.yml`).

**Причина (по времени событий; журнал той загрузки к моменту разбора уже вычистился):** у штатного
юнита нет порядка запуска относительно диска. Диск появляется в системе на 9-й секунде загрузки
и монтируется примерно на 20-й, а OpenSearch может стартовать раньше. Каталога данных ещё нет,
процесс падает, и без `Restart=` служба остаётся лежать. Сеть ни при чём: `network-online.target`
готова на 8-й секунде.

**Решение:** привязать службу к точке монтирования и к сети:

```bash
sudo tee /etc/systemd/system/opensearch.service.d/boot.conf <<'EOT'
[Unit]
After=network-online.target
Wants=network-online.target
RequiresMountsFor=/mnt/nvme/opensearch
EOT
sudo systemctl daemon-reload
systemctl show opensearch -p After -p Requires | tr ' ' '\n' | grep -E 'mnt|network'
```

В выводе должны быть `mnt-nvme.mount` и `network-online.target`. Если диск не смонтируется,
OpenSearch теперь не стартует вовсе, а не пытается создать данные на корневой файловой системе.
Это правильное поведение. Для диска в `fstab` оставьте `nofail`, чтобы хост всё же загрузился.

Проверка по-настоящему возможна только перезагрузкой: после неё
`systemctl status opensearch --no-pager | head -5` и `curl -s localhost:9200/_cluster/health?pretty`.

---

## 20. `Document contains at least one immense term` в ошибках индексации

**Симптом:** растёт счётчик failed indexing attempts (System → Overview → Indexer failures),
в тексте ошибки `immense term in field="macos_eventMessage"`, `columns` или `columns_cmdline` и
«longer than the max length 32766».

**Причина:** значение поля с типом keyword не может быть длиннее 32766 байт. Бывает у `macos_eventMessage`
в unified log macOS и у полей osquery `columns` / `columns_cmdline`: иногда приходят целые
простыни. Такой документ индекс отбрасывает целиком.

**Решение:** обрезать значение правилом pipeline до отправки в индекс. Предел с запасом на
UTF-8 (до 4 байт на символ): 6000 символов для `macos_eventMessage` и 8000 для `columns` и
`columns_cmdline`. Правила оставляют пометки `eventMessage_truncated`, `columns_truncated` и
`columns_cmdline_truncated`, чтобы обрезанные сообщения можно было найти:

```
rule "macos: обрезать слишком длинный eventMessage"
when
  has_field("macos_eventMessage")
  AND length(to_string($message.macos_eventMessage)) > 6000
then
  set_field("macos_eventMessage", abbreviate(to_string($message.macos_eventMessage), 6000));
  set_field("eventMessage_truncated", true);
end
```

Важно использовать именно имя `macos_eventMessage`: правило `macOS 01: parse Unified Log JSON`
добавляет префикс `macos_` всем полям исходного JSON. До 08.12.2026 правило ошибочно проверяло
непрефиксованное `eventMessage` и поэтому не срабатывало для Unified Log.

Все три правила и порядок подключения лежат в [graylog/pipelines](../graylog/pipelines/README.md).
`columns` и `columns_cmdline` обрабатываются в стадии 0, `eventMessage` — в **последней** стадии,
после правил, которые это поле создают или меняют.

26.11.2026 проверено реальной индексацией macOS-события с полями длиной более 9000 символов:
значения сокращены до 8000, установлены флаги усечения, новых ошибок индексации нет.

Счётчик ошибок сам не обнуляется. Старые записи хранятся в коллекции `index_failures` MongoDB (она
ограничена по размеру, поэтому со временем старые вытесняются новыми).

---

## 21. Fluent Bit работает, но контейнерных логов в Graylog нет

**Симптом:** `systemctl status fluent-bit` показывает `active (running)`, `podman logs fluent-bit`
не содержит ошибок, а свежих записей с `container_name` в Graylog нет. Соединения с портом
GELF нет: `sudo ss -tn | grep 12202` пусто. Это не значит, что с сетью что-то не так:
GELF TCP открывает соединение, только когда есть что отправить.

**Диагностика по шагам:**

```bash
# 1. Какой каталог журнала есть на хосте и в нём ли данные
ls -d /run/log/journal/*/ /var/log/journal/*/ 2>&1
# 2. Есть ли в журнале записи контейнеров
sudo journalctl -F CONTAINER_NAME | head
# 3. Сквозная проверка одной тестовой записью
printf 'MESSAGE=fluent-bit test\nCONTAINER_NAME=fbtest\n' | logger --journald
sleep 15; sudo ss -tn | grep 12202
```

Через 15 секунд должно появиться соединение, а в Graylog `container_name:fbtest` найдёт запись.
Если нашло, канал рабочий. Тогда контейнеры просто редко пишут в журнал (это нормально для
менеджеров вроде portainer), а сам Fluent Bit ни при чём.

**Причины, которые встречались:**

1. **`Path` смотрит в `/run/log/journal`, а журнал постоянный.** Шаг 1 показывает: каталог
   `/run/log/journal/*/` пуст или отсутствует, а в `/var/log/journal/*/` лежат файлы. См.
   п. 15: `Path` и том нужно поменять на `/var/log/journal`.
2. **Fluent Bit перебирает накопленный журнал с сохранённого курсора.** После перезагрузки или
   долгого простоя он читает весь журнал с места, где остановился: процессор загружен, соединения
   нет, `journal.db` обновляется. Журнал размером в несколько гигабайт на слабом хосте
   (aarch64) разбирают очень долго. Если старые данные не нужны, сбросить курсор (при
   `Read_From_Tail On` чтение начнётся с конца журнала):

   ```bash
   sudo systemctl stop fluent-bit
   sudo rm /var/lib/fluent-bit/journal.db
   sudo systemctl start fluent-bit
   ```

   Записи за пропущенный период Fluent Bit уже не отправит.

**Фиксируйте тег образа.** В Quadlet стоит `Image=...:latest` и `AutoUpdate=registry`, а при
загрузке хоста в журнале видно `image pull ... fluent-bit:latest`. Версия может смениться без
вашего ведома. В нашем случае обновление образа совпало по времени с перезагрузкой, причиной
сбоя оно не оказалось, но неожиданные смены версии лучше убрать: `Image=ghcr.io/fluent/fluent-bit:5.1.4`
и без `AutoUpdate=registry`, обновлять вручную.

---

## 22. Логи контейнеров идут через Collectors без `container_name`, алерты «тишина» срабатывают

**Симптом:** правила вида «Контейнеры: тишина — grafana» срабатывают, хотя логи контейнера в
Graylog есть. Поиск `process_name:conmon` в потоке Collectors показывает сообщения этого контейнера,
а в поле `container_name` у них пусто.

**Причина:** источник `journald` («System Journal») в флоте Collectors один на все хосты и собирает
записи журнала от приоритета info. Вывод контейнера Podman попадает в журнал от процесса
`conmon` без поля `CONTAINER_NAME`. Такие сообщения не попадают в поток **Containers**, а
правила «тишина» считают сообщения именно там по `container_name`. Если Fluent Bit на хосте
молчит, правила срабатывают, хотя через Collectors логи продолжают идти.

Если на хосте работают и Fluent Bit, и Collectors, логи контейнера приходят дважды: размеченные
(Containers) и без имени (Collectors).

**Что делать:**

- Основные правила по контейнерам строят только на потоке Containers по `container_name`, как
  сделано в главе 9. Тишина по такому правилу означает, что Fluent Bit перестал доставлять логи
  (см. п. 21), а не что контейнер
  молчит.
- Источник «System Journal» нельзя выключить целиком: пропадёт весь системный журнал. Исключить
  процесс предикатом источника мы не пробовали (а на macOS подобная правка предиката тихо
  остановила сбор, см. главу 11).
- Дубли можно отбрасывать правилом pipeline `Collector logs` по `process_name == "conmon"`, но
  только если Fluent Bit работает на **всех** хостах флота. Иначе на хостах без него контейнерные
  логи пропадут совсем. В лаборатории это правило не включено: дубли не мешают, только занимают
  место.

---

## 23. Правило pipeline не срабатывает: `matched = 0`, а `not-matched` растёт

**Симптом:** правило создано, подключено, ошибок нет (`failed = 0`), но ожидаемого поля у
сообщений не появляется. Метрики правила (способ в главе 11, «Проверка и диагностика») показывают,
что оно выполняется на каждом сообщении потока, но условие не выполняется ни разу.

**Причина:** pipeline, подключённые к одному потоку, выполняются общими стадиями: сначала стадия 0 всех
pipeline, потом стадия 1 и так далее. Если правилу нужен результат правила из другого pipeline
(например, `source`, который подставляет `collectors: hostname as source` в стадии 1), а само оно стоит в
стадии 0, то оно видит данные до обработки. В нашем случае вместо `wazuh-homelab` в `source` ещё был
IP, и проверка по Lookup Table не находила ключ.

**Решение:** поставить правило в стадию позднее той, где нужное поле готово. В примере с
[Lookup Table](../graylog/pipelines/README.md) это стадия 2. Поменять номер можно в самом
pipeline (`stage 2 match pass`); сообщения, пришедшие после правки, обрабатываются уже по новому порядку.

Это относится и к правилам внутри одного pipeline: условия правил одной стадии оцениваются до
выполнения их действий. Если второе правило читает поле, которое создаёт первое, их нужно разнести
по разным стадиям. Пример — обработка FILETIME в следующем разделе.

---

## 24. Windows `ProcessCreationTime`: `failed to parse field ... of type [date]`

**Симптом:** Sysmon-событие не индексируется, в System → Overview → Indexer failures ошибка
`failed to parse field [ProcessCreationTime] of type [date]`, а в preview значение выглядит как
`0x1dd7c882ef64f8d`.

**Причина:** Winlogbeat передаёт время создания процесса в шестнадцатеричном Windows FILETIME,
а в mapping OpenSearch поле `ProcessCreationTime` уже имеет тип `date`. HEX-строка не соответствует
ни `strict_date_optional_time`, ни `epoch_millis`, поэтому OpenSearch отбрасывает весь документ.

**Решение:** два правила из [graylog/pipelines](../graylog/pipelines/README.md), подключённые
к `Windows Logs` в разные стадии:

1. **Стадия 0 — `Windows: Preserve hex ProcessCreationTime`.** Сохраняет исходное значение в
   `win_process_creation_time_hex` и удаляет конфликтующее `ProcessCreationTime`.
2. **Стадия 1 — `Windows: Convert hex FILETIME to ISO`.** Преобразует сохранённый FILETIME и добавляет:
   - `win_process_creation_time` — ISO 8601 в UTC;
   - `win_process_creation_time_epoch_ms` — миллисекунды Unix epoch.

Исходный HEX остаётся доступным для проверки. Раздельные стадии обязательны: во второй стадии
правило уже видит поле, созданное в первой.

Проверка 26.11.2026 на реальном GELF-событии:

```text
win_process_creation_time_hex:      0x1dd7c882ef64f8d
win_process_creation_time:          2026-11-25T02:53:43.627Z
win_process_creation_time_epoch_ms: 1795575223627
ProcessCreationTime:                отсутствует
```

ISO и epoch ms совпали с независимым расчётом FILETIME, событие проиндексировалось, новых ошибок
нет. Старые записи Indexer failures этим исправлением не удаляются.

---

## 25. Keenetic сообщает об ARP-конфликте: два MAC у одного IP на хосте с Ethernet и Wi-Fi

**Симптом:** в Graylog много событий `kn_event_type:ARP_Conflict`. Keenetic пишет, что два MAC-адреса
используют один IPv4-адрес. Сообщения могут схлопываться в `Core::Syslog: last message repeated … times`.

**Сначала установить, чужие ли это MAC.** На предполагаемом хосте:

```bash
ip -br link
ip -br addr
ip route
```

Если хотя бы один MAC не принадлежит известному хосту, это не описанный ниже бытовой ARP-flux:
нужно искать второе устройство и расследовать возможную подмену ARP. Настройку из этого раздела
применять не следует.

**Причина в подтверждённом случае:** на одном Linux-хосте одновременно подняты Ethernet и Wi-Fi
в одной подсети, у интерфейсов разные IP. При `arp_ignore=0` интерфейс может отвечать на ARP-запрос
об адресе другого интерфейса того же хоста. Роутер видит один IP то с одним, то с другим MAC и
справедливо сообщает о конфликте. Это не обязательно атака, но исключение адреса из алерта лишь
скрывает шум и не устраняет причину.

Проверить исходные значения:

```bash
sysctl net.ipv4.conf.all.arp_ignore \
  net.ipv4.conf.end0.arp_ignore \
  net.ipv4.conf.wlan0.arp_ignore
```

**Решение для `end0` + `wlan0`:** разрешить каждому интерфейсу отвечать только на запросы адресов,
назначенных именно ему. Не менять глобальный `all.arp_ignore`: точечной настройки достаточно, и она
не затрагивает остальные интерфейсы.

```bash
sudo tee /etc/sysctl.d/99-redosrp16-arp.conf >/dev/null <<'EOF'
# Каждый интерфейс отвечает только на ARP-запросы своих адресов.
net.ipv4.conf.end0.arp_ignore = 1
net.ipv4.conf.wlan0.arp_ignore = 1
EOF

sudo sysctl -w net.ipv4.conf.end0.arp_ignore=1
sudo sysctl -w net.ipv4.conf.wlan0.arp_ignore=1
```

Имена интерфейсов и имя файла подставьте свои. IP-адреса, маршруты и NetworkManager-подключения
этим не меняются; перезагрузка и переподключение не нужны. Файл сохраняет настройку для последующих
загрузок, но после ближайшей плановой перезагрузки значения стоит проверить повторно.

**Проверка с другого Linux-хоста той же подсети:** `arping` должен получать для каждого IP ответы
только от MAC соответствующего интерфейса, без чередования MAC:

```bash
sudo arping -c 4 -w 6 -I <интерфейс_проверяющего> <IP_проводного>
sudo arping -c 4 -w 6 -I <интерфейс_проверяющего> <IP_Wi-Fi>
ping -c 2 <IP_проводного>
ping -c 2 <IP_Wi-Fi>
```

В Graylog проверить прекращение новых событий запросом `kn_event_type:ARP_Conflict`. Учитывать
задержку доставки syslog: сравнивать время последнего события с моментом изменения. Старые записи
из истории это исправление не удаляет.

03.12.2026 в лаборатории оба MAC оказались локальными интерфейсами `end0` и `wlan0` одного хоста.
После установки `arp_ignore=1` на каждый из четырёх ARP-запросов к обоим адресам пришло по четыре
ответа только от ожидаемого MAC, ICMP-потерь не было, новых `ARP_Conflict` после изменения не появилось.
Перезагрузка не выполнялась.

**Откат:** удалить добавленный файл и вернуть исходные значения (в описанном случае `0`):

```bash
sudo rm /etc/sysctl.d/99-redosrp16-arp.conf
sudo sysctl -w net.ipv4.conf.end0.arp_ignore=0
sudo sysctl -w net.ipv4.conf.wlan0.arp_ignore=0
```

---

## 26. Поле есть в сообщении, но поиск по нему не находит события (win_command_line, win_image)

**Симптом:** в таблице результатов поиска поле (например, `win_command_line` из Sysmon) отображается
и заполнено, но запрос `win_command_line:*powershell*` возвращает 0 результатов. Детект-правило,
построенное на таком поле, молчит, хотя события приходят.

**Причина:** не все поля, которые пайплайн Illuminate/экстрактор пишет в сообщение, попадают
в поисковый индекс как запрашиваемые. Часть полей хранится только для отображения. Проверено на
Graylog 7: `win_event_id:1` (точное совпадение) работает, а `win_image` и `win_command_line`
с wildcard — нет, при этом полнотекстовый `message:powershell` те же события находит.

**Диагностика за минуту:**

```
# молчит, хотя события есть:
source:"W11-Desktop" AND win_command_line:*powershell*     → 0
# рабочая альтернатива:
source:"W11-Desktop" AND win_event_id:1 AND message:powershell  → >0
```

**Решение для event definitions и saved searches:** матчить текст команды по полю `message`,
а точность давать полем-идентификатором события. Рабочий шаблон детекта encoded PowerShell:

```
win_event_id:1 AND message:(powershell OR pwsh) AND message:(enc OR ec OR encodedcommand)
```

В `field_spec` определения шаблоны `${source.win_command_line}` продолжают работать: поле
не ищется, но из сообщения извлекается и в алерт попадает.

**Известное ограничение:** короткий флаг `-e` отдельным токеном слишком общий и сознательно
не покрывается (как и в правилах SOCFortress).

**Протокол кейса (05.12.2026):** первое определение «Windows - Encoded PowerShell (T1059.001)»
на `win_command_line` молчало ровно по этой причине; вскрыто ручной валидацией маркером
(`powershell -EncodedCommand <base64 UTF-16LE>` на W11-Desktop). После перевода запроса на
`message:` алерт дошёл до IRIS за ~7 минут end-to-end (алерт #1901).

---

## 27. После обновления MongoDB Graylog отдаёт HTTP 500: SELinux блокирует `/etc/mongod.conf`

**Симптомы:** интерфейс Graylog частично открывается, но поиск и дашборды возвращают
`Internal Server Error`. В ответе API видны `MongoTimeoutException`, `localhost:27017` и
`ConnectException`. `graylog-server` формально `active`, а `mongod` — `failed`. В журнале MongoDB:

```text
Error opening config file: Permission denied
```

**Причина подтверждённого случая:** обновление `mongodb-org-*` с 7.0.43 до 7.0.48 перезапустило
службу. Локальное правило `semanage fcontext` закрепляло за `/etc/mongod.conf` контекст
`container_file_t`, поэтому процесс `mongod_t` не смог открыть конфигурацию. Graylog продолжал
работать, но без MongoDB не мог выполнять поисковые и другие запросы к API. OpenSearch при этом
был `green` и не являлся причиной сбоя.

Права DAC `root:root 0644` были корректными. Проверка `sudo -u mongod test -r /etc/mongod.conf`
может ввести в заблуждение: она не воспроизводит SELinux-домен службы. Нужно смотреть контексты.

**Диагностика:**

```bash
systemctl status mongod graylog-server opensearch --no-pager -l
sudo journalctl -u mongod -n 80 --no-pager
sudo tail -n 100 /var/log/graylog-server/server.log

ls -lZ /etc/mongod.conf
matchpathcon /etc/mongod.conf
sudo semanage fcontext -l -C | grep '^/etc/mongod.conf'

curl -s http://127.0.0.1:9200/_cluster/health?pretty
sudo dnf history
```

Если фактический и назначаемый контекст — `container_file_t`, а в локальных правилах есть
`/etc/mongod.conf`, причина подтверждена. Правила для других файлов менять не нужно.

**Решение:** удалить только ошибочное локальное переопределение, вернуть штатный контекст `etc_t`
и запустить MongoDB:

```bash
sudo semanage fcontext -d /etc/mongod.conf
sudo restorecon -F -v /etc/mongod.conf

ls -lZ /etc/mongod.conf
matchpathcon /etc/mongod.conf

sudo systemctl start mongod
systemctl is-active mongod graylog-server opensearch
sudo ss -tlnp | grep ':27017'
```

Флаг `-F` важен: без него `restorecon` может оставить прежний настраиваемый тип и вывести
`not reset as customized by admin`. После исправления `matchpathcon` и `ls -lZ` должны показывать
`etc_t`. Содержимое `/etc/mongod.conf`, права `0644` и владелец `root:root` не меняются.

Не отключайте SELinux глобально и не назначайте права `0777`: это не устраняет ошибочную метку
и ослабляет защиту. Перезапуск Graylog и OpenSearch обычно не нужен — после появления MongoDB
Graylog восстанавливает соединения сам. Откат обновления пакетов также не требуется.

**Проверка восстановления:**

1. Все три службы возвращают `active`, порт `27017` слушается.
2. `curl -s http://127.0.0.1:9200/_cluster/health?pretty` показывает `green` или восстанавливающийся
   кластер без нераспределённых шардов.
3. `https://graylog.apps.monitoring.test/system/notifications` открывается без HTTP 500.
4. Поиск `*` за последние 5 минут и поиск хотя бы одного используемого event definition выполняются.
5. В новых строках `/var/log/graylog-server/server.log` больше нет `MongoTimeoutException`.

Старое системное уведомление Graylog может остаться на странице: оно не доказывает, что сбой
продолжается. Перед удалением сверьте его время и описание с периодом недоступности MongoDB.

**Протокол кейса (05.12.2026):** обновление пакетов началось в 12:10, `mongod` завершился с ошибкой
в 12:13:37. После удаления локального правила и `restorecon -F` MongoDB запустилась в 12:20:23.
API уведомлений и интерфейс стали отвечать HTTP 200, обычный поиск и запрос правила macOS выполнились
успешно, OpenSearch оставался `green`. Graylog и OpenSearch не перезапускались, пакеты не откатывались.
