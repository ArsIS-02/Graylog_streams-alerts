# Глава 43. Promtail, Observium и точечное снижение шума правил

> Разбор трёх независимых проблем 19 декабря 2026 года: Promtail на `redos-raspi`
> перезапускался из-за недоступной конфигурации, Observium на `homelab` возвращал
> HTTP 500 из-за DNS внутри Podman, а три правила Graylog создавали ложные срабатывания
> на штатную активность Microsoft AutoUpdate и SELinux. Все изменения сначала проверены
> на фактических событиях, резервные копии сохранены.

## 1. Promtail: конфигурация была недоступна внутри контейнера

Systemd-юнит монтировал `/home/user/monitoring/promtail-config.yml` без SELinux-метки
для контейнера. В журнале повторялась ошибка `Unable to parse config`, контейнер
перезапускался и порождал поток одинаковых сообщений.

В `/etc/systemd/system/promtail.service` монтирование изменено на `:Z,ro`, а между
перезапусками добавлена пауза:

```ini
[Service]
ExecStart=/usr/bin/podman run --name promtail --replace --network host \
  -v /var/log:/var/log \
  -v /home/user/monitoring/promtail-config.yml:/etc/promtail/config.yml:Z,ro \
  docker.io/grafana/promtail:latest -config.file=/etc/promtail/config.yml
ExecStop=/usr/bin/podman stop -t 10 promtail
ExecStopPost=/usr/bin/podman rm -f promtail
Restart=always
RestartSec=5s
```

Резервная копия: `/etc/systemd/system/promtail.service.bak-20261219-1748`.
После `systemctl daemon-reload` и перезапуска юнита проверено:

- состояние `active/running`, `NRestarts=0`;
- endpoint метрик возвращает HTTP 200;
- новых ошибок `Unable to parse config` нет;
- объём снизился с **83 531 сообщения** до **158 сообщений за 5 минут**.

Оставшееся предупреждение не связано с этой ошибкой: текущий образ Promtail собран без
поддержки чтения systemd journal. Файловые логи при этом обрабатываются. Если нужен
journal, потребуется образ с соответствующей поддержкой либо отдельный сборщик.

## 2. Observium: приложение не разрешало имя `db`

HTTP 500 был следствием проблемы name resolution, а не повреждения базы. В rootful
Podman `aardvark-dns` не возвращал приложению адрес контейнера MariaDB по имени `db`,
хотя подключение к MariaDB по IP работало.

Последовательно перезапущены `observiumdb`, затем `observiumapp`. Том базы данных не
пересоздавался и не очищался. После перезапуска `db.dns.podman` разрешался в
`10.89.2.4`, подключение по имени успешно, локальный и внешний Observium возвращали
HTTP 200.

Резервная копия compose-файла перед разбором:
`/opt/monitoring/observium/docker-compose.yml.bak-dns-20261219-1750`.

Проверка после аналогичного сбоя:

```bash
podman exec observiumapp getent hosts db.dns.podman
podman restart observiumdb
podman restart observiumapp
curl -sS -o /dev/null -w '%{http_code}\n' "$OBSERVIUM_URL"
```

В `OBSERVIUM_URL` нужно подставить фактический локальный или внешний адрес Observium.
Сам по себе HTTP 200 после перезапуска проверяется вместе с разрешением имени и
подключением к MariaDB: один только код ответа не доказывает исправность всей цепочки.

## 3. Три правила Graylog: сначала dry-run, затем изменение

Перед изменением для старого и нового запроса посчитано число совпадений за одинаковые
последние 24 часа. Это позволило оценить эффект без отключения детектов.

| Правило | ID | Совпадения до | Совпадения после | Что осталось |
|---|---|---:|---:|---|
| macOS — Bi.Zone: новый элемент автозагрузки | `6b1a0ef6e0624c37fa21fa49` | 74 | 0 | Штатные Microsoft helper/agent исключены |
| AUDIT — Изменение расписаний cron | `6af0c55d61b983feab6a566b` | 315 | 47 | Реальные события cron/Webmin сохранены |
| LNX — Обход политики SELinux | `6ae6cc6cbb96dbe5087b10f4` | 4 | 0 | Штатная загрузка политики исключена |

### 3.1. Bi.Zone: Microsoft AutoUpdate

К существующим исключениям добавлены два точных пути. Это не общее исключение
`com.microsoft.*`: другие новые элементы автозагрузки Microsoft по-прежнему видимы правилу.

```text
mac_bz_event_type:AsepInfo AND asep_file_age:[0 TO 86400] AND NOT asep_file_path:"*com.homelab.bzt*" AND NOT asep_file_path:"*beszel-agent.plist" AND NOT asep_file_path:"*GoogleUpdater*" AND NOT asep_file_path:"*nomachine*" AND NOT asep_file_path:"/Library/LaunchDaemons/com.microsoft.autoupdate.helper.plist" AND NOT asep_file_path:"/Library/LaunchAgents/com.microsoft.update.agent.plist"
```

### 3.2. AUDIT cron: временные файлы semanage

Путь `/var/lib/selinux/` исключён и в `message`, и в `full_message`. Оставшиеся 47
совпадений вручную отнесены к реальным событиям cron/Webmin, поэтому правило не отключено
и не заменено невыполнимым запросом.

```text
audit AND PATH AND cron AND NOT (message:"/var/lib/selinux/" OR full_message:"/var/lib/selinux/")
```

### 3.3. SELinux: загрузка политики не равна её отключению

Из расширенного правила удалены `MAC_POLICY_LOAD` и `USER_MAC_POLICY_LOAD`: штатная
загрузка политики не является переводом в permissive или отключением защиты. Детекты
`setenforce 0`, `semanage permissive`, `MAC_STATUS`, `USER_MAC_STATUS`, `SELINUX_ERR` и
подозрительные AVC сохранены.

```text
((audit_type:PROCTITLE AND proctitle:/.*(setenforce[ ]+0|auditctl[ ]+-e[ ]+0|semanage[ ]+permissive|SELINUX=(disabled|permissive)).*/) OR audit_type:MAC_STATUS OR audit_type:USER_MAC_STATUS OR audit_type:SELINUX_ERR OR (audit_type:AVC AND permissive:1) OR (audit_type:AVC AND scontext:unconfined_t)) AND NOT exe:"/usr/bin/dbus-broker"
```

Отдельное узкое переносимое правило `LNX - Отключение SELinux или аудита` не изменялось:
у него другой идентификатор и запрос, оно продолжает ловить явное отключение защиты.

## 4. Контроль и разбор IRIS

Все три определения после PUT повторно прочитаны через API: запросы совпали с proposed,
состояние осталось `ENABLED`; расписание, уведомления, `field_spec` и `storage` не
изменились. В следующие 20 минут новых срабатываний этих правил не было.

Полный снимок определений до изменения сохранён локально в рабочем архиве разбора;
в Git вошли только три актуальных определения с редактированием чувствительных значений
по общему правилу `tools/graylog_config_snapshot.py`.

Связанные алерты IRIS **#2850–#2852, #2854 и #2856–#2858** разобраны и закрыты с
вердиктом `Legitimate` и отдельными комментариями. Для #2851 дополнительно восстановлен
корректный resolution после автоматического закрытия. Итоговая проверка: **0 открытых
алертов и 0 открытых кейсов** на момент завершения разбора.

## 5. Что повторять при следующем тюнинге

1. Сохранить полное определение до PUT и сделать dry-run старого/нового запроса на одном
   временном диапазоне.
2. Исключать конкретный путь, тип audit-события или актора, а не отключать всё правило.
3. Проверить оставшиеся совпадения: счётчик «стало 0» сам по себе не доказывает, что
   полезный сигнал не потерян.
4. После PUT повторно прочитать объект и сравнить не только query, но и состояние,
   уведомления, расписание, поля и потоки.
5. Закрыть связанные алерты IRIS с вердиктом и доказательствами, затем зафиксировать
   изменения в Git и HomeWiki.
