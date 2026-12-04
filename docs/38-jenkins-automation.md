# 38. Jenkins как исполнительный контур SOC: watchdog, canary, деплой

Jenkins 2.580.3 (РЕД ОС, aarch64, `redosrp16`) используется в лаборатории как
оркестратор задач SOC вокруг Graylog: регулярные проверки здоровья стека,
сквозные canary-тесты цепочки детекта и GitOps-деплой контента. Все джобы
замкнуты на IRIS — сбой пайплайна сам становится алертом.

## Джобы

| Джоба | Расписание | Назначение | Контур обратной связи |
|---|---|---|---|
| `index-failures-watch` | `H/15 * * * *` | Graylog API `/api/system/indexer/failures` → алерт в IRIS при total > 0 | state-файл `.alerted` — один алерт на эпизод |
| `deploy-homewiki` | `H/15 * * * *` | fetch GitHub → rsync на redos-server → podman build → restart → health check | алерт в IRIS один на коммит при неудаче |
| `canary-nightly` | `H 22 * * *` | `soc_canary.py run` на redos-server: GELF → Graylog → TicketBridge → IRIS | алерт в IRIS с хвостом вывода при сбое |

Замеренные результаты первых прогонов: watchdog — 9 с, деплой — 67 с,
canary — status ok за 38,7 с (после увеличения heap Graylog с 2g до 4g;
до стабилизации тот же тест занимал 479 с).

## Почему не cron

- История прогонов и консольные логи каждого запуска.
- Credentials store: токены Graylog/IRIS/GitHub маскируются в логах.
- Пайплайн — исполняемая документация: шаги воспроизводимы любым дежурным.
- Дедупликация алертов через state-файлы в workspace.

## Грабля: posix_spawn failed после обновления JDK

Симптом: любой `sh`-шаг падает с `java.io.IOException: posix_spawn failed,
error: 2`. Причина — JDK 21 обновлена «на живую» при работающем Jenkins.
Лечение — systemd-override `/etc/systemd/system/jenkins.service.d/override.conf`:

```ini
[Service]
Environment="JAVA_OPTS=-Djava.awt.headless=true -Djdk.lang.Process.launchMechanism=VFORK"
```

Затем `systemctl daemon-reload && systemctl restart jenkins`. Правило:
после обновления JDK на хосте с Jenkins службу перезапускать.

## Доступы

- Credentials: `graylog-api-token`, `iris-api-key`, `github-token-homewiki`
  (Secret text, маскируются в консоли).
- SSH: отдельный ключ ed25519 пользователя `jenkins` → `redos@redos-server`
  (деплой и canary), host key зафиксирован в known_hosts.

## Формат алерта IRIS

Совпадает с TicketBridge: `alert_title`, `alert_description`,
`alert_source: jenkins/<job>`, `alert_source_ref` (для дедупликации),
`alert_severity_id: 4`, `alert_status_id: 2`, `alert_customer_id: 1`.

## Дорожная карта

Полный бэклог идей и журнал наблюдений — в HomeWiki:
«Jenkins в SOC: журнал эксперимента» (`/rules/art-jenkins-soc-experiment`).
Ближайшие кандидаты: бэкап конфигурации Graylog (streams, pipelines, event
definitions) в git по расписанию; сторож свежести логов по хостам;
ATT&CK-смоук (Atomic Red Team → проверка доставки алерта в IRIS).
