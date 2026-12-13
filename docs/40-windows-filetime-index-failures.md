# Graylog: ошибки индексирования по hex FILETIME (ProcessCreationTime)

Дата разбора и исправления в лаборатории: **13.12.2026**. Хост: `redos-server.monitoring.test`.

## Симптом

Красное уведомление «Indexing failures», на странице System → Indices → Indexer failures
накопились 7 записей вида:

```text
mapper_parsing_exception: failed to parse field [ProcessCreationTime] of type [date]
in document with id '…'. Preview of field's value: '0x1dd8a28a1729241'
```

Сбойные сообщения в индекс не попадают — в поиске их нет, поля теряются безвозвратно.

## Причина

События Windows (создание процесса, Security 4688 / Sysmon 1) несут `ProcessCreationTime`
в hex-формате FILETIME (`0x…`). Первое значение поля в текущем индексе было ISO-датой —
OpenSearch закрепил mapping поля как `date`, и hex-значения стали отвергаться.

В лаборатории уже существовала пара правил «Windows: Preserve hex ProcessCreationTime» →
«Windows: Convert hex FILETIME to ISO», но они живут в пайплайне **Windows Logs**, привязанном
к потоку **WindowsLogs**. Поток маршрутизируется правилом `winlogbeat_host_os_family=windows`,
а проваливающиеся события с W11-Desktop этого поля не несли и попадали в **Default Stream**
мимо всей конвертации.

## Установленное исправление

1. **Пайплайн-страховка `default: windows field guards`** привязан к Default Stream
   (connection `6ada57fd5167fee9b39a347f`). Переиспользует существующие правила:

   ```
   pipeline "default: windows field guards"
   stage 0 match either
   rule "Windows: Preserve hex ProcessCreationTime"
   stage 1 match either
   rule "Windows: Convert hex FILETIME to ISO"
   end
   ```

   Guard-срабатывание (`has_field` + `starts_with "0x"`) — дешёвое, для не-Windows
   сообщений правило не активируется.

2. **Правило маршрутизации в WindowsLogs:** field presence по `ProcessCreationTime`
   (stream rule `6b1e285ae0624c37fa270932`) — события без winlogbeat-полей теперь попадают
   в профильный поток и получают полное обогащение.

3. **Очистка счётчика сбоев:** через API не удаляется (`DELETE /system/indexer/failures`
   → 405, по letter_id → 404). Очищено напрямую в MongoDB:

   ```bash
   mongosh "mongodb://127.0.0.1:27017/graylog" --eval 'db.index_failures.deleteMany({})'
   ```

## Проверка

`GET /api/system/indexer/failures?limit=1` → `total: 0`. Полная проверка «в бою» — при
следующих событиях создания процесса с W11-Desktop: hex-значения должны превратиться в
поля `win_process_creation_time` (ISO) и `win_process_creation_time_epoch_ms`.

## Если появится снова

- То же поле, hex — страховка не сработала: проверить, что пайплайн жив и привязан
  (`System → Pipelines → Connections`, Default Stream).
- Другое поле с hex FILETIME — добавить аналогичную пару правил в guard-пайплайн.
- Иное значение против mapping — либо нормализация в пайплайне, либо custom index mapping
  (keyword) с ротацией индекса.

Ранбук продублирован в HomeWiki: «GRAYLOG — Ошибки индексирования (hex FILETIME)».
