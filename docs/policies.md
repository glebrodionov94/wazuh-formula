# Групповые политики Wazuh 4.x

`wazuh.resources` запускают на контроллере с расширением `saltext.wazuh`
и настроенным профилем Manager API, отдельно от установки пакетов. Это
настройки агентов в группе, а не права RBAC и не назначение агентов в группу.

**`policies` целиком заменяет групповой `agent.conf`.** Сначала сохраните
старый файл. Для каждой группы выберите один вариант:

- `{}` — обеспечить наличие группы, не управлять содержимым файла;
- `source: salt://wazuh/files/agent.conf` — загрузить готовый доверенный XML;
- `policies` — собрать файл из одного словаря или непустого списка словарей.

Совмещать `source` и `policies` нельзя. Удаление `policies` из pillar не
очищает файл на сервере. Не помещайте секреты в политики или исходный XML.

## Пример pillar

```yaml
wazuh_resources:
  profile: default
  groups:
    endpoints:
      policies:
        - os: Linux
          syscheck:
            disabled: false
            frequency: 43200
            directories:
              - /usr/bin
              - path: /etc
                check_all: true
                realtime: true
            ignore: [/etc/mtab]
          sca:
            enabled: true
            scan_on_start: true
            interval: 12h
          syscollector:
            disabled: false
            interval: 1h
            packages: true
            processes: true
          localfile:
            - location: /var/log/auth.log
              log_format: syslog
        - os: Windows
          syscheck:
            directories:
              - path: 'C:\Program Files\Example'
                realtime: true
            windows_registry:
              - 'HKEY_LOCAL_MACHINE\Software\Example'
          localfile:
            - location: Security
              log_format: eventchannel
              query: 'Event/System[EventID=4625]'
            - location: 'C:\Logs\application.log'
              log_format: syslog
```

Каждый словарь создаёт один `<agent_config>`. Порядок блоков и элементов
списков сохраняется. Необязательные фильтры `os`, `name`, `profile` — строки;
без фильтров блок относится ко всей группе. `profile` внутри блока — фильтр
агента, а `wazuh_resources.profile` выбирает подключение к API. Для путей
Windows используйте одинарные кавычки YAML, чтобы сохранить обратные слеши.

## Допустимые поля

В блоке нужна хотя бы одна секция. Флаги — `true` или `false` без кавычек;
в XML они становятся `yes` или `no`. Интервал — положительное целое число
с суффиксом `s`, `m`, `h` или `d`. Списки должны быть непустыми.

- `syscheck`: флаги `disabled`, `scan_on_start`, `skip_nfs`, `frequency`
  в секундах (целое число), списки строк `ignore`, `windows_registry`.
  В списке `directories` допустимы пути или словари с `path` и флагами
  `check_all`, `realtime`, `whodata`, `report_changes`. Не включайте
  `realtime` и `whodata` одновременно для одного пути.
- `sca`: флаги `enabled`, `scan_on_start`, `skip_nfs`, поле `interval` и
  список путей `policies`, например `['etc/shared/custom.yml']`. Сами файлы
  проверок нужно доставить отдельно.
- `syscollector` создаёт `<wodle name="syscollector">`: `interval` и флаги
  `disabled`, `scan_on_start`, `hardware`, `os`, `network`, `packages`,
  `ports`, `processes`, `hotfixes`.
- `localfile`: список словарей с `location` и `log_format` (`syslog`,
  `json`, `eventchannel`, `eventlog`, `audit`, `apache`, `iis`). Только для
  `eventchannel` можно добавить строку `query`. Запуск команд не поддержан.

## Проверка и применение

`wazuh_policy.validate(policies, api_major=4)` локально возвращает `sha256`;
`wazuh_policy.render(policies, api_major=4)` выводит **весь XML**. Обе функции
принимают уже разобранные данные YAML, не путь к файлу. Неизвестные ключи,
другие версии и XML больше 2 МиБ отклоняются. Проверка структуры не заменяет
проверку правил, путей и запросов на конкретной версии и ОС агента.

Формула передаёт `policies` в `wazuh_group.present`. Для этого режима нужны
`api_major: 4` в профиле менеджера и подтверждение версии через `GET /`
(`4.x.y` или `v4.x.y`). При несовпадении версии запись запрещена.
Сначала проверьте `wazuh.resources` с `test=True`: состояние читает API,
но не создаёт группу и не меняет файл. При применении оно сравнивает SHA-256
канонического XML, записывает только отличия и повторно читает файл.
В `changes` для содержимого видны лишь хеши. Если запись не подтверждена,
состояние вернёт ошибку; уже созданная группа останется. Перед повторным
запуском проверьте состояние на менеджере и доставку конфигурации агентам.
