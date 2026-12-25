# Установка и предварительная проверка

В [README](../README.md) показаны GitFS, git_pillar и общий `top.sls`. Используйте проверенную ревизию формулы, нужное окружение и точную версию пакета. До применения синхронизируйте только проверенные файлы из `_states/` в выделенном окружении Salt. Например, если в `base` опубликованы только доверенные states:

```sh
salt-call --local --retcode-passthrough saltutil.sync_states saltenv=base
salt-call --local sys.list_state_functions wazuh_preflight
salt-call --local sys.list_state_functions wazuh_manager_config
salt-call --local sys.list_state_functions wazuh_registration
```

Синхронизация меняет локальный кеш. Выполните её отдельно, до `test=True`. Проверьте, что загружены `checked`, `managed`/`guarded` и `registered` соответственно. Установка расширения на каждой машине не обязательна.

```yaml
wazuh_deploy:
  role: manager
  version: '4.14.12-1'
  manager:
    node_name: manager01
  preflight:
    enabled: true
    min_memory_mb: 4096
    min_free_disk_gb: 20
    disk_path: /var
    check_ports: true
    # check_certificates: true
    # certificates: [/etc/site/manager.pem]
```

Пороги в примере не заменяют расчёт под нагрузку. RAM — объём памяти, не текущая свободная память. На Linux учитывается также видимый лимит `/sys/fs/cgroup/memory.max`. Место измеряется на разделе указанного существующего каталога в GiB, по умолчанию `/var` или системный диск Windows. Если данные на другом томе, укажите его. Учитывайте распаковку баз уязвимостей.

`check_ports` проверяет только TCP LISTEN перед первой установкой Manager, чтобы не принять сам работающий Manager за конфликт. Учитываются порты событий, регистрации, кластера, 55000 и для 5.0 дополнительно 1514. Это не проверка маршрутизации, UDP или firewall. `certificates` — список абсолютных путей к заранее подготовленным PEM-файлам. Проверяется период действия первого сертификата каждого файла, не вся цепочка или SAN. Проверка не создаёт сертификаты. Не задавайте её для отсутствующего до установки файла.

```sh
salt-call --local --retcode-passthrough state.apply wazuh.preflight test=True
salt-call --local --retcode-passthrough state.apply wazuh test=True
```

Без блока остаются штатные проверки рендера, дополнительные пороги отключены. При заданном блоке проверки повторяются перед пакетом и управляемым APT-источником. После успешного плана следуйте инструкции для [Manager](manager.md), [Linux Agent](agent-linux.md) или [Windows](agent-windows.md).
