# Windows Agent x64

1. Добавьте [Winrepo](../winrepo/wazuh-agent.sls) в настроенный `win/repo-ng`, затем выполните `salt-call --local pkg.refresh_db` и `salt-call --local pkg.get_package_info wazuh-agent`. Сверьте ProductVersion и SHA-256. Не назначайте Debian pillar.
2. Используйте [windows-04.sls](../examples/windows-04.sls) или [windows-05.sls](../examples/windows-05.sls). Проверьте `salt-call --local state.show_sls wazuh`. Убедитесь, что служба — `WazuhSvc`, каталог — `C:\Program Files (x86)\ossec-agent`.
3. Для автоматической регистрации 5.0 используйте [пример Linux](agent-linux.md) с версией `'5.0.0'` без `-1`, после настройки SDB на Windows. Для 4.x укажите `'4.14.12'`, локальный абсолютный `ca_path` в одинарных кавычках и заранее выдайте `authd.pass` с ограниченными ACL в каталог агента. Параметр `password_ref` для Windows 4.x запрещён. Нельзя полагаться на POSIX-права для Windows.
4. Синхронизируйте проверенные states и проверьте план. После установки убедитесь в статусе `Get-Service WazuhSvc`, идентичности агента на сервере и отсутствии лишнего рестарта при повторном применении.

## Проверка до установки

На Windows Server 2022 x64 с Salt 3008.6 `osarch` может отсутствовать. Формула тогда проверяет `cpuarch` (`AMD64` или `x86_64`), но не игнорирует явно указанную несовместимую архитектуру.

```powershell
salt-call --local grains.item os osarch cpuarch
salt-call --local --retcode-passthrough state.show_sls wazuh
salt-call --local --retcode-passthrough state.apply wazuh.config test=True
salt-call --local --retcode-passthrough state.apply wazuh test=True
```

При **ручной** регистрации 5.0 с `preserve_agent_config: true` на чистой машине `wazuh.config` планирует только пакет. Полный план без `client.keys` обязан завершиться отказом `wazuh-enrollment` и заблокировать `wazuh-service`. В `test=True` Salt может заменить комментарий на `If we weren't testing, this would be a failure!`. Смотрите идентификатор состояния. Отсутствие ключа не должно приводить к исключению `win_file.stats`. После отдельной регистрации запустите план заново. Ненулевой размер файла не подтверждает статус `active` на сервере.

## Что проверено на Windows Server 2022 x64

Salt 3008.6, отдельные локальные корни Salt, без внешнего Manager. Для каждой версии выполнена **чистая установка**, не обновление. Перед установкой сверены SHA-256, подпись Authenticode (Wazuh, Inc), ProductName и ProductVersion. В тестовом Winrepo менялся только адрес установщика на локальный `salt://`; скачивание по HTTPS через Windows Salt здесь не проверялось.

| Шаг | 4.14.12 | 5.0.0 |
|---|---|---|
| `wazuh.config` | Установлены MSI и `ossec.conf` с адресом `127.0.0.1`. | С `preserve_agent_config: true` сохранён файл пакета. Отдельно проверена запись `agent/manager/endpoint` и повтор без изменений. |
| Полная формула | `WazuhSvc` запущена. Изменение порта вызвало смену PID. При неизменных параметрах до и после этого повторный apply не менял ни PID, ни содержимое и время записи XML. | При пустом `client.keys` и план, и применение вернули отказ регистрации и зависимой службы. Служба осталась остановленной, XML не изменился. |
| Права после записи XML | `ossec.conf` и `client.keys`: полный доступ только у SYSTEM и Administrators. | Аналогично. |
| Удаление тестовой установки | Штатный `msiexec /x` по ProductCode, код 0. | Аналогично. |

**Важно:** MSI создаёт `WazuhSvc` с типом запуска `Automatic` даже без ключей. Отказ `wazuh-enrollment` не даёт Salt запустить службу, но не отключает автозапуск Windows при перезагрузке. Завершите регистрацию до перезагрузки. Состояние `Running` в Windows само по себе не подтверждает связь с Manager.

### Как проверить повторное применение

На зарегистрированном тестовом агенте после успешного `state.apply wazuh` выполните:

```powershell
$xml = 'C:\Program Files (x86)\ossec-agent\ossec.conf'
function Show-AgentState {
    Get-CimInstance Win32_Service -Filter "Name='WazuhSvc'" | Select-Object State, StartMode, ProcessId
    Get-FileHash $xml -Algorithm SHA256
    (Get-Item $xml).LastWriteTimeUtc
}
Show-AgentState
salt-call --local --retcode-passthrough state.apply wazuh test=True
if ($LASTEXITCODE -ne 0) { throw 'Ошибка плана Salt' }
```

Если план не показывает изменений, выполните в той же сессии:

```powershell
salt-call --local --retcode-passthrough state.apply wazuh
if ($LASTEXITCODE -ne 0) { throw 'Ошибка применения Salt' }
Show-AgentState
```

Ожидаются ноль изменений, прежние PID, SHA-256 и время записи. В тесте после удаления обеих версий проверены отсутствие пакета и службы (код SCM `1060`); оставшиеся пустые каталоги `upgrade` и `ossec-agent` убраны отдельно. Это не сценарий удаления через формулу. Регистрация, запуск зарегистрированного агента 5.0 и получение событий на Manager требуют отдельной проверки.
