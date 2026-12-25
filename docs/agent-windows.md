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

На Server 2022 проверены локальный Winrepo, рендер и планы без установки. Это не проверка установки MSI, ACL, SCM и регистрации. Не передавайте токен как свойство MSI через командную строку.
