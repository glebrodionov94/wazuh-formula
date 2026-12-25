# Linux Agent

Если агент зарегистрирован, используйте `preserve_agent_config: true`. Встроенный шаблон адреса заменяет файл целиком. Для нового узла подготовьте подписанный репозиторий, синхронизируйте `_states` и проверьте [доступ к SDB](vault.md).

### 4.x: регистрация на остановленном агенте

```yaml
wazuh_deploy:
  role: agent
  version: '4.14.12-1'
  manager_address: manager.example.org
  manager_port: 1514
  enrollment:
    enabled: true
    agent_name: edge-01
    manager: manager.example.org
    port: 1515
    ca_path: /etc/site/wazuh-enrollment-ca.pem
    password_ref: sdb://secrets/wazuh/edge-01/password
    groups: [linux]
    timeout: 60
```

Имя `edge-01` должно быть свободно, группа `linux` уже создана. Не путайте порт регистрации с портом данных. Для `agent-auth` используется CA и временный `authd.pass` с правами 0600, не `-P`. При отсутствии `password_ref` требуется заранее подготовленный защищённый `authd.pass`. Его Salt не удаляет. После прерывания проверьте остатки файла вручную.

### 5.0: регистрация токеном

```yaml
wazuh_deploy:
  role: agent
  version: '5.0.0-1'
  preserve_agent_config: true
  enrollment:
    enabled: true
    agent_name: edge-05
    token_ref: sdb://secrets/wazuh/edge-05/token
    timeout: 60
```

В 5.0 `agent_name` — проверка ожидаемого имени, а не переименование. Заранее задайте его средствами установщика или конфигурации Wazuh либо используйте фактическое имя по умолчанию. Имя и группы берутся из настроек агента, адрес и доверие — из токена. `wazuh-agent-auth` читает его из stdin, принудительная перерегистрация запрещена.

Сначала проверьте `wazuh.package` и остановленную службу. Выполните `state.apply wazuh test=True`, затем `state.apply wazuh`. Проверка локальной записи не доказывает соединение. Сверьте ID и имя на контроллере, проверьте статус [через API](vault.md). Нативные команды регистрации тестировались с подменой процесса и SDB; сквозной тест с работающим Manager обязателен перед rollout.
