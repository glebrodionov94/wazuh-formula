# Wazuh Formula для Salt

Формула устанавливает **Manager на Debian** или **Agent на Debian и Windows**.
На одном узле выбирают одну роль. Создание групп и назначение агентов выполняются
отдельно через API с доверенного Salt-узла. На обычном агенте для установки
пакета расширение `saltext-wazuh` не требуется.

**Начните с [pillar.example](pillar.example)**. Это справочник с 12 разделами,
а не файл, в котором нужно раскомментировать всё. Активен только пример 01
для нового Linux Agent 4.x. Он **заменяет весь `ossec.conf`**. Если агент
уже зарегистрирован и его настройки нужно сохранить, выберите режим
`preserve_agent_config: true`.

| Задача | Раздел в `pillar.example` | Пример для отдельного git_pillar |
| --- | --- | --- |
| Настроить Manager 5.0 | 03 | [common5.sls](examples/common5.sls) + [manager-05.sls](examples/manager-05.sls) |
| Настроить Manager 4.x | 04, для полного файла 12 | [common.sls](examples/common.sls) + [manager-01.sls](examples/manager-01.sls) (полный файл) |
| Установить Manager, не меняя XML | 07 | Укажите `accept_package_config: true` вместо `manager` |
| Установить Linux Agent | 01 или 02 | [common.sls](examples/common.sls) + [agent-01.sls](examples/agent-01.sls) или [common5.sls](examples/common5.sls) + [agent-05.sls](examples/agent-05.sls) |
| Установить Windows Agent | 05 или 06 | [windows-04.sls](examples/windows-04.sls), [windows-05.sls](examples/windows-05.sls) |
| Выдать агенту свой полный XML | 11 | Нужен файл из `salt://` |
| Добавить источник APT | 08 | Только для Debian, в дополнение к `wazuh_deploy` |
| Создать группы и назначить агентов | 09, затем 10 | [controller-01.sls](examples/controller-01.sls) |

[Подключение pillar](#как-подключить-pillar) · [Состояния](#какие-состояния-применять) · [Manager](#manager-на-linux) · [Agent](#agent-на-debian-и-windows) · [APT](#подписанный-apt-источник-для-debian) · [Проверка](#проверка-результата)

## Руководства

- [Установка и preflight](docs/installation.md)
- [Manager и автоматический откат](docs/manager.md)
- [Linux Agent и регистрация](docs/agent-linux.md)
- [Windows Agent](docs/agent-windows.md)
- [Кластер](docs/cluster.md)
- [Vault/SDB и подтверждение регистрации](docs/vault.md)
- [Диагностика](docs/troubleshooting.md)
- [Обновление](docs/upgrade.md)
- [Матрица совместимости](docs/compatibility.md)

Изменения по версиям: [CHANGELOG](CHANGELOG.md). Новые параметры `preflight`, `rollback`, `enrollment` и `platform_preview` по умолчанию отключены. Перед их использованием прочитайте соответствующий раздел.

## Как подключить pillar

В masterless-схеме формула и данные лежат в разных репозиториях:

- **GitFS:** корень этой формулы доступен как Salt file root. Проверьте, что
  Salt видит `wazuh/init.sls`, `_states/wazuh_manager_config.py` и нужные
  файлы `salt://`. Путь `salt://` ведёт к файловому серверу Salt, не в git_pillar.
- **git_pillar:** скопируйте выбранные `.sls` из [examples/](examples/) в корень
  своего pillar. Добавьте соответствующие цели в существующий `top.sls`.
  Не заменяйте им весь свой `top.sls`. Сам `pillar.example` Salt не подключает.

### Пример: Manager и Agent 5.0 на Debian, один Agent на Windows

Имена слева в `top.sls` замените на реальные Salt minion ID. Сначала подключите
общие значения, затем файл узла. В файлах узлов достаточно обычного YAML без Jinja.
Здесь показан **pillar top**, он назначает данные, а не запускает состояния.

```yaml
# top.sls
base:
  'manager-05':
    - common5
    - manager-05
  'agent-05':
    - common5
    - agent-05
  'windows-05':
    - windows-05
```

```yaml
# common5.sls — общая версия для двух Debian-узлов
wazuh_deploy:
  version: '5.0.0-1'
```

```yaml
# manager-05.sls — настройки только этого сервера
wazuh_deploy:
  role: manager
  manager:
    node_name: manager05
    remote_port: 1517
    cluster_port: 1516
    log_format: plain
    indexer_url: 'https://indexer.example.org:9200'
```

```yaml
# agent-05.sls — оставить конфигурацию, полученную при регистрации
wazuh_deploy:
  role: agent
  preserve_agent_config: true
```

```yaml
# windows-05.sls — у MSI своя версия, common5 сюда не подключаем
wazuh_deploy:
  role: agent
  version: '5.0.0'
  preserve_agent_config: true
```

Проверьте итог на каждом узле. Например, на `manager-05` должны получиться
`manager`, `5.0.0-1` и `1517`. Если версии нет, проверьте minion ID, окружение
и порядок SLS в [top.sls](examples/top.sls). Не выводите весь pillar в журнал.

```sh
salt-call --local grains.get id
salt-call --local pillar.get wazuh_deploy:role
salt-call --local pillar.get wazuh_deploy:version
salt-call --local pillar.get wazuh_deploy:manager:remote_port
```

> Замените `example.org`, демонстрационные IP и идентификаторы до применения.
> При объединении словарей Salt оставляет общие ключи, которых нет в файле узла.
> Например, общий `manager_address` останется у агента с `preserve_agent_config: true`
> и вызовет ошибку. Не выносите взаимоисключающие режимы в общий файл.

## Какие состояния применять

| SLS | Что делает |
| --- | --- |
| `wazuh.preflight` | Проверяет платформу и параметры, а при включении — дополнительные требования. |
| `wazuh.repository` | На Debian управляет одним подписанным источником APT. Нужен блок `wazuh_repository`. |
| `wazuh.package` | Устанавливает точную версию пакета. Подключает источник, если он задан. |
| `wazuh.config` | Включает пакет и конфигурацию. Не запрашивает запуск службы и не останавливает уже работающую. |
| `wazuh.service` | Включает конфигурацию, проверяет условия запуска, включает автозапуск и запускает службу. |
| `wazuh` | Полный цикл для выбранной роли. Отслеживает изменения управляемой конфигурации. |
| `wazuh.resources` | На контроллере создаёт группы и при необходимости обновляет их `agent.conf`. |
| `wazuh.memberships` | На контроллере меняет членство уже зарегистрированных агентов. |

Для `wazuh.package`, `wazuh.config`, `wazuh.service` и `wazuh` нужен **полный**
`wazuh_deploy`: `role`, `version` и один режим настройки для этой роли. Проверка
параметров выполняется уже при рендере. Неизвестный ключ, другая установленная
роль на Debian или несовпадение версии блокируют применение. Формула не переносит
4.x на 5.0, не делает downgrade и не ставит пакеты на hold. Политику обновлений
ОС настройте отдельно.

## Manager на Linux

Выберите **один** вариант внутри `wazuh_deploy`:

| Ключ | Когда использовать |
| --- | --- |
| `manager` | Непустой словарь. Изменить только указанные существующие поля XML, сохранив комментарии, локальные ключи и прочие настройки. |
| `accept_package_config: true` | Оставить XML пакета или уже установленного Manager. По умолчанию `false`. Полный `wazuh` всё равно управляет службой. |
| `config_source` | Только 4.x. Полностью заменить файл содержимым доверенного `salt://…`. Проверка структурная. В 5.0 режим запрещён, чтобы сохранить локальный ключ кластера. |

### Что можно задать в `wazuh_deploy:manager`

Это не перечень обязательных значений. Неуказанные поля остаются как есть.
Примеры портов ниже не являются командой открыть их в межсетевом экране.

| Поле | Версия | Тип и назначение |
| --- | --- | --- |
| `node_name` | обе | Имя узла Wazuh, например `manager05`. Это не Salt minion ID. |
| `cluster_name` | обе | Имя кластера. Само по себе не включает кластеризацию. |
| `cluster_port` | обе | Порт связи узлов Manager, например `1516`. |
| `remote_port` | обе | Порт подключения агентов: 4.x — `1514` в блоке `remote` с `connection=secure`, 5.0 — `1517` в `remote/https`. Порт syslog не заменяется. |
| `enrollment_port` | обе | Поле `auth/port`, например `1515`. В 5.0 это устаревший протокол: новые Agent 5.0 регистрируются по HTTPS на `1517` по умолчанию. |
| `disconnect_time` | обе | Интервал до признания агента отключённым: 1–5 цифр без начального нуля и `s`, `m`, `h` или `d`, например `'10m'`. |
| `log_format` | обе | Строка `plain`, `json` или `'plain,json'`. |
| `log_alert_level` | 4.x | Минимальный уровень записи оповещений, целое `1..16`. |
| `queue_size` | 4.x | Размер очереди `remote`, целое `1..262144`. |
| `alerts_log`, `jsonout_output` | 4.x | Логические значения `true`/`false` для существующих полей `global`. Отключение JSON может прервать передачу событий. |
| `email_alert_level` | 4.x | Целое `1..16`. Не включает отправку почты. |
| `syscheck_frequency`, `rootcheck_frequency` | 4.x | Период в секундах, целое `60..604800`. Списки каталогов не изменяются. |
| `sca_interval` | 4.x | Интервал SCA от `60m` до `168h` (минуты или часы). |
| `feed_update_interval` | обе | Период обновления данных от `60m` до `168h`, не включает службу автоматически. |
| `auth_use_password` | обе | `true`/`false` для `auth/use_password`. Перед включением подготовьте пароль отдельно. Не относится к токену Agent 5.0. |
| `legacy_queue_size` | 5.0 | Очередь старого протокола `remote/legacy/queue_size`, целое `1..262144`. |
| `cluster_role`, `cluster_bind`, `cluster_master`, `cluster_key_ref` | обе | Задаются вместе с именами, портом и `rollback.enabled: true`. Для 4.x также нужен `cluster_enabled`. См. [пример с Vault](docs/cluster.md). |
| `bind_address` | 5.0 | Локальный IPv4 для привязки HTTPS. Адрес должен принадлежать этому узлу. |
| `indexer_url` | 5.0 | Один существующий `indexer/hosts/host` в виде `https://имя:порт`, без пароля и пути. Несколько адресов редактор не перезаписывает. |

Имена узла и кластера: до 63 латинских букв, цифр, `_` и `-`, первый символ —
буква или цифра. Порты задавайте целыми числами `1..65535`, без кавычек.
Редактор откажется менять отсутствующие или неоднозначные поля и конфликтующие
порты. Не применяйте настройки параллельно на одном узле.

### Первое применение Manager

1. Подготовьте источник пакетов. Сохраните резервную копию XML, локальных
   учётных данных и CA в защищённом месте. При атомарной замене файла
   нестандартные ACL и xattrs не переносятся.
2. Для режима `manager` синхронизируйте проверенный state на целевом узле.
   Повторите после обновления формулы. В списке нужен `wazuh_manager_config.managed`.

```sh
salt-call --local --retcode-passthrough saltutil.sync_states saltenv=base extmod_whitelist=wazuh_manager_config
salt-call --local sys.list_state_functions wazuh_manager_config
```

3. Проверьте план и примените `wazuh.config`. Это этап подготовки до запуска службы.

```sh
salt-call --local --retcode-passthrough state.show_sls wazuh.config
salt-call --local --retcode-passthrough state.apply wazuh.config test=True
salt-call --local --retcode-passthrough state.apply wazuh.config
```

4. Для 4.x редактор проверяет кандидат `/var/ossec/etc/ossec.conf` через
   `wazuh-remoted` и `wazuh-analysisd` в тестовом режиме. Для 5.0 файл другой:
   `/etc/wazuh-manager/wazuh-manager.conf`. Команда `wazuh-manager-conf --skip-file-checks validate -f`
   проверяет XML, но не наличие сертификатов. Подготовьте совместимый Indexer,
   `/etc/wazuh-manager/local.env`, CA и сертификаты с нужными SAN по
   [инструкции Wazuh 5.0](https://github.com/wazuh/wazuh-documentation/blob/5.0/source/installation-guide/wazuh-manager/step-by-step.rst).
   До успешного `/var/wazuh-manager/bin/wazuh-manager-resolve-credentials --check`
   формула блокирует запуск 5.0. Не храните ключ кластера или `local.env` в Git.
5. После подготовки выполните полный цикл `wazuh` из раздела «Проверка результата».
   **При последующих изменениях работающего сервера применяйте сразу `wazuh`**:
   если отдельный `wazuh.config` уже записал файл, следующий запуск `wazuh`
   не увидит изменения для `watch` и не перезапустит службу из-за этой правки.

## Agent на Debian и Windows

В `wazuh_deploy` задайте `role: agent`, версию и **один** режим:

| Режим | Что произойдёт |
| --- | --- |
| `preserve_agent_config: true` | Salt не управляет `ossec.conf`. Используйте после внешней регистрации или при локальных политиках. По умолчанию `false`. |
| `manager_address` и необязательный `manager_port` | Salt заменит весь файл минимальным шаблоном. Укажите DNS-имя или IPv4 без схемы, пути и порта. Порт — целое `1..65535`. По умолчанию 4.x использует TCP `1514`, 5.0 — `1517` и путь `/wazuh-manager/`. |
| `config_source` | Salt заменит весь файл проверенным UTF-8 XML из `salt://…`. Не используйте `..` или секреты. Это локальный `ossec.conf`, а не групповой `agent.conf`. |

На Debian целевой файл — `/var/ossec/etc/ossec.conf`. Перед заменой формула
проверяет структуру и запускает `wazuh-agentd -t -c` для временного файла.
Ошибка, тайм-аут или отсутствие проверяющей программы блокируют замену. Это
проверка подключения на уровне парсера, не всех подсистем агента. При полной
замене Salt сохраняет резервные копии на minion. Ограничьте доступ к кешу.

### Windows x64

Опубликуйте [описание MSI](winrepo/wazuh-agent.sls) в настроенном Winrepo,
например `salt://win/repo-ng/wazuh-agent.sls`. Уберите конфликтующие описания.
На агенте обновите базу и проверьте версию и SHA-256 перед установкой:

```powershell
salt-call --local --retcode-passthrough pkg.refresh_db
salt-call --local --retcode-passthrough pkg.get_package_info wazuh-agent
```

Используйте `4.14.12` или `5.0.0` **без** `-1`. Формула ожидает службу `WazuhSvc`
и `C:\Program Files (x86)\ossec-agent\ossec.conf`. На Windows не применяются
APT, POSIX-права и Linux-валидатор XML. Проверьте XML, ACL и службу на тестовой
Windows до массовой установки. Manager на Windows запрещён.

### Ручная регистрация Agent 5.0

С `preserve_agent_config: true` сначала примените `wazuh.package` с `test=True`,
затем без него. Доставьте одноразовый токен защищённым файлом вне Git и Salt
file roots. Зарегистрируйте агент командой `/var/ossec/bin/wazuh-agent-auth --token-file <путь>`
или `wazuh-agent-auth.exe --token-file <путь>` из каталога установки Windows.
Удалите файл токена после использования. Значение токена не передавайте через
pillar или аргументы Salt. Теперь примените `wazuh`. Проверка `client.keys`
подтверждает только непустой файл. Убедитесь в Manager, что нужный агент имеет
статус `active`. Назначение группы через API регистрацию не заменяет.

## Подписанный APT-источник для Debian

Если у вас уже настроен подписанный источник, **не добавляйте** `wazuh_repository`.
Обновите метаданные APT и проверьте `apt-cache policy wazuh-manager wazuh-agent`.
Для управления через Salt добавьте в общий Debian pillar отдельный блок на
одном уровне с `wazuh_deploy`:

```yaml
wazuh_repository:
  key_source: salt://keys/wazuh.asc
  key_sha256: 'REPLACE_WITH_64_LOWERCASE_HEX_DIGITS'
  # uri: https://mirror.example.org/wazuh/5.x/apt/
```

- `key_source` — открытый ключ `.asc`, один ASCII-armored блок с переводами строк LF.
  Сверьте отпечаток ключа по независимому доверенному каналу, затем поместите его
  в Salt file root. Приватный ключ не нужен.
- `key_sha256` — замените заглушку на 64 строчных шестнадцатеричных символа
  из `sha256sum keys/wazuh.asc` именно для опубликованного файла. Не принимайте
  автоматически хеш только что скачанного ключа за доказательство доверия.
- `uri` — необязательное зеркало `https://` без учётных данных или абсолютное
  `file:///`. Нужны подписанные `stable/main` и `amd64`. Без `uri` для 4.x
  используется `https://packages.wazuh.com/4.x/apt/`, для 5.0 —
  `https://packages.wazuh.com/production/5.x/apt/`. Задайте `wazuh_deploy:version`
  даже при отдельном применении `wazuh.repository`.

Хеш ключа проверяется при рендере. Пробный запуск не проверяет доступность зеркала.
Если источник меняется, реальное применение запускает `apt-get update` только
для кандидата. Это может обновить списки и вызвать обработчики APT. При ошибке старый
файл остаётся на месте, зависимые состояния блокируются. Регулярно обновляйте
метаданные отдельно. Настройте доверие CA и приоритеты пакетов самостоятельно.
`Signed-By` действует только в `/etc/apt/sources.list.d/wazuh-salt.sources`.
Удаление блока из pillar **не удаляет** файл и не отзывает доверие к ключу.

## Контроллер: группы и членство через API

[Групповые политики из YAML](docs/policies.md) требуют расширения 1.4.0 и Wazuh 4.x. Они заменяют `agent.conf` целиком. [Правила, декодеры и права API](docs/controller.md) применяются отдельными SLS `wazuh.ruleset` и `wazuh.rbac`, не при установке агента.

На доверенном управляющем minion установите в окружение Python, которое использует Salt,
[saltext-wazuh](https://github.com/glebrodionov94/saltext-wazuh#configuration)
версии 1.5.0 или совместимую сборку. Для `wazuh.memberships` нужна как минимум
1.2.0. Проверьте `salt-call --local sys.list_state_functions wazuh_group` и
`salt-call --local sys.list_state_functions wazuh_agent`. Настройте профиль
`wazuh:profiles:default` в закрытой конфигурации контроллера, с проверкой TLS,
минимальными правами и ссылкой Vault/SDB. В pillar передавайте **только имя**
профиля, а не пароль. Блок `wazuh_deploy` на отдельном контроллере не требуется.

```yaml
# controller-01.sls
wazuh_resources:
  profile: default
  groups:
    linux:
      source: salt://examples/files/linux-agent.conf
    monitoring: {}

wazuh_memberships:
  profile: default
  agents:
    edge-01:
      identifier: '001'
      groups: [linux, monitoring]
      exact: false
```

1. После запуска API примените `wazuh.resources`. `groups` — непустой словарь.
   `{}` означает «создать, если нет, не трогать настройки». `source` задаёт
   **полный** групповой [agent.conf](examples/files/linux-agent.conf).
   Испытайте его на тестовой группе: файл влияет на всех её участников.
   Создание группы и загрузка XML — разные операции. При ошибке проверьте, что
   уже создано, исправьте причину и повторите применение.
2. После регистрации примените `wazuh.memberships`. Ключ `edge-01` — имя агента
   в Wazuh. `identifier` — его уникальный ненулевой ID из API, строка из 3–16 цифр.
   Кавычки сохраняют ведущие нули. Salt сверяет ID и имя. `groups` — непустой
   список существующих групп. Если агента или группы нет, применение завершится ошибкой.
3. `exact: false` (по умолчанию) только добавляет группы. **`exact: true` удаляет лишние группы, кроме `default`,** после проверки назначений. Используйте YAML
   `true`/`false` без кавычек. Не запускайте несколько изменений для одного агента
   одновременно. Удаление записи из pillar само ничего не удаляет.

Оба блока используют `profile: default`, если профиль не указан. Имена агентов
и групп в этих SLS — от 1 до 128 символов `A-Z`, `a-z`, `0-9`, `.`, `_`, `-`.
Для группы запрещены `.`, `..` и `all`. Запускайте каждый SLS отдельно по схеме
ниже, заменяя `wazuh` на имя нужного состояния. Даже в `test=True` контроллеру
нужен доступ к API для чтения текущих настроек.

## Отдельное обслуживание

Для следующих SLS требуется `saltext.wazuh` 1.5.0. Они не входят в `wazuh` и не запускаются автоматически.

| SLS | Где запускать | Что важно |
| --- | --- | --- |
| `wazuh.certificates` | На узле с [локальными PEM-файлами](docs/certificates.md) | Проверяет файлы даже в `test=True`, ничего не заменяет. |
| `wazuh.backup` | На Linux Manager 4.x или 5.0 | [Именованный снимок XML](https://github.com/glebrodionov94/saltext-wazuh/blob/main/docs/backup.md), а не копия всего сервера. Если XML изменится, остановите Manager и заблокируйте запуск через `systemctl mask --runtime wazuh-manager.service` до `test=True`. |
| `wazuh.rolling` | Только на выделенном управляющем minion | [Отдельный план перезапуска 4.x](https://github.com/glebrodionov94/saltext-wazuh/blob/main/docs/rolling.md). Не проверен на живом кластере. Не обновляет пакеты. |

## Проверка результата

`--local` не изолирует ОС. Проверьте целевой узел и используемую конфигурацию
Salt. Если `state.show_sls` показывает неверную роль, пакет или путь, остановитесь.
Убедитесь, что есть место для баз и распаковки данных Wazuh.

```sh
# 1. Рендер и предварительный просмотр
salt-call --local --retcode-passthrough state.show_sls wazuh
salt-call --local --retcode-passthrough state.apply wazuh test=True

# 2. Только после проверки плана и подготовки ключей / регистрации
salt-call --local --retcode-passthrough state.apply wazuh

# 3. С тем же pillar и той же версией формулы
salt-call --local --retcode-passthrough state.apply wazuh
```

На втором применении ожидаются `Failed: 0` и `changed=0` (либо отсутствие
списка изменений). Сравните идентификатор запуска службы **после первого и
после второго** применения. Для Manager: `systemctl show wazuh-manager -p ActiveState -p InvocationID`.
Для Linux Agent замените имя на `wazuh-agent`. На Windows проверьте `Get-Service WazuhSvc`
и время старта процесса службы. После изменения Manager проверьте API и, где
поддерживается, `wazuh_manager.validate`. Без [защищённого режима Manager](docs/manager.md) автоматического отката нет: восстановите сохранённую конфигурацию, исправьте pillar и проверьте
работоспособность после повторного применения.

| Симптом | Что проверить |
| --- | --- |
| `wazuh_manager_config.managed` не найден | Доступность `_states/` в том же `saltenv`, синхронизацию и список функций. |
| Версия не совпадает | `pkg.version wazuh-agent` или `pkg.version wazuh-manager`, ревизию `-1`, подключённые common-файлы. Миграция выполняется отдельно. |
| `wazuh-credentials` или `wazuh-enrollment` не проходит | Для Manager 5.0 проверьте `local.env`, CA и сертификаты. Для Agent 5.0 завершите регистрацию, не создавайте пустой `client.keys`. |
| XML отклонён | Проверьте соответствие версии, существование поля, повторяющиеся блоки, конфликты портов и закрытые журналы Wazuh. |
| Группы не изменились после `wazuh` | `wazuh.resources` и `wazuh.memberships` не входят в общий SLS. Выполняйте их на контроллере. |

## Поддержка и ограничения

Минимальная версия Salt по [FORMULA](FORMULA) — `3008.2`. Результаты и условия
проверок см. в [tests/README.md](tests/README.md).

| Платформа и версия | Что проверено |
| --- | --- |
| Debian 12 amd64, `4.14.12-1` | Установка и службы Manager и Agent в отдельных средах. Формула принимает точную версию вида `4.x.y-n`, другие сборки требуют проверки. |
| Debian 12 amd64, `5.0.0-1` | Установка, конфигурация и отказ при отсутствии обязательных данных. Работающий кластер 5.0 не проверен. |
| Windows x64, `4.14.12` / `5.0.0` | Только Agent. Server 2022, Salt 3008.6: установлены и удалены обе версии MSI. Для 4.14.12 проверен перезапуск, для 5.0.0 — отказ запуска через Salt без регистрации. [Результаты и ограничения](docs/agent-windows.md). |

Формула не устанавливает Indexer, Dashboard или расширение, не выпускает PKI,
не выполняет принудительную перерегистрацию и не управляет поочерёдным обновлением
кластера. До развёртывания проверьте зеркало, PKI, права, регистрацию,
нагрузку, дисковый резерв и восстановление на своей тестовой площадке.

## Основа формулы

Использован [saltstack-formulas/template-formula](https://github.com/saltstack-formulas/template-formula/tree/8ece00bcb1b665a94bba2c70cfe8de61f8afcfcf)
под [Apache-2.0](LICENSE). Сохранены mapstack, вспомогательные функции выбора
параметров и точки входа package/config/service. Настройки, проверки и управление
ресурсами адаптированы для Wazuh.
