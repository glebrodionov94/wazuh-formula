# Матрица совместимости и границы проверки

| Платформа x64 | Agent | Manager | Качество проверки |
| --- | --- | --- | --- |
| Debian 12 | 4.14.12, 5.0.0 | 4.14.12, 5.0.0 | 4.x раздельные службы, отказ и откат Manager; 5.0 установка и конфигурация без рабочего кластера |
| Debian 13 | 4.x, 5.0.0 | 4.x | Предварительная поддержка, проверяется рендер |
| Ubuntu 22.04 | 4.x, 5.0.0 | 4.x | Предварительная поддержка, проверяется рендер |
| Ubuntu 24.04 | 4.x, 5.0.0 | 4.x, 5.0.0 | Предварительная поддержка, проверяется рендер |
| Rocky Linux 9, AlmaLinux 9 | Кандидаты, в первую очередь 5.0.0 | Нет | Только рендер, точный NEVRA и DNF требуют проверки |
| Windows 11, Server 2019/2022/2025 | Ветка x64: 4.14.12 и 5.0.0 | Нет | Server 2022: [MSI и XML обеих версий](agent-windows.md), служба 4.14.12 и блокировка запуска 5.0.0 через Salt до регистрации. Остальные — модель grains. |

На дополнительных Linux-платформах укажите `wazuh_deploy:platform_preview: true` и подготовьте доверенный источник пакетов самостоятельно. Это **разрешение на реальное применение**, не пробный режим. Сначала используйте `test=True`. Не передавайте `wazuh_repository` вне Debian 12. Убедитесь в точной версии пакета и наличии `/usr/bin/python3`. Карта [osmap.yaml](../wazuh/parameters/osmap.yaml) ограничивает кандидатов; она не заменяет проверку бинарной совместимости. Windows определяется по архитектуре, не по редакции ОС.

Сверены [пакеты 4.14](https://github.com/wazuh/wazuh-documentation/blob/4.14/source/installation-guide/packages-list.rst), [пакеты 5.0](https://github.com/wazuh/wazuh-documentation/blob/5.0/source/installation-guide/packages-list.rst) и [ОС для агента 5.0](https://github.com/wazuh/wazuh-documentation/blob/5.0/source/user-manual/agent/agent-enrollment/requirements.rst). Список пакетов Manager 5.0 указывает Ubuntu 24.04/26.04 для DEB; лабораторная установка на Debian 12 не означает официальную поддержку Debian производителем.
