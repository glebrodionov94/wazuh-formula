{%- from "wazuh/map.jinja" import mapdata as cfg, windows, major, rb with context %}
{%- if rb.enabled %}{{ raise('Guarded changes require wazuh or wazuh.service') }}{% endif %}

include:
  - wazuh.package.install

{%- if cfg.manager is not none %}
wazuh-config:
  wazuh_manager_config.managed:
    - name: {{ '/etc/wazuh-manager/wazuh-manager.conf' if major == 5 else '/var/ossec/etc/ossec.conf' }}
    - major: {{ major }}
    - settings: {{ cfg.manager | json }}
    - require:
      - pkg: wazuh-package
{%- elif cfg.config_source or (cfg.role == 'agent' and not cfg.preserve_agent_config) %}
wazuh-config:
  file.managed:
    {%- if windows %}
    - name: 'C:\Program Files (x86)\ossec-agent\ossec.conf'
    {%- else %}
    - name: /var/ossec/etc/ossec.conf
    - user: root
    - group: wazuh
    - mode: '0640'
    - check_cmd: /usr/bin/python3 /usr/local/libexec/wazuh-check-xml.py {{ 'agent5' if major == 5 else cfg.role }}
    {%- endif %}
    - show_changes: false
    - backup: minion
    - replace: true
    - source: {{ (cfg.config_source or ('salt://wazuh/files/agent5.conf.jinja' if major == 5 else 'salt://wazuh/files/agent.conf.jinja')) | json }}
    {%- if not cfg.config_source %}
    - template: jinja
    - context:
        address: {{ cfg.manager_address | json }}
        port: {{ cfg.manager_port or (1517 if major == 5 else 1514) }}
    {%- endif %}
    - require:
      - pkg: wazuh-package
      {%- if not windows %}
      - file: wazuh-validator
      {%- endif %}

{%- if not windows %}

wazuh-validator:
  file.managed:
    - name: /usr/local/libexec/wazuh-check-xml.py
    - source: salt://wazuh/files/check_xml.py
    - makedirs: true
    - user: root
    - group: root
    - mode: '0644'
    - require:
      - pkg: wazuh-package
{%- endif %}
{%- endif %}
