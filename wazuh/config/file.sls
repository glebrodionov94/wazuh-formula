{%- from "wazuh/map.jinja" import mapdata as cfg with context %}

include:
  - wazuh.package.install

{%- if cfg.config_source or cfg.role == 'agent' %}
wazuh-config:
  file.managed:
    - name: /var/ossec/etc/ossec.conf
    - user: root
    - group: wazuh
    - mode: '0640'
    - show_changes: false
    - backup: minion
    - replace: true
    - check_cmd: /usr/bin/python3 /usr/local/libexec/wazuh-check-xml.py {{ cfg.role }}
    - source: {{ (cfg.config_source or 'salt://wazuh/files/agent.conf.jinja') | json }}
    {%- if not cfg.config_source %}
    - template: jinja
    - context:
        address: {{ cfg.manager_address | json }}
    {%- endif %}
    - require:
      - pkg: wazuh-package
      - file: wazuh-validator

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
