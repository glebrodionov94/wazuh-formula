{%- from "wazuh/map.jinja" import mapdata as cfg with context %}

include:
  - wazuh.config.file

wazuh-service:
  service.running:
    - name: wazuh-{{ cfg.role }}
    - enable: true
    - require:
      - pkg: wazuh-package
    {%- if cfg.config_source or cfg.role == 'agent' %}
    - watch:
      - file: wazuh-config
    {%- endif %}
