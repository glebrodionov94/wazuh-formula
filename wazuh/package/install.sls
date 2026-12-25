{%- from "wazuh/map.jinja" import mapdata as cfg with context %}

wazuh-package:
  pkg.installed:
    - name: wazuh-{{ cfg.role }}
    - version: {{ cfg.version | json }}
    - refresh: false
    - allow_updates: false
