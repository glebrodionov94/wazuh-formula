{%- from "wazuh/map.jinja" import mapdata as cfg with context %}

{%- if 'wazuh_repository' in pillar %}
include:
  - wazuh.repository
{%- endif %}

wazuh-package:
  pkg.installed:
    - name: wazuh-{{ cfg.role }}
    - version: {{ cfg.version | json }}
    - refresh: false
    - allow_updates: false
    {%- if 'wazuh_repository' in pillar %}
    - require:
      - file: wazuh-repository
    {%- endif %}
