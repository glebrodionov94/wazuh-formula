{%- from "wazuh/map.jinja" import mapdata as cfg, preflight_enabled with context %}
{%- set repo = 'wazuh_repository' in pillar %}
{%- if repo or preflight_enabled %}
include:
  {%- if preflight_enabled %}
  - wazuh.preflight
  {%- endif %}
  {%- if repo %}
  - wazuh.repository
  {%- endif %}
{%- endif %}

wazuh-package:
  pkg.installed:
    - name: wazuh-{{ cfg.role }}
    - version: {{ cfg.version | json }}
    - refresh: false
    - allow_updates: false
    {%- if preflight_enabled or repo %}
    - require:
      {%- if preflight_enabled %}
      - wazuh_preflight: wazuh-preflight
      {%- endif %}
      {%- if repo %}
      - file: wazuh-repository
      {%- endif %}
    {%- endif %}
