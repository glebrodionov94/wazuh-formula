{%- from "wazuh/map.jinja" import mapdata as cfg, windows, major with context %}

include:
  - wazuh.config.file

{%- if major == 5 and cfg.role == 'manager' %}
wazuh-credentials:
  test.fail_without_changes:
    - name: Wazuh 5 manager prerequisites
    - comment: Provision Wazuh 5 manager credentials and certificates before service activation
    - unless: /var/wazuh-manager/bin/wazuh-manager-resolve-credentials --check
    - require:
      - pkg: wazuh-package
{%- endif %}

{%- if major == 5 and cfg.role == 'agent' %}
wazuh-enrollment:
  test.fail_without_changes:
    - name: Wazuh 5 agent enrollment
    - comment: Enroll the Wazuh 5 agent using a protected token file before starting it
    - unless:
      - fun: file.stats
        path: {{ "'C:\\Program Files (x86)\\ossec-agent\\client.keys'" if windows else '/var/ossec/etc/client.keys' }}
        get_return: size
    - require:
      - pkg: wazuh-package
{%- endif %}

wazuh-service:
  service.running:
    - name: {{ 'WazuhSvc' if windows else 'wazuh-' ~ cfg.role }}
    - enable: true
    - require:
      - pkg: wazuh-package
    {%- if major == 5 and cfg.role == 'manager' %}
      - test: wazuh-credentials
    {%- elif major == 5 %}
      - test: wazuh-enrollment
    {%- endif %}
    {%- if cfg.manager is not none %}
    - watch:
      - wazuh_manager_config: wazuh-config
    {%- elif cfg.config_source or (cfg.role == 'agent' and not cfg.preserve_agent_config) %}
    - watch:
      - file: wazuh-config
    {%- endif %}
