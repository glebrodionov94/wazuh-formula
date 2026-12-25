{%- from "wazuh/map.jinja" import mapdata as cfg, windows, major, rb, en with context %}

include:
  - {{ 'wazuh.package.install' if rb.enabled else 'wazuh.config.file' }}

{%- if major == 5 and cfg.role == 'manager' %}
wazuh-credentials:
  test.fail_without_changes:
    - name: Wazuh 5 manager prerequisites
    - comment: Provision Wazuh 5 manager credentials and certificates before service activation
    - unless: /var/wazuh-manager/bin/wazuh-manager-resolve-credentials --check
    - require:
      - pkg: wazuh-package
{%- endif %}

{%- if en.enabled %}
wazuh-enrollment:
  wazuh_registration.registered:
    - name: {{ en.agent_name | json }}
    - major: {{ major }}
    {%- for field in ['token_ref','password_ref','manager','port','ca_path','timeout','groups'] if field in en %}
    - {{ field }}: {{ en[field] | json }}
    {%- endfor %}
    - require:
      - pkg: wazuh-package
      {%- if not cfg.preserve_agent_config %}
      - file: wazuh-config
      {%- endif %}
{%- elif major == 5 and cfg.role == 'agent' %}
wazuh-enrollment:
  test.fail_without_changes:
    - name: Wazuh 5 agent enrollment requires a nonempty client.keys
    - comment: Enroll the Wazuh 5 agent using a protected token file before starting it
    {# win_file.stats raises when no keys exist. A missing file must block startup. #}
    {%- set key_path = 'C:\\Program Files (x86)\\ossec-agent\\client.keys' if windows else '/var/ossec/etc/client.keys' %}
    {%- if not windows or salt['file.file_exists'](key_path) %}
    - unless:
      - fun: file.stats
        path: {{ key_path | json }}
        get_return: size
    {%- endif %}
    - require:
      - pkg: wazuh-package
{%- endif %}

{%- if rb.enabled %}
wazuh-config:
  wazuh_manager_config.guarded:
    - name: {{ '/etc/wazuh-manager/wazuh-manager.conf' if major == 5 else '/var/ossec/etc/ossec.conf' }}
    - major: {{ major }}
    - settings: {{ cfg.manager | json }}
    - retain: {{ rb.get('retain', 5) }}
    - health_timeout: {{ rb.get('health_timeout', 120) }}
    - require:
      - pkg: wazuh-package
      {%- if major == 5 %}
      - test: wazuh-credentials
      {%- endif %}
{%- endif %}

wazuh-service:
  service.running:
    - name: {{ 'WazuhSvc' if windows else 'wazuh-' ~ cfg.role }}
    - enable: true
    - require:
      - pkg: wazuh-package
    {%- if major == 5 and cfg.role == 'manager' %}
      - test: wazuh-credentials
    {%- elif en.enabled %}
      - wazuh_registration: wazuh-enrollment
    {%- elif major == 5 %}
      - test: wazuh-enrollment
    {%- endif %}
    {%- if rb.enabled %}
      - wazuh_manager_config: wazuh-config
    {%- elif cfg.manager is not none %}
    - watch:
      - wazuh_manager_config: wazuh-config
    {%- elif cfg.config_source or (cfg.role == 'agent' and not cfg.preserve_agent_config) %}
    - watch:
      - file: wazuh-config
    {%- endif %}
