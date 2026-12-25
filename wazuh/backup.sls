{# Independent, local Manager XML only. #}
{%- set data = salt['pillar.get']('wazuh_backup', {}) %}
{%- if data is not mapping or data.get('action') not in ['create', 'restore'] %}
  {{ raise('Expected wazuh_backup action') }}
{%- endif %}
{%- set name = data.get('name') %}
{%- set major = data.get('major') %}
{%- if name is not string or not (name | regex_match('^[A-Za-z0-9][A-Za-z0-9_-]{0,63}\\Z')) %}
  {{ raise('Invalid snapshot name') }}
{%- endif %}
{%- if major is not integer or major not in [4, 5] %}
  {{ raise('Expected Manager major 4 or 5') }}
{%- endif %}
{%- set restore = data.action == 'restore' %}
{%- set digests = ['expected_current_sha256', 'expected_backup_sha256'] %}
{%- set allowed = ['action', 'major', 'name'] + (['confirm_restore'] + digests if restore else []) %}
{%- for key in data if key not in allowed %}
  {{ raise('Unknown wazuh_backup parameter') }}
{%- endfor %}
{%- if restore %}
  {%- if data.get('confirm_restore') is not sameas true %}
    {{ raise('Restore requires confirm_restore: true') }}
  {%- endif %}
  {%- for key in digests %}
    {%- if data.get(key) is not string or not (data[key] | regex_match('^[a-f0-9]{64}\\Z')) %}
      {{ raise('Expected SHA-256 for current file and backup') }}
    {%- endif %}
  {%- endfor %}
{%- endif %}
wazuh-manager-backup:
  wazuh_backup.{{ 'restored' if restore else 'snapshot' }}:
    - name: {{ name | json }}
    - major: {{ major }}
{%- if restore %}
    - confirm_restore: true
    - expected_current_sha256: {{ data.expected_current_sha256 | json }}
    - expected_backup_sha256: {{ data.expected_backup_sha256 | json }}
{%- endif %}
