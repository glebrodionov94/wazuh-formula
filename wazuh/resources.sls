{# Separate controller state. Never run API reconciliation during package bootstrap. #}
{%- set data = salt['pillar.get']('wazuh_resources', {}) %}
{%- if data is not mapping or data.get('groups') is not mapping or not data.groups %}
  {{ raise('wazuh_resources.groups must be a non-empty mapping') }}
{%- endif %}
{%- for key in data if key not in ['profile', 'groups'] %}
  {{ raise('Unknown wazuh_resources key') }}
{%- endfor %}
{%- set profile = data.get('profile', 'default') %}
{%- if profile is not string or not profile %}
  {{ raise('Set a named API profile') }}
{%- endif %}
{%- for name, options in data.groups.items() %}
{%- if name is not string or not (name | regex_match('^[a-zA-Z0-9._-]{1,128}\\Z')) or name | lower in ['.', '..', 'all'] %}
  {{ raise('Invalid Wazuh group name') }}
{%- endif %}
{%- if options is not mapping or options | length > 1 or (options and 'source' not in options and 'policies' not in options) %}
  {{ raise('A group accepts either source or policies, not both') }}
{%- endif %}
{%- if 'policies' in options %}
  {%- set policies = options.policies %}
  {%- if not policies or policies is string or (policies is not mapping and policies is not sequence) %}
    {{ raise('Expected a non-empty policy mapping or list of mappings') }}
  {%- endif %}
  {%- if policies is not mapping %}
    {%- for block in policies if block is not mapping or not block %}
      {{ raise('Expected non-empty policy mappings') }}
    {%- endfor %}
  {%- endif %}
{%- endif %}
{%- if 'source' in options and (options.source is not string or not options.source.startswith('salt://') or '..' in options.source) %}
  {{ raise('Expected a trusted salt:// agent.conf source') }}
{%- endif %}
wazuh-group-{{ name }}:
  wazuh_group.present:
    - name: {{ name | json }}
    - profile: {{ profile | json }}
    {%- if 'source' in options %}
    - source: {{ options.source | json }}
    - saltenv: {{ saltenv | json }}
    {%- elif 'policies' in options %}
    - policies: {{ options.policies | json }}
    {%- endif %}
{%- endfor %}
