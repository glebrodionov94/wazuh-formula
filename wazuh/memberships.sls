{# Controller-only second phase: agents and groups must already exist. #}
{%- set data = salt['pillar.get']('wazuh_memberships', {}) %}
{%- if data is not mapping or data.get('agents') is not mapping or not data.agents %}
  {{ raise('wazuh_memberships.agents must be a non-empty mapping') }}
{%- endif %}
{%- for key in data if key not in ['profile', 'agents'] %}
  {{ raise('Unknown wazuh_memberships parameter') }}
{%- endfor %}
{%- set profile = data.get('profile', 'default') %}
{%- if profile is not string or not profile | trim %}
  {{ raise('Expected a non-empty Wazuh profile name') }}
{%- endif %}
{%- set ids = [] %}
{%- for name, cfg in data.agents.items() %}
{%- if name is not string or not (name | regex_match('^[a-zA-Z0-9._-]{1,128}\Z')) or cfg is not mapping %}
  {{ raise('Each registered agent name must map to a configuration') }}
{%- endif %}
{%- for key in cfg if key not in ['identifier', 'groups', 'exact'] %}
  {{ raise('Unknown agent membership parameter') }}
{%- endfor %}
{%- set identifier = cfg.get('identifier') %}
{%- if identifier is not string or not (identifier | regex_match('^[0-9]{3,16}\Z')) or identifier | int < 1 or identifier | int in ids %}
  {{ raise('Provide unique nonzero agent IDs as quoted strings, preserving leading zeros') }}
{%- endif %}
{%- do ids.append(identifier | int) %}
{%- set desired = cfg.get('groups') %}
{%- if desired is not sequence or desired is string or desired is mapping or not desired %}
  {{ raise('Each agent requires a non-empty list of existing groups') }}
{%- endif %}
{%- for group in desired %}
{%- if group is not string or not (group | regex_match('^[a-zA-Z0-9._-]{1,128}\Z')) or group | lower in ['.', '..', 'all'] %}
  {{ raise('Invalid membership group') }}
{%- endif %}
{%- endfor %}
{%- set exact = cfg.get('exact', false) %}
{%- if exact is not sameas true and exact is not sameas false %}
  {{ raise('exact must be a boolean') }}
{%- endif %}
wazuh-member-{{ name }}:
  wazuh_agent.managed:
    - name: {{ name | json }}
    - identifier: {{ identifier | json }}
    - verify_name: true
    - profile: {{ profile | json }}
    - groups: {{ desired | json }}
    - exact: {{ exact | json }}
{%- endfor %}
