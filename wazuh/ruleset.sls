{# Controller only: Wazuh 4.x user XML files, no activation or removal. #}
{%- set data = salt['pillar.get']('wazuh_ruleset', {}) %}
{%- if data is not mapping %}
  {{ raise('Expected wazuh_ruleset mapping') }}
{%- endif %}
{%- for key in data if key not in ['profile', 'rules', 'decoders'] %}
  {{ raise('Unknown wazuh_ruleset parameter') }}
{%- endfor %}
{%- set profile = data.get('profile', 'default') %}
{%- if profile is not string or not (profile | regex_match('^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\\Z')) %}
  {{ raise('Invalid profile name') }}
{%- endif %}
{%- for kind in ['rules', 'decoders'] %}
{%- set files = data.get(kind, {}) %}
{%- if files is not mapping %}
  {{ raise('Expected a mapping of XML filenames') }}
{%- endif %}
{%- for name, cfg in files.items() %}
{%- if name is not string or not (name | regex_match('^[A-Za-z0-9][A-Za-z0-9_.-]{0,119}\\.xml\\Z')) %}
  {{ raise('Invalid XML filename') }}
{%- endif %}
{%- if cfg is not mapping %}
  {{ raise('Expected file settings with source') }}
{%- endif %}
{%- for key in cfg if key not in ['source', 'allow_update'] %}
  {{ raise('Unknown file setting') }}
{%- endfor %}
{%- set source = cfg.get('source') %}
{%- if source is not string or not (source | regex_match('^salt://(?:[A-Za-z0-9_-][A-Za-z0-9._-]*/)*[A-Za-z0-9_-][A-Za-z0-9._-]*\\.xml\\Z')) %}
  {{ raise('Invalid salt:// XML source') }}
{%- endif %}
{%- set update = cfg.get('allow_update', false) %}
{%- if update is not sameas true and update is not sameas false %}
  {{ raise('allow_update must be a boolean') }}
{%- endif %}
wazuh-{{ kind }}-{{ name }}:
  wazuh_ruleset.file_present:
    - name: {{ name | json }}
    - kind: {{ kind | json }}
    - source: {{ source | json }}
    - saltenv: {{ saltenv | json }}
    - profile: {{ profile | json }}
    - allow_update: {{ update | json }}
{%- endfor %}
{%- endfor %}
{%- if not data.get('rules') and not data.get('decoders') %}
  {{ raise('Expected wazuh_ruleset.rules or wazuh_ruleset.decoders with at least one file') }}
{%- endif %}
