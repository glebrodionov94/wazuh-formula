{# Controller only. Do not resolve SDB credentials during render. #}
{%- set data = salt['pillar.get']('wazuh_rbac', {}) %}
{%- set sections = ['roles', 'policies', 'users', 'role_policies', 'user_roles'] %}
{%- if data is not mapping %}
  {{ raise('Expected wazuh_rbac mapping') }}
{%- endif %}
{%- for key in data if key not in sections and key != 'profile' %}
  {{ raise('Unknown wazuh_rbac parameter') }}
{%- endfor %}
{%- set profile = data.get('profile', 'default') %}
{%- set identifier = '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\\Z' %}
{%- if profile is not string or not (profile | regex_match(identifier)) %}
  {{ raise('Invalid profile name') }}
{%- endif %}
{%- macro check_name(name) -%}
  {# Salt matches requisites against both state IDs and names. #}
  {%- if name is not string or not (name | regex_match(identifier)) or name.startswith('wazuh-rbac-') %}
    {{ raise('Invalid RBAC name') }}
  {%- endif %}
{%- endmacro %}
{%- macro check_list(entries, binding=false) -%}
  {%- if entries is not sequence or entries is string or entries is mapping or not entries %}
    {{ raise('Expected a non-empty list of strings') }}
  {%- endif %}
  {%- for item in entries %}
    {%- if binding %}
      {{- check_name(item) }}
    {%- elif item is not string or not (item | regex_match('^[A-Za-z0-9_*][A-Za-z0-9_.*:/@-]*\\Z')) %}
      {{ raise('Invalid policy entry') }}
    {%- endif %}
  {%- endfor %}
  {%- if entries | unique | list | length != entries | length %}
    {{ raise('Duplicate entry in list') }}
  {%- endif %}
{%- endmacro %}
{%- for section in sections %}
  {%- if data.get(section, {}) is not mapping %}
    {{ raise('Expected a mapping in each RBAC section') }}
  {%- endif %}
  {%- for name in data.get(section, {}) %}
    {{- check_name(name) }}
  {%- endfor %}
{%- endfor %}
{%- set roles = data.get('roles', {}) %}
{%- set policies = data.get('policies', {}) %}
{%- set users = data.get('users', {}) %}
{%- set role_policies = data.get('role_policies', {}) %}
{%- set user_roles = data.get('user_roles', {}) %}
{%- if not (roles or policies or users or role_policies or user_roles) %}
  {{ raise('Expected wazuh_rbac with at least one resource or binding') }}
{%- endif %}

{%- for name, cfg in roles.items() %}
{%- if cfg is not mapping or cfg %}
  {{ raise('Role settings must be an empty mapping') }}
{%- endif %}
wazuh-rbac-role-{{ name }}:
  wazuh_rbac.role_present:
    - name: {{ name | json }}
    - profile: {{ profile | json }}
{%- endfor %}

{%- for name, cfg in policies.items() %}
{%- if cfg is not mapping %}
  {{ raise('Expected policy settings') }}
{%- endif %}
{%- for key in cfg if key not in ['actions', 'resources', 'effect', 'allow_update'] %}
  {{ raise('Unknown policy setting') }}
{%- endfor %}
{%- if cfg.get('effect') not in ['allow', 'deny'] %}
  {{ raise('Invalid policy effect') }}
{%- endif %}
{{- check_list(cfg.get('actions')) }}
{{- check_list(cfg.get('resources')) }}
{%- set update = cfg.get('allow_update', false) %}
{%- if update is not sameas true and update is not sameas false %}
  {{ raise('allow_update must be a boolean') }}
{%- endif %}
wazuh-rbac-policy-{{ name }}:
  wazuh_rbac.policy_present:
    - name: {{ name | json }}
    - profile: {{ profile | json }}
    - policy:
        actions: {{ cfg.actions | json }}
        resources: {{ cfg.resources | json }}
        effect: {{ cfg.effect | json }}
    - allow_update: {{ update | json }}
{%- endfor %}

{%- for name, cfg in users.items() %}
{%- if cfg is not mapping or cfg | length != 1 or 'password_ref' not in cfg %}
  {{ raise('Only password_ref is required for API users') }}
{%- endif %}
{%- if cfg.password_ref is not string or not (cfg.password_ref | regex_match('^sdb://[A-Za-z0-9_-][A-Za-z0-9._-]*(?:/[A-Za-z0-9_-][A-Za-z0-9._-]*)+\\Z')) %}
  {{ raise('Invalid sdb:// credential reference') }}
{%- endif %}
wazuh-rbac-user-{{ name }}:
  wazuh_rbac.user_present:
    - name: {{ name | json }}
    - profile: {{ profile | json }}
    - password_ref: {{ cfg.password_ref | json }}
{%- endfor %}

{# Only require local declarations. Other references must already exist in Wazuh. #}
{%- for name, targets in role_policies.items() %}
{{- check_list(targets, binding=true) }}
{%- set deps = [] %}
{%- if name in roles %}
  {%- do deps.append({'wazuh_rbac': 'wazuh-rbac-role-' ~ name}) %}
{%- endif %}
{%- for target in targets if target in policies %}
  {%- do deps.append({'wazuh_rbac': 'wazuh-rbac-policy-' ~ target}) %}
{%- endfor %}
wazuh-rbac-bind-role-{{ name }}:
  wazuh_rbac.role_policies:
    - name: {{ name | json }}
    - profile: {{ profile | json }}
    - policies: {{ targets | json }}
    - exact: false
    - confirm_removal: false
    {%- if deps %}
    - require: {{ deps | json }}
    {%- endif %}
{%- endfor %}

{%- for name, targets in user_roles.items() %}
{{- check_list(targets, binding=true) }}
{%- set deps = [] %}
{%- if name in users %}
  {%- do deps.append({'wazuh_rbac': 'wazuh-rbac-user-' ~ name}) %}
{%- endif %}
{%- for target in targets %}
  {%- if target in roles %}
    {%- do deps.append({'wazuh_rbac': 'wazuh-rbac-role-' ~ target}) %}
  {%- endif %}
  {%- if target in role_policies %}
    {%- do deps.append({'wazuh_rbac': 'wazuh-rbac-bind-role-' ~ target}) %}
  {%- endif %}
{%- endfor %}
wazuh-rbac-bind-user-{{ name }}:
  wazuh_rbac.user_roles:
    - name: {{ name | json }}
    - profile: {{ profile | json }}
    - roles: {{ targets | json }}
    - exact: false
    - confirm_removal: false
    {%- if deps %}
    - require: {{ deps | json }}
    {%- endif %}
{%- endfor %}
