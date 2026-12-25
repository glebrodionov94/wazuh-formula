{# Explicit controller operation only; never included by wazuh.init. #}
{%- set plan = salt['pillar.get']('wazuh_rolling', {}) %}
{%- set fields = ['controller_id', 'operation_id', 'cluster', 'profile'] %}
{%- if plan is not mapping or plan | length != 6 or plan.get('confirm_restart') is not sameas true
      or plan.get('controller_id') != opts['id'] %}
  {{ raise('Invalid rolling plan: require this controller and explicit confirmation') }}
{%- endif %}
{%- for field in fields %}
  {%- if plan.get(field) is not string or plan[field] | lower == 'all'
        or not (plan[field] | regex_match('^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\\Z')) %}
    {{ raise('Invalid rolling identifier') }}
  {%- endif %}
{%- endfor %}
{%- set nodes = plan.get('nodes') %}
{%- if nodes is not sequence or nodes is mapping or nodes is string or not (3 <= nodes | length <= 32) %}
  {{ raise('Invalid rolling topology: require workers and master') }}
{%- endif %}
{%- set seen = [] %}
{%- for node in nodes %}
  {%- if node is not mapping or node | length != 3 or node.get('name') is not string
        or not (node.name | regex_match('^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\\Z'))
        or node.name | lower in seen or node.name | lower == 'all'
        or node.get('role') != ('master' if loop.last else 'worker')
        or node.get('version') is not string or not (node.version | regex_match('^4\\.[0-9]{1,3}\\.[0-9]{1,3}\\Z'))
        or node.version != nodes[0].version %}
    {{ raise('Invalid rolling node: require unique workers, master last and matching 4.x versions') }}
  {%- endif %}
  {%- do seen.append(node.name | lower) %}
{%- endfor %}
wazuh-rolling-restart:
  wazuh_rolling.restarted:
    - name: {{ plan.operation_id | json }}
    - controller_id: {{ plan.controller_id | json }}
    - cluster: {{ plan.cluster | json }}
    - profile: {{ plan.profile | json }}
    - confirm_restart: {{ plan.confirm_restart | json }}
    - nodes: {{ plan.nodes | json }}
