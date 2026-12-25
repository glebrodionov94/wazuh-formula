{%- from "wazuh/map.jinja" import mapdata as cfg, pf, installed, major, preflight_enabled with context %}
{%- set m = cfg.manager or {} %}
{%- set ports = [m.get('remote_port', 1517 if major == 5 else 1514), m.get('enrollment_port', 1515), m.get('cluster_port', 1516), 55000] + ([1514] if major == 5 else []) if pf.get('check_ports') and not installed else [] %}
{%- if preflight_enabled %}
wazuh-preflight:
  wazuh_preflight.checked:
    - name: {{ cfg.role }}
    - min_memory_mb: {{ pf.get('min_memory_mb', 0) }}
    - min_free_disk_gb: {{ pf.get('min_free_disk_gb', 0) }}
    - disk_path: {{ pf.get('disk_path') | json }}
    - certificates: {{ pf.get('certificates', []) | json }}
    - ports: {{ ports | json }}
{%- else %}
wazuh-preflight:
  test.nop:
    - comment: Role, version and platform validated; no optional capacity checks configured
{%- endif %}
