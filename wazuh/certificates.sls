{# Independent, read-only local certificate assertions. Never render key material. #}
{%- set data = salt['pillar.get']('wazuh_certificates', {}) %}
{%- if data is not mapping or not data or data | length > 64 %}
  {{ raise('Expected wazuh_certificates mapping with 1 to 64 checks') }}
{%- endif %}
{%- for name, cert in data.items() %}
{%- if name is not string or not (name | regex_match('^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\\Z')) %}
  {{ raise('Invalid certificate label') }}
{%- endif %}
{%- if cert is not mapping or 'cert_path' not in cert %}
  {{ raise('Expected certificate settings with cert_path') }}
{%- endif %}
{%- for key in cert if key not in ['cert_path', 'key_path', 'ca_path', 'hostname', 'min_days'] %}
  {{ raise('Unknown certificate setting') }}
{%- endfor %}
{%- for key in ['cert_path', 'key_path', 'ca_path'] if key in cert %}
  {%- set path = cert[key] %}
  {%- if path is not string or path | length > 4096 or not path.isprintable()
         or not (path | regex_match('^(?:[A-Za-z]:)?/[^/\\\\]'))
         or '..' in path.split('/') or '\\' in path or path.endswith('/') %}
    {{ raise('Invalid local path for certificate check') }}
  {%- endif %}
{%- endfor %}
{%- if 'hostname' in cert %}
  {%- set host = cert.hostname %}
  {%- if host is not string or host | length > 253 or not (host | regex_match(
      '^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*|[0-9A-Fa-f.]*:[0-9A-Fa-f.]*:[0-9A-Fa-f:.]*)\\Z')) %}
    {{ raise('Invalid hostname for certificate check') }}
  {%- endif %}
{%- endif %}
{%- set days = cert.get('min_days', 0) %}
{%- if days is not integer or days < 0 or days > 36500 %}
  {{ raise('Invalid min_days: expected integer from 0 to 36500') }}
{%- endif %}
wazuh-certificate-{{ name }}:
  wazuh_certificate.valid:
    - name: {{ name | json }}
    - certificate: {{ cert | json }}
{%- endfor %}
