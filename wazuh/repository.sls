{# One scoped Deb822 source. No global APT keyring and no remote key lookup. #}
{%- if grains.get('os') != 'Debian' or grains.get('osmajorrelease') | string != '12' or grains.get('osarch') != 'amd64' %}
  {{ raise('wazuh.repository requires Debian 12 amd64') }}
{%- endif %}
{%- set repo = salt['pillar.get']('wazuh_repository', none) %}
{%- if repo is not mapping %}
  {{ raise('Set wazuh_repository to an explicit mapping') }}
{%- endif %}
{%- for field in repo if field not in ['uri', 'key_source', 'key_sha256'] %}
  {{ raise('Unknown wazuh_repository parameter') }}
{%- endfor %}
{%- set v5 = (salt['pillar.get']('wazuh_deploy:version', '') | string).startswith('5.') %}
{%- set uri = repo.get('uri', 'https://packages.wazuh.com/production/5.x/apt/' if v5 else 'https://packages.wazuh.com/4.x/apt/') %}
{%- set source = repo.get('key_source') %}
{%- set expected = repo.get('key_sha256') %}
{%- if uri is not string or '..' in uri or not (uri | regex_match('^(https://[a-zA-Z0-9][a-zA-Z0-9.-]*(:[0-9]{1,5})?/|file:///)[a-zA-Z0-9_./-]*\Z')) %}
  {{ raise('Expected a credential-free HTTPS or absolute file mirror URI') }}
{%- endif %}
{%- if source is not string or '..' in source or not (source | regex_match('^salt://[a-zA-Z0-9_./-]+[.]asc\Z')) %}
  {{ raise('Provide a trusted salt:// public key in ASCII armor') }}
{%- endif %}
{%- if expected is not string or not (expected | regex_match('^[a-f0-9]{64}\Z')) %}
  {{ raise('Pin the exact public key file using lowercase SHA-256') }}
{%- endif %}
{%- set key = salt['cp.get_file_str'](source, saltenv=saltenv) %}
{%- if key is not string or key | length > 65536 or salt['hashutil.digest'](key, 'sha256') != expected %}
  {{ raise('Missing, oversized or untrusted Wazuh public key') }}
{%- endif %}
{%- if not key.startswith('-----BEGIN PGP PUBLIC KEY BLOCK-----') or not key.rstrip().endswith('-----END PGP PUBLIC KEY BLOCK-----') or key.count('-----BEGIN') != 1 %}
  {{ raise('Expected exactly one public key armor block') }}
{%- endif %}

{%- set check = salt['pillar.get']('wazuh_deploy:preflight', none) %}
{%- if check is not none %}
  {%- from "wazuh/map.jinja" import preflight_enabled with context %}
  {%- if preflight_enabled %}
include:
  - wazuh.preflight
  {%- endif %}
{%- endif %}

wazuh-repository-validator:
  file.managed:
    - name: /usr/local/libexec/wazuh-check-apt.py
    - source: salt://wazuh/files/check_repository.py
    - makedirs: true
    {%- if check is not none and preflight_enabled %}
    - require:
      - wazuh_preflight: wazuh-preflight
    {%- endif %}
    - user: root
    - group: root
    - mode: '0644'

wazuh-repository:
  file.managed:
    - name: /etc/apt/sources.list.d/wazuh-salt.sources
    - user: root
    - group: root
    - mode: '0644'
    - show_changes: false
    - tmp_ext: '.sources'
    - check_cmd: /usr/bin/python3 /usr/local/libexec/wazuh-check-apt.py
    - contents: |
        Types: deb
        URIs: {{ uri }}
        Suites: stable
        Components: main
        Architectures: amd64
        Signed-By:
        {%- for line in key.splitlines() %}
         {{ line if line else '.' }}
        {%- endfor %}
    - require:
      - file: wazuh-repository-validator
