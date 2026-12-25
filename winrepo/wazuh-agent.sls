wazuh-agent:
  '4.14.12':
    full_name: 'Wazuh Agent'
    installer: 'https://packages.wazuh.com/4.x/windows/wazuh-agent-4.14.12-1.msi'
    install_flags: '/qn /norestart'
    msiexec: true
    source_hash: 'sha256=771889b0e84b40cef96a4c68aa449ab383423f4950c876a74991fa5399da80ef'
    reboot: false
  '5.0.0':
    full_name: 'Wazuh Agent'
    installer: 'https://packages.wazuh.com/production/5.x/windows/wazuh-agent-5.0.0.msi'
    install_flags: '/qn /norestart'
    msiexec: true
    source_hash: 'sha256=c20319cc6a33f226e7562367c41f362c24f53c2ebc8d1eda6ac6642d9f962be0'
    reboot: false
