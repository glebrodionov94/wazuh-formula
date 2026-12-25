wazuh_resources:
  profile: default
  groups:
    linux:
      source: salt://examples/files/linux-agent.conf
    monitoring: {}
