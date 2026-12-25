wazuh_resources:
  profile: default
  groups:
    linux:
      source: salt://examples/files/linux-agent.conf
    monitoring: {}

wazuh_memberships:
  profile: default
  agents:
    edge-01:
      identifier: '001'
      groups: [linux, monitoring]
      exact: false
