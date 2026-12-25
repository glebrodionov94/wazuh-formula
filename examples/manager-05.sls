wazuh_deploy:
  role: manager
  manager:
    node_name: manager05
    remote_port: 1517
    cluster_port: 1516
    log_format: plain
    indexer_url: https://indexer.example.org:9200
