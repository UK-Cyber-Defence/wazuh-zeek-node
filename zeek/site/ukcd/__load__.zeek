##! UK Cyber Defence Zeek sensor scripts.
##!
##! Loaded by ukcd-local.zeek. Each script can be tuned with redefs in
##! /opt/zeek/etc/zeek-node/node-config.zeek, which zeek-node-configure
##! generates from the node's configuration.

@load ./main
@load ./log-extensions
@load ./site-roles
@load ./wazuh-logs
@load ./ics
@load ./scan
@load ./dns-tunnelling
@load ./intel
@load ./services
@load ./protocols
@load ./first-seen
@load-sigs ./mining
