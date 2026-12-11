#!/bin/sh
# NPU boot service. One fixed management interface, no remote command interpreter.
# A restarted process retains its key and replay state until NPU reboot.
exec 9>/tmp/npucmdd.lock
flock -n 9 || exit 0
while :; do
 if [ -r /tmp/npucmd-key ] && [ -r /tmp/npucmd-peer ]; then
  /opt/sophos/agent/npucmdd "$(cat /tmp/npucmd-peer)" /tmp/npucmd-key /tmp/npucmd-seq /opt/sophos/agent/agent.so
 fi
 sleep 2
done
