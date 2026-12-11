#!/bin/sh
# xgs-ssh.sh [command...] - root on the NPU over mvmgmt0 with the vendor x86 key. The NPU address
# on mvmgmt0 is fixed (MAC 02:00:5e:00:56:8b on every board). Called through a link (xgs-poe ...),
# the link name is the NPU command. mvmgmt0 lives in the private NPU network namespace.
applet=$(basename "$0")
[ "$applet" = xgs-ssh.sh ] && applet=
ns=
[ -x /usr/sbin/npud ] && /usr/sbin/npud ns-exec true 2>/dev/null && ns="/usr/sbin/npud ns-exec"
exec $ns ssh -i /opt/sophos/keys/mvmgt.x86 -o ConnectTimeout=10 -o IdentitiesOnly=yes -o PasswordAuthentication=no \
	-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
	root@fe80::7e5a:1cff:febc:48b%mvmgmt0 $applet "$@"
