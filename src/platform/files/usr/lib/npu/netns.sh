#!/bin/sh
# Move the NPU side devices (non-front pports, mv-pcimux0, mvmgmt0) into their private namespace.
# Found by netlink: the mux's sysfs name differs from its interface name. Front ports stay.

NPU_NETNS_LOG=${NPU_NETNS_LOG:-/tmp/sysinit.log}
npu_netns_log() { echo "netns: $*" >> "$NPU_NETNS_LOG"; }

# stdin: `ip -o link show` lines; stdout: the NPU internal device names, one per line.
# Pure text so the test can feed recorded output.
npu_netns_internal() {
	awk -F': ' '
		$2 ~ /^(mvmgmt0|mv-pcimux[0-9]+)(@|$)/ { print $2; next }
		/ pport / || /pport_l[0-9]/ { print $2 }' | sed 's/@.*//' | awk '$0 !~ /^Port/ && !seen[$0]++'
}

# move and configure; returns 0 when every device found was moved
npu_netns_setup() {
	local cmsg='pport_l254' devs d fail=0 moved=
	[ -e /proc/npu/netns ] || { npu_netns_log "npu.ko has no /proc/npu/netns, devices stay in the default namespace"; return 1; }
	if ! /usr/sbin/npud ns-init >> "$NPU_NETNS_LOG" 2>&1; then
		npu_netns_log "ns-init failed, devices stay in the default namespace"
		return 1
	fi
	devs=$(ip -o link show 2>/dev/null | npu_netns_internal)
	[ -n "$devs" ] || { npu_netns_log "no NPU internal device found (ip -o link show type pport)"; return 1; }
	for d in $devs; do
		if /usr/sbin/npud ns-move "$d" >> "$NPU_NETNS_LOG" 2>&1; then moved="$moved $d"
		else npu_netns_log "$d NOT moved"; fail=1; fi
	done
	npu_netns_log "moved:$moved"
	/usr/sbin/npud ns-exec sh -c "
		ip link set dev mv-pcimux0 up 2>&1 || echo 'netns: mv-pcimux0 up failed'
		ip link set dev mvmgmt0 up 2>&1 || echo 'netns: mvmgmt0 up failed'
		if ip link show dev $cmsg >/dev/null 2>&1; then
			sysctl -q -w net.ipv6.conf.$cmsg.disable_ipv6=1
			ip address add 169.254.128.2/30 dev $cmsg
			ip link set dev $cmsg mtu 9000 arp off up
		else echo 'netns: $cmsg absent inside the namespace'; fi
		ip -o link show | sed 's/^/netns: inside: /'" >> "$NPU_NETNS_LOG" 2>&1
	# what the default namespace still shows of them is a failure, logged in full
	local left; left=$(ip -o link show 2>/dev/null | npu_netns_internal)
	[ -z "$left" ] || { npu_netns_log "STILL VISIBLE in the default namespace: $(echo $left)"; fail=1; }
	return $fail
}
