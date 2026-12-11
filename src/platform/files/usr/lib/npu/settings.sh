#!/bin/sh
# shared by sysinit and UCI reload; values are validated before they reach module parameters
cfg_bool() {
 local value
 value=$(uci -q get "npu.$1")
 case "$value" in 0|1) echo "$value";; *) echo "$2";; esac
}
cfg_delay() {
 local value
 value=$(uci -q get npu.ruleev.delay_ms)
 case "$value" in ''|*[!0-9]*) value=200;; esac
 [ "$value" -le 60000 ] 2>/dev/null || value=200
 echo "$value"
}
# millisecond parameter: $1 = npu key, $2 = default; not decimal or above 60000 gives the
# default (leading zeros stripped, or the kernel parses octal)
cfg_ms() {
 local value
 value=$(uci -q get "npu.$1")
 case "$value" in ''|*[!0-9]*) value=$2;; esac
 value=${value#"${value%%[!0]*}"}
 [ -n "$value" ] || value=0
 [ "${#value}" -le 5 ] && [ "$value" -le 60000 ] || value=$2
 echo "$value"
}
# configured parameters of an npu.ko subsystem as name=value words (parameter file <subsystem>_<name>)
npu_params() {
 case $1 in
 brnh|l2fwd|lifmode) echo "enable=$(cfg_bool "$1.enabled" 1)" ;;
 ruleev) echo "enable=$(cfg_bool ruleev.enabled 1) delay_ms=$(cfg_delay) ipset_enable=$(cfg_bool ruleev.ipset_enabled 1) ipset_min_interval_ms=$(cfg_ms ruleev.ipset_min_interval_ms 1000)" ;;
 esac
}
