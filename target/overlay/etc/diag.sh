#!/bin/sh
# Copyright (C) 2006-2019 OpenWrt.org
#
# The front status lamp shows the early boot stages here. "done" is left to
# switchd, which lights the lamp steady only once the switch chip plan, the NPU and the
# management channel are up.

. /lib/functions.sh
. /lib/functions/leds.sh

status_led="xgs:green:status"

set_state() {
	case "$1" in
	preinit)
		status_led_blink_preinit
		;;
	failsafe)
		status_led_blink_failsafe
		;;
	preinit_regular|upgrade)
		status_led_blink_preinit_regular
		;;
	done)
		;;
	esac
}
