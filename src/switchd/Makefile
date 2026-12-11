# switchd: XGS136/XGS138 switch daemon (L2 plan compiler, ownership, chip transactions, event driven).
#
# Built by package/switchd with the OpenWrt 24.10.8 x86_64 SDK; needs libubox, libubus and libuci.
CC      ?= cc
CFLAGS  ?= -O2 -g
CFLAGS  += -std=gnu11 -Wall -Wextra -Wno-unused-parameter -Wno-sign-compare -Wno-missing-field-initializers
B       := build

DAEMON := sv common board mcast brvlan l2 l2_uci l2_mc l2_stp l2_ctrl l2_facts l2_auto lag qos storm plan l2_service switch_info \
	l2_txpure l2_control mcsnoop lifmode led boot_led config config_uci nl_l2 chip chip_ml2 facts_live sha256 engine \
	l2_tcam_guard io_l2 stpcut mcsnoop_io led_ctl ubus_sv fast_stp switchd
DAEMON_OBJ := $(addprefix $(B)/d-,$(addsuffix .o,$(DAEMON)))
ML2_DIR ?= ../switch/ml2
ML2_OBJ := $(addprefix $(B)/ml2-,$(addsuffix .o,crypto ml2proto ml2io typed client npuns))

daemon: $(B)/switchd

$(B):
	mkdir -p $(B)

$(B)/ml2-%.o: $(ML2_DIR)/%.c $(ML2_DIR)/*.h $(ML2_DIR)/typed.def | $(B)
	$(CC) -I$(ML2_DIR) $(CFLAGS) -c -o $@ $<

$(B)/d-%.o: src/%.c src/*.h | $(B)
	$(CC) -Isrc -I$(ML2_DIR) $(CFLAGS) -c -o $@ $<

$(B)/switchd: $(DAEMON_OBJ) $(ML2_OBJ)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ -lubus -lubox -luci -lm -pthread

clean:
	rm -rf $(B)

.PHONY: daemon clean
