CC ?= cc
CFLAGS ?= -O2 -g
CFLAGS += -std=gnu11 -Wall -Wextra -Werror
ifeq ($(XGS_U1_DIAGNOSTIC),1)
CFLAGS += -DXGS_U1_DIAGNOSTIC
endif
COMMON = crypto.c ml2proto.c typed.c npuns.c
HEADERS = $(wildcard *.h) typed.def
all: npucmdd npucmd
npucmdd: npucmdd.c hardware.c jobs.c agent.c ml2io.c $(COMMON) ml2proto.h ml2io.h
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ npucmdd.c hardware.c jobs.c agent.c ml2io.c $(COMMON) -ldl -pthread
npucmd: npucmd.c rssctl.c sfp_eeprom.c client.c bootstrap.c pppoe_sid.c ml2io.c $(COMMON) ml2proto.h ml2io.h
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ npucmd.c rssctl.c sfp_eeprom.c client.c bootstrap.c pppoe_sid.c ml2io.c $(COMMON)
npucmdd npucmd: $(HEADERS)
clean:
	rm -f npucmdd npucmd
.PHONY: all clean
