/* Inbound SA lookup map of bond slaves and bridge ports: npu.ko l3dev -> agent em table -> hash back to npu.ko (espmap.c). */
#ifndef NPUD_ESPMAP_H
#define NPUD_ESPMAP_H
#include "daemon.h"

#define ESPMAP_PATH "/sys/kernel/npu/l3dev/espmap"
#define ESPMAP_PORTS 128
/* npu.ko text ("hash=<8 hex>", "acked=<8 hex>|-", "<port> <lookup port>" in port order, then
 * "<port>.<vid> <lookup port>" in (port, VID) order) -> {hash, acked, lines (agent transaction), want
 * (em-status line once it holds)}; NULL when malformed */
lt *espmap_plan(const char *text);
/* program the agent when its table differs (first "-" to npu.ko when it had confirmed this very map:
 * the agent lost it), then confirm the hash to npu.ko; 0 confirmed */
int espmap_step(npud_ctx *x, const char *path);

#define BRIDGE_ESP_PATH "/sys/kernel/npu/l3dev/bridge_esp"
/* npu.ko lets a bridge carry ESP SAs (its frames then leave on the port, past ebtables) only while
 * switchd sees no bridge firewall, the verdict a bridge underlay is taken on: write 1 or 0 when the
 * file differs; 0 done or no such file */
int bridge_esp_step(const char *path, const lt *switchd_facts);
#endif
