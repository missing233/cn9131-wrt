#ifndef NPUD_PERPKT_H
#define NPUD_PERPKT_H
#include <stdbool.h>
#include <stddef.h>

/* One /proc/npu/perpkt line: "<family> <table> <chain> <rule> <element> <connections>".
 * <rule> is the position in the chain (xtables) or the rule handle (nftables). The sizes are the
 * producer's (npu.ko sub_perpkt.c): nft table and chain names are printed up to 64 bytes. */
struct perpkt_line {
	char family[8], table[65], chain[65], element[32];
	unsigned long long rule;
	unsigned int connections;
};

/* false unless the line is exactly six fields that fit: nothing is cut short */
bool perpkt_parse(const char *l, size_t len, struct perpkt_line *o);
#endif
