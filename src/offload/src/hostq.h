#ifndef XGS_HOSTQ_H
#define XGS_HOSTQ_H
/* This box's own addresses, ascending (IPv6 in byte order), published with the context table. */
#define HL_N4 256
#define HL_N6 256
struct hlcfg { int n4,n6; u32 a4[HL_N4]; u8 a6[HL_N6][16]; };
#endif
