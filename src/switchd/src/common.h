/* Small shared helpers: pattern checks, UCI values. */
#ifndef SWITCHD_COMMON_H
#define SWITCHD_COMMON_H
#include "sv.h"
#include "board.h"
#include <string.h>

/* assert(ok, prefix..msg) */
#define CHECKF(ok, ...) do { if (!(ok)) swd_fail(__VA_ARGS__); } while (0)

int m_digits(const char *s);          /* ^%d+$ */
int m_posint(const char *s);          /* ^[1-9]%d*$ */
int m_netdev(const char *s);          /* ^[%w_.:-]+$, 1..15 */
int m_word(const char *s);            /* ^[%w_]+$ */
int m_mac(const char *s);             /* ^%x%x:.. (6 groups) */
int m_has_cntrl(const char *s);       /* find('[%c]') */
double tonum(const char *s);          /* decimal tonumber; NAN on failure */
char *lower(const char *s);
int streq(const char *a, const char *b);   /* both non-NULL and equal */
#define STREQ(a, b) streq((a), (b))

/* 2^p and bit helpers on double masks */
double pow2(int p);
int bitset(double mask, int i);
double bor_d(double a, double b);

/* UCI option value is '0' / '1' */
int is01(const sv *v);
int val_is(const sv *v, const char *s);

/* array contains string s */
int sv_arr_has(const sv *a, const char *s);
/* number to string (tostring 5.1 semantics) */
#define NUMTXT(n) sv_num_text(n)
/* stable sort of a string array by a key function */
void sort_by_asic(const char **v, int n);   /* ascending (BD.asic[x] or 99) */
#endif
