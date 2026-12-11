#ifndef XGS_PP2_GUARD_H
#define XGS_PP2_GUARD_H

/* All indexed-register users must enter this gate, including firmware writers. */
struct pp2_guard { unsigned held; };
static inline int pp2_guard_try(struct pp2_guard *g)
{
 return !__atomic_exchange_n(&g->held, 1, __ATOMIC_ACQUIRE);
}
static inline void pp2_guard_leave(struct pp2_guard *g)
{
 __atomic_store_n(&g->held, 0, __ATOMIC_RELEASE);
}
#endif
