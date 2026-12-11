/* Included by ctl.c. The constructor arms this only for the pinned preload image.
 * NMP scheduling and SOCA wire-port updates share the PP2 indexed registers. */
#include "pp2_guard.h"
static struct pp2_guard mg_gate;
static int mg_enabled, mg_nmp, mg_soca;
#ifdef XGS_U1_DIAGNOSTIC
static int mg_diag_block;
#endif
static char *mg_nmp_ctx;
typedef void *(*mg_entry)(void *);
typedef int (*mg_create_fn)(pthread_t *, const void *, mg_entry, void *);
static mg_create_fn mg_create_real;
static void (*mg_attr_real)(void *, void *);

static void mg_lock(void)
{
 while (!pp2_guard_try(&mg_gate)) usleep(100);
}

#define MG_NMP_ENTRY ((mg_entry)0x415798UL)
#define MG_SOCA_ENTRY ((mg_entry)0x43c310UL)
#define MG_ATTR_SLOT ((void (**)(void *, void *))0x5ec988UL)
#define MG_ATTR_ENTRY ((void (*)(void *, void *))0x43d460UL)
#define MG_INIT_DONE (*(volatile unsigned *)0x5ecc48UL)
#define MG_INIT_PENDING (*(volatile unsigned char *)0x5ec968UL)
#define MG_SCHEDULE ((void (*)(void *))0x529d48UL)

static int mg_ready(void)
{
 #ifdef XGS_U1_DIAGNOSTIC
 if (mg_diag_block) return 0;
#endif
 /* main clears init_msg.pending only after pmode_poll_init_ports succeeds. */
 return __atomic_load_n(&mg_enabled, __ATOMIC_ACQUIRE) &&
        __atomic_load_n(&mg_nmp, __ATOMIC_ACQUIRE) &&
        __atomic_load_n(&mg_soca, __ATOMIC_ACQUIRE) &&
        MG_INIT_DONE && !MG_INIT_PENDING &&
        mg_nmp_ctx && !*(volatile unsigned *)(mg_nmp_ctx + 8);
}
static void mg_attr(void *request, void *reply)
{
 const char *payload = *(const char **)request;
 /* GIU guest operations can wait for NMP; only the five PP2 wire ports enter. */
 int wire = payload && *(const unsigned *)(payload + 8) < 5;
 if (wire) mg_lock();
 mg_attr_real(request, reply);
 if (wire) pp2_guard_leave(&mg_gate);
}
static void *mg_soca_main(void *arg)
{
 if (__atomic_load_n(MG_ATTR_SLOT, __ATOMIC_ACQUIRE) == MG_ATTR_ENTRY) {
  mg_attr_real = MG_ATTR_ENTRY;
  __atomic_store_n(MG_ATTR_SLOT, mg_attr, __ATOMIC_RELEASE);
  __atomic_store_n(&mg_soca, 1, __ATOMIC_RELEASE);
 }
 void *r = MG_SOCA_ENTRY(arg);
 __atomic_store_n(&mg_soca, 0, __ATOMIC_RELEASE);
 return r;
}
static void *mg_nmp_main(void *arg)
{
 char *p = arg;
 mg_nmp_ctx = p;
 __atomic_store_n(&mg_nmp, 1, __ATOMIC_RELEASE);
 while (!*(volatile unsigned *)(p + 8)) {
  usleep(100000);
  mg_lock();
  MG_SCHEDULE(*(void **)(p + 16));
  pp2_guard_leave(&mg_gate);
 }
 mg_lock();
 __atomic_store_n(&mg_nmp, 0, __ATOMIC_RELEASE);
 pp2_guard_leave(&mg_gate);
 return 0;
}

/* Interposition is inert for inherited children, dlopen, and unsupported images. */
int pthread_create(pthread_t *thread, const void *attr, mg_entry entry, void *arg)
{
 mg_create_fn create = __atomic_load_n(&mg_create_real, __ATOMIC_ACQUIRE);
 if (!create) {
  create = (mg_create_fn)dlsym((void *)-1L, "pthread_create");
  if (!create) return 11;
  __atomic_store_n(&mg_create_real, create, __ATOMIC_RELEASE);
 }
 if (__atomic_load_n(&mg_enabled, __ATOMIC_ACQUIRE)) {
  if (entry == MG_NMP_ENTRY) entry = mg_nmp_main;
  else if (entry == MG_SOCA_ENTRY) entry = mg_soca_main;
 }
 return create(thread, attr, entry, arg);
}
int xgsproto_mgmt_ready(void) { return mg_ready(); }
/* 0 = gate held; -15 not ready, -7 busy. */
static int mg_enter(void)
{
 if (!mg_ready()) return -15;
 /* A timeout before entry cannot leave a delayed hardware operation behind. */
 int acquired = 0;
 for (unsigned i = 0; i < 20000; i++) {
  if (pp2_guard_try(&mg_gate)) { acquired = 1; break; }
  usleep(100);
 }
 if (!acquired) return -7;
 if (!mg_ready()) { pp2_guard_leave(&mg_gate); return -15; }
 return 0;
}
static void mg_leave(void) { pp2_guard_leave(&mg_gate); }
static int mg_call(void *f, int argc, long arg, long *out)
{
 int rc = mg_enter();
 if (rc) return rc;
 *out = argc ? ((int (*)(unsigned))f)((unsigned)arg) : ((int (*)(void))f)();
 mg_leave();
 return 0;
}
