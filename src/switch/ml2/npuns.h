/* The private network namespace of the NPU side devices (npu.ko /proc/npu/netns). Linux only; host
 * test builds have stubs. */
#ifndef XGS_NPUNS_H
#define XGS_NPUNS_H
/* nsfs fd of the namespace, or -1 with errno (ENOENT: none held, the devices are in init_net) */
int npuns_fd(void);
/* enter the namespace for the calling thread; *saved receives the fd to leave with.
 * 0 entered, -1 with errno (ENOENT = no namespace: stay where you are) */
int npuns_enter(int *saved);
void npuns_leave(int saved);
/* `npud ns-init`: unshare a new network namespace and hand it to npu.ko (once per boot) */
int npuns_init(void);
/* `npud ns-move <dev>`: move a device of the current namespace into the held one */
int npuns_move(const char *ifname);
#endif
