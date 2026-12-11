/* Bind modern cross headers to the pinned NPU glibc 2.27 ABI. AArch64 uses
 * stat version zero; the userspace stat layout is unchanged. */
#include <sys/stat.h>
extern int __fxstat(int,int,struct stat *);
extern int __lxstat(int,const char *,struct stat *);
int fstat(int fd,struct stat *s) { return __fxstat(0,fd,s); }
int lstat(const char *path,struct stat *s) { return __lxstat(0,path,s); }
/* New build headers redirect decimal strtol to a glibc 2.38 symbol. The NPU uses
 * glibc 2.27; these callers use base 10 and do not need C23 binary prefixes. */
extern long ml2_old_strtol(const char *,char **,int) __asm__("strtol");
long __isoc23_strtol(const char *s,char **end,int base) { return ml2_old_strtol(s,end,base); }
