/* open(2) and flock(2) values of the aarch64 NPU (asm-generic/fcntl.h with arm64 asm/fcntl.h); the
 * agent is built freestanding. x86 differs: 0x20000 is O_NOFOLLOW there and O_LARGEFILE here. */
#define NPU_O_WRONLY   01
#define NPU_O_CREAT    0100
#define NPU_O_EXCL     0200
#define NPU_O_TRUNC    01000
#define NPU_O_NOFOLLOW 0100000
#define NPU_O_CLOEXEC  02000000
#define NPU_LOCK_SH 1
#define NPU_LOCK_NB 4

extern int flock(int,int);
#define npu_open open
#define npu_flock flock
