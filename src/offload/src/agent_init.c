/* LD_PRELOAD entry. The agent uses fixed USFP addresses, so it starts only in the vendor usfp of the NPU firmware
 * base it was built for, loaded from <dir>/agent.so; otherwise it stays inert (children inherit LD_PRELOAD).
 * The usfp file on disk is the vendor original: the code fixes listed in usfp_patches[] are written into the
 * process image here, before usfp's main runs, and read back. */
typedef struct { const char *dli_fname; void *dli_fbase; const char *dli_sname; void *dli_saddr; } Dl_info;
extern int dladdr(const void *,Dl_info *);
extern long readlink(const char *,char *,unsigned long);
extern int mprotect(void *,unsigned long,int);
#define AGENT_USFP_EXE "/opt/sophos/usfp/armada/usfp"
/* vendor NPU firmware whose usfp is USFP_BUILD 2202; /etc/sfversion holds it, with "-<project build>" appended */
#define AGENT_USFP_BASE "22.0.2.546"
#define AGENT_SFVERSION "/etc/sfversion"
/* 0 not USFP, 1 other path, 2 other NPU firmware base, 5 start failed, 6 code fix failed, 10 started */
volatile int xgsproto_init_state;

/* In-place code fixes, by virtual address (file offset + 0x400000); lengths and layout unchanged.
 * Rationale, assembly sources and emulator tests: src/usfp-patches/README.md. */
static const struct { unsigned long va; unsigned len; const char *b; } usfp_patches[]={
 {0x473628UL,20,"\x81\x6b\x7a\xb8\x21\x08\xc0\x5a\x01\x14\x0a\x33\x21\x08\xc0\x5a\x81\x6b\x3a\xb8"}, /* IPv6 DSCP, proc_from_ips */
 {0x4767d0UL,24,"\xa3\x6f\x40\xf9\x41\x69\x63\xb8\x21\x08\xc0\x5a\x01\x14\x0a\x33\x21\x08\xc0\x5a\x41\x69\x23\xb8"}, /* IPv6 DSCP, worker_ordered */
 {0x47cb54UL,4,"\x3f\xf8\x03\x71"}, /* retrans saturates: cmp w1,#0xfe */
 {0x47cb5cUL,4,"\xa0\xf6\xff\x17"}, /* retrans, no reclaim: b 0x47a5dc */
 {0x47cbccUL,88,"\xa9\xc3\x40\xb9\x0d\x3a\x80\x52\x2d\x00\xa0\x72\x3f\x01\x0d\x6b\x29\x21\x8d\x1a\xed\x03\x29\x2a\xad\x01\x12\x4b\xbf\x01\x03\x2b\x85\x3a\xff\x54\x4d\x02\x09\x4b\x6d\x00\x0d\x4b\xad\x05\x00\x11\xbf\x01\x00\x71\xed\x00\x00\x54\xa9\xcb\x40\xb9\xcd\x02\x09\x4b\xad\x00\x0d\x4b\xad\x05\x00\x11\xbf\x01\x00\x71\x6c\x00\x00\x54\x12\x00\x80\x52\x6f\xf6\xff\x17"}, /* segments below the window forwarded, worker_ordered */
 {0x4766c4UL,4,"\x9f\x45\x04\x14"}, /* TTL/HL action: to the prepare block */
 {0x4767bcUL,4,"\x95\x45\x04\x14"}, /* TTL/HL: IPv6 decrement site */
 {0x479398UL,4,"\xa5\x3a\x04\x14"}, /* TTL/HL: IPv4 decrement site */
 {0x587d40UL,284,"\x61\x07\x40\xb9\x7b\x2f\x40\x79\x21\x7c\x19\x53\x5b\x00\x68\x36\x21\x00\x19\x32\xbb\x00\x58\x36\x5b\x00\x60\x36\x21\x00\x18\x32\x21\x00\x17\x32\x02\x00\x00\x14\x01\x00\x80\x52\xa1\xc7\x00\x79\x7b\x2b\x00\x12\xbb\xc3\x00\x79\xa1\x67\x47\x39\x41\x04\x18\x36\x3b\x04\x00\x34\xa1\xbf\x41\xb9\x21\x0c\x1c\x12\x3f\x40\x00\x71\x61\x00\x00\x54\x01\x21\x40\x39\x02\x00\x00\x14\x01\x1d\x40\x39\x5b\x00\x50\x37\x21\x04\x00\x51\x7b\x00\x48\x37\x61\x1f\x00\x12\x0b\x00\x00\x14\xfb\x00\x40\x37\x7b\x1f\x00\x12\x21\x00\x1b\x0b\xfb\x1f\x80\x52\x3f\x00\x1b\x6b\x21\x90\x9b\x1a\x04\x00\x00\x14\x7b\x1f\x00\x12\x21\x00\x1b\x6b\x21\xa0\x9f\x1a\xbb\xc3\x40\x79\xbb\x00\x50\x36\x3f\x04\x00\x71\x48\x00\x00\x54\x93\xc0\xfb\x17\x21\x04\x00\x51\x21\x00\x18\x32\xa1\xc3\x00\x79\xb3\xbf\x41\xb9\x32\xba\xfb\x17\xbf\xc3\x00\x79\xb3\xbf\x41\xb9\x2f\xba\xfb\x17\x00\x1d\x40\x39\xa1\xc3\x40\x79\x00\x04\x00\x51\x3f\x00\x18\x72\x20\x10\x80\x1a\x00\x1d\x00\x39\x68\xba\xfb\x17\x00\x21\x40\x39\xa1\xc3\x40\x79\x00\x04\x00\x51\x3f\x00\x18\x72\x20\x10\x80\x1a\x00\x21\x00\x39\xa1\xc7\x40\x79\x81\x00\x48\x36\x80\x0e\x40\xf9\x20\x24\x62\xb3\x80\x0e\x00\xf9\x53\xc5\xfb\x17"}, /* TTL/HL prepare and write block, outer hop limit to ol_flags (ttl_set.S) */
 {0x477a58UL,4,"\x2a\x41\x04\x14"}, /* inbound SA lookup port: to the lookup map block */
 {0x587f00UL,112,"\x0e\x6c\x4c\xd3\xdf\x01\x02\x71\xe2\x00\x00\x54\x0f\x20\x89\xd2\x4f\x0e\xa0\xf2\xe3\x69\x6e\x38\x83\x00\x38\x37\x43\x00\x00\x34\x6e\x04\x00\x51\xce\xbe\xfb\x17\x00\x48\x40\x92\x60\x18\x60\xb3\xe3\x81\x40\xb9\xef\x11\x02\x91\x63\x04\x00\x71\x03\x01\x00\x54\xee\x59\x63\xb8\xce\x01\x00\x4a\x8e\xff\xff\x36\xdf\x49\x00\x72\x41\xff\xff\x54\xce\x65\x13\x53\xf3\xff\xff\x17\x03\x98\x60\xd3\x0e\x48\x4c\xd3\x03\xfe\xff\x34\x6e\x04\x00\x51\xee\xff\xff\x17"}, /* (port, VID) exact entry, else port byte, else the port itself (esp_key.S) */
 {0x4d0ce8UL,4,"\x1f\x20\x03\xd5"}, /* dev_start: no MAC list replay; mrvl keeps its filters, a replay leaks MUSDK multicast slots (21) */
 {0x4bd0e0UL,12,"\x17\x00\x80\x52\xb3\x53\x41\xa9\xfd\xfc\xff\x17"}, /* EAL -s accepted and ignored: no service lcore, lcore 3 forwards */
 {0x406164UL,4,"\x4c\x07\x06\x14"}, /* -w: to the mask block */
 {0x407110UL,4,"\x5d\x03\x06\x14"}, /* main, no service lcore: to the identity block */
 {0x49f858UL,4,"\x92\xa1\x03\x14"}, /* worker loop top: to the service block */
 {0x41a2b4UL,8,"\xa1\x00\x80\x52\x08\x00\x00\x14"}, /* PP2 RSS table width 5: all 32 rows, three queues share 11:11:10 */
 {0x415a30UL,4,"\x81\x12\x40\x11"}, /* WIRE pool + 16384: the third RX queue of 5 ports parks 10240 more buffers in the BM pools, the shapers hold up to 4095 */
 {0x4165ccUL,4,"\x3f\x0c\x00\x71"}, /* pmode_poll_init: up to three workers (USFP keeps two crypto lanes) */
 {0x4166b0UL,4,"\x17\x52\x81\xd2"}, /* pmode_poll_init: worker private block 0x50a90, room for peer[2] */
 {0x49fde4UL,4,"\x43\xa0\x03\x14"}, /* worker loop lane dequeue test: to the lane block */
 {0x587e84UL,124,"\xa1\x56\x45\xb9\xa1\xba\x08\xb9\xbf\x4a\x09\xb9\x33\xfb\xf9\x17\x00\x00\x7d\xb2\xa0\x4b\x00\xf9\x95\xf8\xf9\x17\x22\x57\x45\xb9\xa3\x02\x40\xb9\x42\x04\x00\x51\x7f\x00\x02\x6b\xa1\x01\x00\x54\x20\x27\x40\xf9\x00\x1c\x03\x8b\x00\x00\x02\x91\x01\x00\x80\x92\x01\xfc\x9f\xc8\x43\xd0\x3b\xd5\x7f\x10\x00\xb9\xe0\x03\x19\xaa\x6d\x0f\xfc\x97\x43\xd0\x3b\xd5\xa4\x8a\x74\xb9\x64\x10\x00\xb9\x20\x27\x40\xf9\x21\x03\x40\x39\x5c\x5e\xfc\x17\x3f\x04\x00\x71\x08\xf8\x8b\x54\x02\xa0\x41\xf9\xbb\x5f\xfc\x17"}, /* lcore 0 = service identity; worker mask | 8; last worker runs app_service_func as lcore 0; a worker without a crypto lane skips the dequeue test (svc_in_worker.S) */
 {0x4762d4UL,4,"\x3b\x47\x04\x14"}, /* microflow key: to the SA block */
 {0x587fc0UL,44,"\xa0\x6b\x01\xb9\x38\x01\x00\x34\x40\x5f\x45\xf9\x00\xb0\x40\xf9\x02\x07\x00\x51\x0f\xa5\x80\x52\x40\x00\xaf\x9b\x00\x74\x41\x79\x00\x43\x00\x2a\xa0\xa3\x01\xb9\xbc\xb8\xfb\x17"}, /* a decrypted frame is keyed by its SA handle and revision: a clear frame misses the flows of a tunnel */
 {0x415a78UL,4,"\xe1\x0a\x40\x11"}, /* MISC pool + 8192: the four host out queues park 4 * 2047 sent control buffers until a later burst */
 {0x477a20UL,4,"\x10\x41\x04\x14"}, /* destination port of an IPv4 UDP packet: to the NAT-T gate block */
 {0x587e60UL,28,"\x7f\x00\x0d\x6b\x80\x00\x00\x54\x43\x0f\x40\xb9\x63\x00\x70\x37\xc3\x04\x40\x79\xec\xbe\xfb\x17\xec\xbe\xfb\x17"}, /* a port other than 4500 is looked up while the host has an inbound NAT-T SA on such a port (natt_port.S) */
 {0x47c78cUL,4,"\x3d\xfe\xff\x17"}, /* ACK completing a TCP close: connection handed back to the host with this packet */
};
/* Span holding every fix: the first LOAD. The added blocks sit past .eh_frame in its last page
 * (mapped from the file, zero there): 0x588000 ends that mapping with 4K pages and rounds up inside
 * it with 64K pages. */
#define USFP_FIX_LO 0x400000UL
#define USFP_FIX_HI 0x588000UL
/* What __clear_cache does, inline: that helper lives in libgcc_s, which npucmdd (dlopen RTLD_NOW) does not load. */
static void sync_icache(unsigned long lo,unsigned long hi){
 unsigned long ctr,d,i,a;
 __asm__ volatile("mrs %0, ctr_el0":"=r"(ctr));
 d=4UL<<((ctr>>16)&15);i=4UL<<(ctr&15);
 for(a=lo&~(d-1);a<hi;a+=d)__asm__ volatile("dc cvau, %0"::"r"(a):"memory");
 __asm__ volatile("dsb ish":::"memory");
 for(a=lo&~(i-1);a<hi;a+=i)__asm__ volatile("ic ivau, %0"::"r"(a):"memory");
 __asm__ volatile("dsb ish\n\tisb":::"memory");
}
static int usfp_fix(const char *exe){
 unsigned char *base;
 (void)exe;base=0;
 if(mprotect((void *)USFP_FIX_LO,USFP_FIX_HI-USFP_FIX_LO,1|2))return -1;   /* PROT_READ|PROT_WRITE */
 for(unsigned i=0;i<sizeof(usfp_patches)/sizeof(usfp_patches[0]);i++)
  for(unsigned j=0;j<usfp_patches[i].len;j++)base[usfp_patches[i].va+j]=(unsigned char)usfp_patches[i].b[j];
 sync_icache(USFP_FIX_LO,USFP_FIX_HI);
 if(mprotect((void *)USFP_FIX_LO,USFP_FIX_HI-USFP_FIX_LO,1|4))return -1;   /* PROT_READ|PROT_EXEC */
 for(unsigned i=0;i<sizeof(usfp_patches)/sizeof(usfp_patches[0]);i++)
  for(unsigned j=0;j<usfp_patches[i].len;j++)if(base[usfp_patches[i].va+j]!=(unsigned char)usfp_patches[i].b[j])return -1;
 return 0;
}
static int usfp_base_ok(const char *path){
 char b[64];read_small(path,b,sizeof(b));
 int n=slen(AGENT_USFP_BASE);
 for(int i=0;i<n;i++)if(b[i]!=AGENT_USFP_BASE[i])return 0;
 return b[n]=='-'||b[n]=='\n'||!b[n];
}
__attribute__((constructor)) static void xgsproto_agent_init(void){
 char exe[256],path[200];const char *want_exe=AGENT_USFP_EXE,*sfv=AGENT_SFVERSION;
 long n=readlink("/proc/self/exe",exe,sizeof(exe)-1);if(n<=0)return;exe[n]=0;
 if(!seq_(exe,want_exe))return;
 const char *dir=ctl_dir();
 int k=slen(dir);if(k+10>(int)sizeof(path))return;
 scopy(path,dir,(int)sizeof(path));scopy(path+k,"/agent.so",(int)sizeof(path)-k);
 Dl_info di;
 if(!dladdr((const void *)xgsproto_agent_init,&di) || !di.dli_fname || !seq_(di.dli_fname,path)){xgsproto_init_state=1;return;}
 if(!usfp_base_ok(sfv)){xgsproto_init_state=2;return;}
 if(usfp_fix(exe)){xgsproto_init_state=6;return;}
#ifdef HAVE_MGMT_GUARD
 __atomic_store_n(&mg_enabled,1,__ATOMIC_RELEASE);
#endif
 xgsproto_init_state=xgsproto_ctl_start()?5:10;
}
