/* RSS workaround for USFP 2202; call under the resident PP2 gate. A mask selects DPDK ports, not
 * ASIC front ports: bit 0 is the ASIC uplink. The PP2 instance and port behind each DPDK port are
 * read from USFP's ppio, so the board's port order does not matter. */
typedef unsigned int u32;
typedef unsigned long u64;
typedef unsigned char u8;
/* USFP build selection: only addresses move; rte_eth_dev stride 0x40c0 / data@0x18 and the PP2 C2
 * accessor ABI are identical. 2202 = usfp sha256 bbe194cc... */
#define USFP_BUILD 2202
#define USFP_C2_HW_READ  0x46aa20
#define USFP_C2_HW_WRITE 0x46ab40
#define USFP_ETH_DEVICES 0x6a3080UL
#define USFP_ETH_DEV_STRIDE 0x40c0UL
struct entry { u32 v[13]; };
static struct entry before[2][256], expected[2][256];
static u8 changed[2][256];
static u64 bases[2];
static unsigned selected, instances;
static int ready, armed;

#define usfp_eth_devices USFP_ETH_DEVICES
extern int open(const char *, int, ...), close(int), fsync(int);
extern int rename(const char *, const char *);
extern long write(int, const void *, u64);
typedef int (*accessor)(u64, int, struct entry *);
static int hwread(u64 b,int i,struct entry *e) { return ((accessor)USFP_C2_HW_READ)(b,i,e); }
static int hwwrite(u64 b,int i,struct entry *e) { return ((accessor)USFP_C2_HW_WRITE)(b,i,e); }
/* DPDK port d -> MUSDK ppio (pp2_id, port_id) -> parent cpu_slot base. A CN9131 has two PP2
 * instances of three ports each. */
static int resolve(unsigned d,unsigned *inst,unsigned *port,u64 *base) {
 if(d>4)return -1;
 u64 data=*(u64 *)(usfp_eth_devices+d*USFP_ETH_DEV_STRIDE+0x18);
 if(!data)return -1;
 u64 priv=*(u64 *)(data+0x60);if(!priv)return -1;
 u64 ppio=*(u64 *)(priv+8);if(!ppio)return -1;
 *inst=*(u32 *)ppio;*port=*(u32 *)(ppio+4);
 if(*inst>1 || *port>2)return -1;
 u64 p=*(u64 *)(ppio+8);if(!p || *(u32 *)p!=*port)return -1;
 u64 parent=*(u64 *)(p+0xe8);if(!parent)return -1;
 *base=*(u64 *)(parent+8);
 return !*base || (*base&4095) ? -1 : 0;
}
/* For prs.c and steer.c (same library). */
int xgsrss_port(unsigned d,unsigned *inst,u64 *base) { unsigned port; return resolve(d,inst,&port,base); }
/* cpu_slot base of PP2 instance inst, through the first DPDK port on it; 0 if none resolves. */
u64 xgsrss_instance_base(unsigned inst) {
 for(unsigned d=0;d<5;d++){unsigned i,p;u64 b;if(!resolve(d,&i,&p,&b) && i==inst)return b;}
 return 0;
}
static int save(const char *path,struct entry (*table)[256]) {
 /* One temporary file is safe because every invocation is serialized. */
 int fd=open("/tmp/rss.tmp",1|64|512,0600);
 if(fd<0)return -1;
 u64 left=sizeof(before);u8 *p=(u8 *)table;int rc=0;
 while(left){long n=write(fd,p,left);if(n<=0){rc=-1;break;}p+=n;left-=n;}
 if(!rc && fsync(fd))rc=-1;
 if(close(fd))rc=-1;
 if(!rc && rename("/tmp/rss.tmp",path))rc=-1;
 return rc;
}

static int equal(const struct entry *a,const struct entry *b) {
 for(int i=0;i<13;i++)if(a->v[i]!=b->v[i])return 0;
 return 1;
}
static int readall(struct entry (*t)[256]) {
 for(unsigned b=0;b<2;b++)for(int i=0;i<256;i++) {
  t[b][i]=(struct entry){{0}};
  if((instances&(1U<<b)) && hwread(bases[b],i,&t[b][i]))return -1;
 }
 return 0;
}
int xgsrss_prepare(unsigned mask) {
 if(armed)return -1;
 ready=0;
 if(!mask || (mask&~31U))return -2;
 unsigned ports[2]={0,0};instances=0;
 for(unsigned d=0;d<5;d++)if(mask&(1U<<d)) {
  unsigned pp,p;u64 b;
  if(resolve(d,&pp,&p,&b) || (ports[pp]&(1U<<p)))return -3;
  if((instances&(1U<<pp)) && bases[pp]!=b)return -3;
  bases[pp]=b;instances|=1U<<pp;ports[pp]|=1U<<p;
 }
 if(readall(before))return -4;
 int n=0;unsigned found[2]={0,0};
 for(unsigned b=0;b<2;b++)for(int i=0;i<256;i++) {
  expected[b][i]=before[b][i];changed[b][i]=0;
  if(!(instances&(1U<<b)))continue;
  unsigned p=(before[b][i].v[6]>>8)&255;
  if(before[b][i].v[1] || !p || (p&(p-1)) || !(p&ports[b]))continue;
  if(!(before[b][i].v[11]&0x40000000U))continue;
  /* Refuse unexpected update semantics rather than changing extra fields. */
  if((before[b][i].v[8]&0x180000U)!=0x180000U)return -5;
  expected[b][i].v[11]&=~0x40000000U;found[b]|=p;n++;
 }
 if(found[0]!=ports[0] || found[1]!=ports[1] || n>32)return -6;
 if(save("/tmp/rss-before.bin",before))return -7;
 selected=mask;ready=1;return n;
}
int xgsrss_restore(void) {
 if(!ready)return 0;
 int rc=0;struct entry cur;
 for(unsigned b=0;b<2;b++)for(int i=0;i<256;i++)if(changed[b][i]) {
  cur=(struct entry){{0}};
  if(hwread(bases[b],i,&cur)){rc=-20;continue;}
  if(!equal(&cur,&expected[b][i]) && !equal(&cur,&before[b][i])){rc=-21;continue;}
  if(!equal(&cur,&before[b][i]) && hwwrite(bases[b],i,&before[b][i])){rc=-22;continue;}
  if(hwread(bases[b],i,&cur) || !equal(&cur,&before[b][i])){rc=-23;continue;}
  changed[b][i]=0;
 }
 if(!rc){armed=0;ready=0;selected=0;}
 return rc;
}
/* Software view for the control channel (no PP2 register access, so it may
 * run while USFP's own NMP command thread uses the indexed registers): the
 * mask this library applied and still owns, 0 when nothing is armed. */
int xgsrss_status_soft(void) { return armed ? (int)selected : 0; }
int xgsrss_status(void) {
 if(!armed)return 0;
 struct entry cur;
 for(unsigned b=0;b<2;b++)for(int i=0;i<256;i++)if(changed[b][i]) {
  cur=(struct entry){{0}};
  if(hwread(bases[b],i,&cur) || !equal(&cur,&expected[b][i]))return -30;
 }
 return (int)selected;
}
int xgsrss_apply(void) {
 if(armed)return xgsrss_status()==(int)selected ? 0 : -8;
 if(!ready)return -9;
 struct entry cur;
 /* All inputs are compared before the first write. */
 for(unsigned b=0;b<2;b++)if(instances&(1U<<b))for(int i=0;i<256;i++) {
  cur=(struct entry){{0}};
  if(hwread(bases[b],i,&cur) || !equal(&cur,&before[b][i]))return -10;
 }
 armed=1;
 for(unsigned b=0;b<2;b++)for(int i=0;i<256;i++)if(!equal(&before[b][i],&expected[b][i])) {
  changed[b][i]=1;
  int rc=hwwrite(bases[b],i,&expected[b][i]);
  if(!rc)rc=hwread(bases[b],i,&cur);
  if(rc || !equal(&cur,&expected[b][i])) {
   return xgsrss_restore() ? -12 : -11;
  }
 }
 return 0;
}
int xgsrss_dump(void) {
 static struct entry current[2][256];
 if(!instances || readall(current))return -1;
 return save("/tmp/rss-current.bin",current);
}

#ifdef XGS_U1_DIAGNOSTIC
/* Encoded read-only address: instance:1, entry:8, halfword:5. */
int xgsrss_diag_word(unsigned address) {
 unsigned inst = address >> 13, index = (address >> 5) & 255, word = address & 31;
 struct entry e = {{0}};
 u64 b = inst > 1 || word >= 26 ? 0 : xgsrss_instance_base(inst);
 if (!b) return -1;
 if (hwread(b, (int)index, &e)) return -1;
 return (int)((e.v[word / 2] >> (16 * (word & 1))) & 65535);
}
#endif
