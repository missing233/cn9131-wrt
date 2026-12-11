/* Bounded retry of short PMD TX bursts, USFP 2202 only. Install/restore only while all USFP threads
 * are stopped. Packet callbacks already ran before this PMD entry: never encapsulate again. Only
 * the unsent tail is retried; no queue, mbuf or route changes. */
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long u64;
/* USFP build selection: only addresses move; rte_eth_dev stride 0x40c0 / data@0x18 / tx_queues@0x48
 * / nb_tx_queues@0x52 and the mrvl tx burst ABI are identical. 2202 = usfp sha256 bbe194cc... */
#define USFP_BUILD 2202
#define USFP_ETH_DEVICES   0x6a3080UL
#define USFP_MRVL_TX_BURST 0x511308UL
#define USFP_ETH_DEV_STRIDE 0x40c0UL
typedef u16 (*burst_fn)(void *,void **,u16);
struct tally { void *q; u64 calls,packets,short_calls,retry_calls,recovered,unsent,bad_return,retry_ns,max_retry_ns,attempt_exhausted,time_exhausted; } __attribute__((aligned(64)));
static struct tally tallies[80];
static burst_fn *slots[5],original;
static unsigned mask,attempt_limit,time_us,nq;

struct timespec64 { long sec,nsec; };
extern int clock_gettime(int,struct timespec64 *);
extern int open(const char *,int,...),close(int);
extern long write(int,const void *,u64);
extern int snprintf(char *,u64,const char *,...);
static u64 ticks(void) {
 struct timespec64 t;
 if(clock_gettime(1,&t))return ~(u64)0;
 return (u64)t.sec*1000000000UL+(u64)t.nsec;
}
static int resolve(unsigned p,burst_fn **slot,void ***queues,unsigned *count) {
 if(p>4)return -1;
 u64 dev=USFP_ETH_DEVICES+p*USFP_ETH_DEV_STRIDE,data=*(u64 *)(dev+0x18);
 if(!data)return -1;
 *slot=(burst_fn *)(dev+8);
 if(**slot!=(burst_fn)USFP_MRVL_TX_BURST)return -1;
 *queues=*(void ***)(data+0x48);*count=*(u16 *)(data+0x52);
 return !*queues || *count!=2 ? -1:0;
}

static u16 retry_burst(void *q,void **pkts,u16 n) {
 struct tally *t=0;
 for(unsigned i=0;i<nq;i++)if(tallies[i].q==q){t=&tallies[i];break;}
 if(!t)return original(q,pkts,n);
 t->calls++;t->packets+=n;
 u16 done=original(q,pkts,n),first=done;
 if(done>n){t->bad_return++;return 0;}
 if(done==n)return done;
 t->short_calls++;
 u64 start=ticks();
 unsigned a=0;
 for(;done<n && a<attempt_limit;a++) {
  u64 current=ticks();
  if(start==~(u64)0 || current==~(u64)0 || current-start>=(u64)time_us*1000)break;
  u16 sent=original(q,pkts+done,(u16)(n-done));t->retry_calls++;
  if(sent>n-done){t->bad_return++;break;}
  done+=sent;
 }
 u64 elapsed=ticks()-start;t->retry_ns+=elapsed;if(elapsed>t->max_retry_ns)t->max_retry_ns=elapsed;
 if(done<n){if(a==attempt_limit)t->attempt_exhausted++;else t->time_exhausted++;}
 t->recovered+=done-first;t->unsent+=n-done;return done;
}

int xgstx_install(unsigned selected,unsigned attempts,unsigned usecs) {
 if(!selected || selected&~31U || !attempts || attempts>256 || !usecs || usecs>100)return -1;
 if(mask)return mask==selected && attempts==attempt_limit && usecs==time_us ? 0:-2;
 burst_fn *prepared[5]={0},candidate=0;void *qs[80];unsigned count=0;
 for(unsigned p=0;p<5;p++)if(selected&(1U<<p)) {
  void **queue;unsigned n;
  if(resolve(p,&prepared[p],&queue,&n) || !n || n>16)return -3;
  if(!candidate)candidate=*prepared[p];
  if(candidate!=*prepared[p] || candidate==retry_burst || !candidate)return -4;
  for(unsigned i=0;i<n;i++) {
   if(!queue[i])return -5;
   for(unsigned j=0;j<count;j++)if(qs[j]==queue[i])return -5;
   qs[count++]=queue[i];
  }
 }
 for(unsigned i=0;i<count;i++){tallies[i]=(struct tally){0};tallies[i].q=qs[i];}
 for(unsigned p=0;p<5;p++)slots[p]=prepared[p];
 nq=count;original=candidate;attempt_limit=attempts;time_us=usecs;
 __atomic_thread_fence(__ATOMIC_RELEASE);
 for(unsigned p=0;p<5;p++)if(slots[p])*slots[p]=retry_burst;
 mask=selected;return 0;
}
int xgstx_restore(void) {
 if(!mask)return 0;
 /* Detect another owner before changing any pointer. */
 for(unsigned p=0;p<5;p++)if(slots[p] && *slots[p]!=retry_burst && *slots[p]!=original)return -20;
 for(unsigned p=0;p<5;p++)if(slots[p])*slots[p]=original;
 __atomic_thread_fence(__ATOMIC_RELEASE);mask=0;return 0;
}
int xgstx_status(void) {
 if(!mask)return 0;
 for(unsigned p=0;p<5;p++)if(slots[p] && *slots[p]!=retry_burst)return -30;
 return (int)mask;
}
int xgstx_dump(void) {
 int fd=open("/tmp/tx-retry.txt",1|64|512,0600);if(fd<0)return -1;
 char line[512];int n=snprintf(line,sizeof(line),"mask=%u attempts=%u time_us=%u queues=%u status=%d\n",mask,attempt_limit,time_us,nq,xgstx_status());
 if(write(fd,line,n)!=n){close(fd);return -2;}
 for(unsigned i=0;i<nq;i++) {
  struct tally *t=&tallies[i];
  n=snprintf(line,sizeof(line),"q%u ptr=%p calls=%lu packets=%lu short=%lu retries=%lu recovered=%lu unsent=%lu bad_return=%lu retry_ns=%lu max_retry_ns=%lu attempt_exhausted=%lu time_exhausted=%lu\n",i,t->q,t->calls,t->packets,t->short_calls,t->retry_calls,t->recovered,t->unsent,t->bad_return,t->retry_ns,t->max_retry_ns,t->attempt_exhausted,t->time_exhausted);
  if(write(fd,line,n)!=n){close(fd);return -2;}
 }
 return close(fd)?-3:0;
}
