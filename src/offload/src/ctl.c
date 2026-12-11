/* Resident control channel of the NPU adapter: one pthread in USFP serving the npucmdd unix socket
 * (typed frames) and AGNIC boot provisioning. Never allocates, blocks all signals, runs on the
 * non-packet core.
 * Errors: -1 invalid argument, -2/-3 context conflict, -4 protocol, -5 unknown command, -6 table
 * pool busy, -7 writer lock busy, -9 port not ready, -10 not supported, -11 line too long. */
typedef unsigned long size_t;
struct sockaddr_un { unsigned short sun_family; char sun_path[108]; };
struct pollfd { int fd; short events, revents; };
typedef unsigned long pthread_t;
typedef struct { unsigned long bits[16]; } cpu_set_t;
typedef struct { unsigned long bits[16]; } sigset_t;
extern int socket(int,int,int);
extern int bind(int,const void *,unsigned int);
extern int listen(int,int);
extern int accept(int,void *,unsigned int *);
extern int poll(struct pollfd *,unsigned long,int);
extern long send(int,const void *,unsigned long,int);
extern int unlink(const char *);
extern int rename(const char *, const char *);
extern int fsync(int);
extern int chmod(const char *,unsigned int);
extern int pthread_create(pthread_t *,const void *,void *(*)(void *),void *);
extern int pthread_detach(pthread_t);
extern pthread_t pthread_self(void);
extern int pthread_setaffinity_np(pthread_t,unsigned long,const cpu_set_t *);
extern int pthread_setname_np(pthread_t,const char *);
extern int pthread_sigmask(int,const sigset_t *,sigset_t *);
extern int sigfillset(sigset_t *);
extern void *dlsym(void *,const char *);
extern char *getenv(const char *);
extern int getpid(void);
#define AF_UNIX 1
#define SOCK_STREAM 1
#define POLLIN 1
#define MSG_NOSIGNAL 0x4000
#define SIG_BLOCK 0

#if defined(XGS_AGENT_MGMT) && !defined(ADAPTER_TEST)
#include "mgmt_guard.c"
#define HAVE_MGMT_GUARD 1
#endif

#define CTL_PROTO 1
#define CTL_LINE 1024
#define CTL_SOCK_DEFAULT "/tmp/npu-ctl.sock"
#ifndef XGS_AGENT_VERSION
#error XGS_AGENT_VERSION (the NPU firmware version) is not set
#endif
/* reported by hello; npucmdd reads it too (dlsym) */
const char xgsproto_version[]=XGS_AGENT_VERSION;
static char ctl_boot[40];
static unsigned long ctl_start_time;
static int ctl_pid;
static volatile int ctl_running;
static int ctl_lfd=-1;
static char ctl_path[108];

static int slen(const char *s){int n=0;while(s[n])n++;return n;}
static int seq_(const char *a,const char *b){while(*a && *a==*b){a++;b++;}return *a==*b;}
static int sprefix(const char *s,const char *p){while(*p){if(*s++!=*p++)return 0;}return 1;}
static void scopy(char *d,const char *s,int n){int i=0;for(;i<n-1 && s[i];i++)d[i]=s[i];d[i]=0;}
/* Parse a signed integer (decimal, or 0x hex); 0 ok, -1 bad. */
static int parse_i64(const char *s,long *out){
 int neg=0;unsigned long v=0;if(*s=='-'){neg=1;s++;}
 if(!*s)return -1;
 if(s[0]=='0' && (s[1]=='x'||s[1]=='X')){s+=2;if(!*s)return -1;for(;*s;s++){int h=hexval(*s);if(h<0)return -1;if(v>>60)return -1;v=v<<4|(unsigned)h;}}
 else for(;*s;s++){if(*s<'0'||*s>'9')return -1;if(v>1844674407370955161UL)return -1;v=v*10+(unsigned)(*s-'0');}
 *out=neg?-(long)v:(long)v;return 0;
}
static int split(char *line,char **argv,int max){
 int n=0;char *p=line;
 while(*p){while(*p==' '||*p=='\t')p++;if(!*p)break;if(n>=max)return -1;argv[n++]=p;while(*p && *p!=' ' && *p!='\t')p++;if(*p)*p++=0;}
 return n;
}

static const u32 K256[64]={
 0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
 0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
 0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
 0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
struct sha256 { u32 h[8]; u8 buf[64]; u64 len; unsigned n; };
static u32 ror(u32 x,int n){return x>>n|x<<(32-n);}
static void sha_block(struct sha256 *s,const u8 *p){
 u32 w[64],a,b,c,d,e,f,g,h;
 for(int i=0;i<16;i++)w[i]=get32(p+4*i);
 for(int i=16;i<64;i++){u32 s0=ror(w[i-15],7)^ror(w[i-15],18)^(w[i-15]>>3),s1=ror(w[i-2],17)^ror(w[i-2],19)^(w[i-2]>>10);w[i]=w[i-16]+s0+w[i-7]+s1;}
 a=s->h[0];b=s->h[1];c=s->h[2];d=s->h[3];e=s->h[4];f=s->h[5];g=s->h[6];h=s->h[7];
 for(int i=0;i<64;i++){u32 S1=ror(e,6)^ror(e,11)^ror(e,25),ch=(e&f)^(~e&g),t1=h+S1+ch+K256[i]+w[i],S0=ror(a,2)^ror(a,13)^ror(a,22),mj=(a&b)^(a&c)^(b&c),t2=S0+mj;h=g;g=f;f=e;e=d+t1;d=c;c=b;b=a;a=t1+t2;}
 s->h[0]+=a;s->h[1]+=b;s->h[2]+=c;s->h[3]+=d;s->h[4]+=e;s->h[5]+=f;s->h[6]+=g;s->h[7]+=h;
}
static void sha_init(struct sha256 *s){static const u32 iv[8]={0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};for(int i=0;i<8;i++)s->h[i]=iv[i];s->len=0;s->n=0;}
static void sha_update(struct sha256 *s,const u8 *p,unsigned long n){
 s->len+=n;
 while(n){unsigned take=64-s->n;if(take>n)take=(unsigned)n;for(unsigned i=0;i<take;i++)s->buf[s->n+i]=p[i];s->n+=take;p+=take;n-=take;if(s->n==64){sha_block(s,s->buf);s->n=0;}}
}
static void sha_final(struct sha256 *s,char *hex){
 u64 bits=s->len*8;u8 pad=0x80;sha_update(s,&pad,1);u8 z=0;while(s->n!=56)sha_update(s,&z,1);
 u8 l[8];for(int i=7;i>=0;i--){l[i]=(u8)bits;bits>>=8;}sha_update(s,l,8);
 static const char hx[]="0123456789abcdef";
 for(int i=0;i<8;i++)for(int j=0;j<4;j++){u8 b=(u8)(s->h[i]>>(24-8*j));hex[8*i+2*j]=hx[b>>4];hex[8*i+2*j+1]=hx[b&15];}
 hex[64]=0;
}

static void read_small(const char *path,char *buf,int n){int fd=npu_open(path,NPU_O_NOFOLLOW|NPU_O_CLOEXEC,0);int got=0;if(fd>=0){long r=read(fd,buf,(unsigned long)(n-1));if(r>0)got=(int)r;close(fd);}buf[got]=0;}
static void ctl_identity(void){
 char st[1024];read_small("/proc/self/stat",st,sizeof(st));
 /* starttime is the 20th field after the closing parenthesis of comm */
 int i=slen(st);while(i>0 && st[i]!=')')i--;
 int field=0;char *p=st+i+1;
 while(*p && field<19){while(*p==' ')p++;while(*p && *p!=' ')p++;field++;}
 while(*p==' ')p++;
 long v=0;char *q=p;while(*q && *q!=' ')q++;*q=0;
 if(parse_i64(p,&v)==0)ctl_start_time=(unsigned long)v;
 read_small("/proc/sys/kernel/random/boot_id",ctl_boot,sizeof(ctl_boot));
 for(int k=0;ctl_boot[k];k++)if(ctl_boot[k]=='\n'){ctl_boot[k]=0;break;}
 ctl_pid=getpid();
}

static int out_ok(char *o,int n,long v){return snprintf(o,(unsigned long)n,"OK %ld\n",v);}
static int out_err(char *o,int n,int code,const char *text){return snprintf(o,(unsigned long)n,"ERR %d %s\n",code,text);}
static int ints(char **argv,int from,int n,long *v){for(int i=0;i<n;i++)if(parse_i64(argv[from+i],&v[i]))return -1;return 0;}
static int hex32ok(const char *s){if(slen(s)!=32)return 0;for(int i=0;i<32;i++)if(hexval(s[i])<0)return 0;return 1;}
#ifdef XGS_AGENT_SFP
int xgssfp_cmd(int,char **,char *,int);
#endif
/* Where the libraries are read from; unit tests stage them elsewhere. */
static const char *ctl_dir(void){
 return "/opt/sophos/agent";
}
int xgsrss_status_soft(void),xgsrss_status(void),xgsrss_prepare(unsigned),xgsrss_apply(void),xgsrss_restore(void);
int xgsprs_status_soft(void),xgsprs_status(void),xgsprs_prepare(unsigned),xgsprs_apply(void),xgsprs_restore(void);
int xgsrss_diag_word(unsigned),xgsprs_diag_word(unsigned);
int xgssteer_begin(void),xgssteer_commit(void),xgssteer_restore(void),xgssteer_status(void),xgssteer_dump(void);
int xgssteer_peer(unsigned,unsigned),xgssteer_sel(unsigned,unsigned,unsigned),xgssteer_rule(unsigned,unsigned *);
/* The RSS/PRS entries of typed.def 140-154 and 171-172: symbol, entry, argument count and range. */
static const struct { const char *sym; void *f; int nargs; long lo, hi; } ctl_calls[]={
 {"xgsrss_status_soft",(void *)xgsrss_status_soft,0,0,0},{"xgsrss_status",(void *)xgsrss_status,0,0,0},
 {"xgsrss_prepare",(void *)xgsrss_prepare,1,1,31},{"xgsrss_apply",(void *)xgsrss_apply,0,0,0},{"xgsrss_restore",(void *)xgsrss_restore,0,0,0},
 {"xgsprs_status_soft",(void *)xgsprs_status_soft,0,0,0},{"xgsprs_status",(void *)xgsprs_status,0,0,0},
 {"xgsprs_prepare",(void *)xgsprs_prepare,1,1,31},{"xgsprs_apply",(void *)xgsprs_apply,0,0,0},{"xgsprs_restore",(void *)xgsprs_restore,0,0,0},
#ifdef XGS_U1_DIAGNOSTIC
 {"xgsrss_diag_word",(void *)xgsrss_diag_word,1,0,16383},{"xgsprs_diag_word",(void *)xgsprs_diag_word,1,0,16383},
#endif
 {0,0,0,0,0}};
static int ctl_call(const char *sym,int argc,long *a,long *ret){
 int k=0;while(ctl_calls[k].sym && !seq_(ctl_calls[k].sym,sym))k++;
 if(!ctl_calls[k].sym || argc!=ctl_calls[k].nargs || (argc && (a[0]<ctl_calls[k].lo || a[0]>ctl_calls[k].hi)))return -1;
 void *f=ctl_calls[k].f;
#ifdef HAVE_MGMT_GUARD
 return mg_call(f,argc,argc?a[0]:0,ret);
#else
 *ret=argc?((int(*)(unsigned))f)((unsigned)a[0]):((int(*)(void))f)();return 0;
#endif
}
#ifndef HAVE_MGMT_GUARD
static int mg_enter(void){return 0;}
static void mg_leave(void){}
#endif
/* IPsec queue steering (steer.c, linked in): fixed commands, fixed entries,
 * argument ranges checked here; the same PP2 gate as the RSS/PRS entries. */
static const struct { const char *op; void *f; int nargs; long max1; } steer_ops[]={   /* max1: limit of the single argument */
 {"begin",(void *)xgssteer_begin,0,0},{"commit",(void *)xgssteer_commit,0,0},{"restore",(void *)xgssteer_restore,0,0},
 {"status",(void *)xgssteer_status,0,0},{"peer",(void *)xgssteer_peer,2,0},{"sel",(void *)xgssteer_sel,3,0},
 {"rule",(void *)xgssteer_rule,1,255},{"dump",(void *)xgssteer_dump,0,0},{0,0,0,0}};
static int steer_exec(char **av,int ac,char *o,int n){
 int k=0;while(steer_ops[k].op && !seq_(av[0]+6,steer_ops[k].op))k++;
 if(!steer_ops[k].op)return out_err(o,n,-5,"unknown command");
 int na=steer_ops[k].nargs;long v[3]={0,0,0};
 if(ac!=1+na || ints(av,1,na,v))return out_err(o,n,-4,"usage: steer-begin|commit|restore|status|dump | steer-peer addr queue | steer-sel addr prefixlen queue | steer-rule index");
 for(int i=0;i<na;i++)if(v[i]<0 || v[i]>0xffffffffL)return out_err(o,n,-4,"argument out of range");
 if((na>=2 && v[na-1]>1) || (na==3 && v[1]>32) || (na==1 && v[0]>steer_ops[k].max1))return out_err(o,n,-4,"argument out of range");
 void *f=steer_ops[k].f;
 int rc=mg_enter();if(rc)return out_err(o,n,rc,rc==-15?"pp2 guard not ready":"pp2 guard busy");
 int r;unsigned rule[6]={0,0,0,0,0,0};
 if(na==0)r=((int(*)(void))f)();
 else if(na==1)r=((int(*)(unsigned,unsigned *))f)((unsigned)v[0],rule);
 else if(na==2)r=((int(*)(unsigned,unsigned))f)((unsigned)v[0],(unsigned)v[1]);
 else r=((int(*)(unsigned,unsigned,unsigned))f)((unsigned)v[0],(unsigned)v[1],(unsigned)v[2]);
 mg_leave();
 if(na==1 && !r)return snprintf(o,(unsigned long)n,"OK %u %u %u %u %u %u\n",rule[0],rule[1],rule[2],rule[3],rule[4],rule[5]);
 return out_ok(o,n,r);
}
static int ctl_status(char *o,int n){
 const struct table *tb=__atomic_load_n(&cur_table,__ATOMIC_ACQUIRE);
 int at=snprintf(o,(unsigned long)n,"OK contexts=%d host=%d recap=%d txn=%d attached=",tb->nvalid,host_port,recap_on,txn_open);
 for(int p=0;p<NPORT;p++)if(attach_rx[p])at+=snprintf(o+at,(unsigned long)(n-at),"%d:%d.%d,",p,attach_rx[p],attach_tx[p]);
 at+=snprintf(o+at,(unsigned long)(n-at)," ctx=");
 for(int k=0;k<NCTX;k++)if(tb->ctx[k].valid)at+=snprintf(o+at,(unsigned long)(n-at),"%d:%d:%d:%d,",k,tb->ctx[k].kind,tb->ctx[k].port,tb->ctx[k].fam);
 at+=snprintf(o+at,(unsigned long)(n-at),"\n");return at;
}
extern int unlink(const char *);
extern int rename(const char *, const char *);
extern int fsync(int);
extern long write(int,const void *,unsigned long);
/* The NPU owns key generation. A key is reused only for the session x86 claims to hold
 * replay records for, and only while the NPU records are intact; otherwise a fresh key is
 * published after both replay domains have their initial durable state. */
static long ml2_read_record(const char *path, u8 *b, unsigned n) {
 int fd=npu_open(path,NPU_O_NOFOLLOW|NPU_O_CLOEXEC,0);if(fd<0)return -1;
 long got=read(fd,b,n);close(fd);return got;
}
static int ml2_save_record(const char *path,const u8 *b,unsigned n) {
 char tmp[160];snprintf(tmp,sizeof tmp,"%s.new",path);
 /* /tmp is world-writable: a planted .new would otherwise fail every write. unlink removes
  * a symlink itself; O_EXCL refuses one planted after it, without following it. */
 unlink(tmp);
 int fd=npu_open(tmp,NPU_O_WRONLY|NPU_O_CREAT|NPU_O_EXCL|NPU_O_CLOEXEC,0600);
 if(fd<0)return -1;
 int rc=write(fd,b,n)==n && !fsync(fd)?0:-1;
 close(fd);
 if(!rc)rc=rename(tmp,path);
 if(rc)unlink(tmp);
 return rc;
}
/* Replay record: u32 session, "M2SQ", u64 counter, SHA-256 of those 16 bytes (ml2io.c). */
static void ml2_seq_digest(const u8 *b,u8 *d) {
 char hex[65];struct sha256 sha;
 sha_init(&sha);sha_update(&sha,b,16);sha_final(&sha,hex);
 for(int i=0;i<32;i++)d[i]=(u8)(hexval(hex[2*i])*16+hexval(hex[2*i+1]));
}
/* A running npucmdd holds an exclusive flock on its record and rewrites the counter in place,
 * so a locked record can be read mid-write. Its header does not change and npucmdd checked the
 * digest when it took the lock; an unlocked record is checked whole. */
static int ml2_seq_valid(const char *path,u32 session) {
 u8 b[49],d[32];int fd=npu_open(path,NPU_O_NOFOLLOW|NPU_O_CLOEXEC,0);if(fd<0)return 0;
 int live=npu_flock(fd,NPU_LOCK_SH|NPU_LOCK_NB)!=0;
 long n=read(fd,b,sizeof b);close(fd);
 if(n!=48 || get32(b)!=session || b[4]!='M' || b[5]!='2' || b[6]!='S' || b[7]!='Q')return 0;
 if(live)return 1;
 ml2_seq_digest(b,d);
 int bad=0;for(int i=0;i<32;i++)bad|=b[16+i]^d[i];
 return !bad;
}
static int ml2_seq_init(const char *path,u32 session) {
 u8 b[48]={0};
 for(int i=0;i<4;i++)b[i]=(u8)(session>>(24-8*i));
 b[4]='M';b[5]='2';b[6]='S';b[7]='Q';
 ml2_seq_digest(b,b+16);
 return ml2_save_record(path,b,sizeof b);
}
static int ml2_provision(char *out,int cap,u32 claim) {
 const char *keypath="/tmp/npucmd-key",*normal="/tmp/npucmd-seq",*stp="/tmp/npucmd-seq.stp";
 u8 key[37];long got=ml2_read_record(keypath,key,sizeof key);
 u32 session=got==36?get32(key):0;
 u32 stp_session=session==0xffffffffu?1:session+1;
 if(!claim || session!=claim || !ml2_seq_valid(normal,session) || !ml2_seq_valid(stp,stp_session)) {
  int fd=open("/dev/urandom",0);got=fd<0?-1:read(fd,key,36);if(fd>=0)close(fd);
  if(got!=36 || !get32(key)) { bzero_(key,sizeof key);return out_err(out,cap,-8,"ML2 entropy unavailable"); }
  session=get32(key);stp_session=session==0xffffffffu?1:session+1;
  if(ml2_seq_init(normal,session) || ml2_seq_init(stp,stp_session) || ml2_save_record(keypath,key,36)) {
   bzero_(key,sizeof key);return out_err(out,cap,-8,"ML2 state write failed");
  }
 }
 char hex[73];for(int i=0;i<36;i++)snprintf(hex+2*i,3,"%02x",key[i]);
 int n=snprintf(out,cap,"OK %s\n",hex);bzero_(key,sizeof key);bzero_(hex,sizeof hex);return n;
}
/* NPU-side AGNIC-custom receiver (defined below). The guest handle appears only after USFP's
 * EAL/NMP init, later than this constructor, so the control thread registers it once it exists. */
int xgsproto_rpc_register(void);
int xgsproto_rpc_registered(void);
int xgsproto_rpc_pump(void);
/* AGNIC requests: boot provisioning only. */
static int ctl_provision(char *line,char *o,int n){
 char *av[4];int ac=split(line,av,4);
 if(ac<=0)return out_err(o,n,-4,ac?"too many arguments":"empty");
 if(seq_(av[0],"ml2-peer")) {
  if(ac!=2 || slen(av[1])!=17)return out_err(o,n,-4,"invalid ML2 peer");
  for(int i=0;i<17;i++)if(i%3==2 ? av[1][i]!=':' : hexval(av[1][i])<0)return out_err(o,n,-4,"invalid ML2 peer");
  if((hexval(av[1][1])&1) || seq_(av[1],"00:00:00:00:00:00"))return out_err(o,n,-4,"invalid ML2 peer");
  const char *peerpath="/tmp/npucmd-peer",*macpath="/sys/class/net/mvmgmt0/address";
  char mac[32];read_small(macpath,mac,sizeof mac);if(slen(mac)!=18 || mac[17]!='\n')return out_err(o,n,-8,"management MAC unavailable");
  int fd=npu_open(peerpath,NPU_O_WRONLY|NPU_O_CREAT|NPU_O_EXCL|NPU_O_CLOEXEC,0600);
  if(fd<0){char old[32];read_small(peerpath,old,sizeof old);if(!seq_(old,av[1]))return out_err(o,n,-8,"ML2 peer already set");}
  else {long wr=write(fd,av[1],17);close(fd);if(wr!=17){unlink(peerpath);return out_err(o,n,-8,"ML2 peer write failed");}}
  return snprintf(o,n,"OK %s",mac);
 }
 if(seq_(av[0],"ml2-key")) {
  u32 claim=0;int bad=ac>2;
  if(ac==2){bad=slen(av[1])!=8;for(int i=0;i<8 && !bad;i++){int h=hexval(av[1][i]);bad=h<0;claim=claim<<4|(u32)h;}bad|=!claim;}
  if(bad)return out_err(o,n,-4,"usage: ml2-key [session]");
  return ml2_provision(o,n,claim);
 }
 return out_err(o,n,-5,"unknown command");
}
/* Typed operations: the command text is an instance of a typed.def schema of the agent target,
 * so its words and argument count are fixed; values are still range-checked here. */
static int ctl_exec(char *line,char *o,int n){
 char *av[16];int ac=split(line,av,16);long v[12],r;
 if(ac<0)return out_err(o,n,-4,"too many arguments");
 if(ac==0)return out_err(o,n,-4,"empty");
 const char *c=av[0];
 if(seq_(c,"hello")){
  if(ac!=2 || parse_i64(av[1],&r) || r!=CTL_PROTO)return out_err(o,n,-4,"unsupported protocol version");
  return snprintf(o,(unsigned long)n,"OK proto=%d lib=%s pid=%d start=%lu boot=%s build=%d\n",CTL_PROTO,xgsproto_version,ctl_pid,ctl_start_time,ctl_boot,USFP_BUILD);
 }
 if(seq_(c,"ping"))return out_ok(o,n,0);
 if(seq_(c,"status"))return ctl_status(o,n);
 if(sprefix(c,"steer-"))return steer_exec(av,ac,o,n);
 if(seq_(c,"dump"))return out_ok(o,n,xgsproto_dump());
 if(seq_(c,"begin"))return out_ok(o,n,xgsproto_begin());
 if(seq_(c,"commit"))return out_ok(o,n,xgsproto_commit());
 if(seq_(c,"abort"))return out_ok(o,n,xgsproto_abort());
 if(seq_(c,"disable"))return out_ok(o,n,xgsproto_disable());
 if(seq_(c,"detach"))return out_ok(o,n,xgsproto_detach());
 if(seq_(c,"ctx-del")){if(ac!=2||ints(av,1,1,v))return out_err(o,n,-4,"usage: ctx-del k");return out_ok(o,n,xgsproto_ctx_del((int)v[0]));}
 if(seq_(c,"ctx-ppp")){if(ac!=9||ints(av,1,8,v))return out_err(o,n,-4,"usage: ctx-ppp k port dsa vlan sid peer local tag");
  return out_ok(o,n,xgsproto_ctx_ppp((int)v[0],(int)v[1],(int)v[2],(int)v[3],(int)v[4],(u64)v[5],(u64)v[6],(u64)v[7]));}
 if(seq_(c,"ctx-ppp6")){if(ac!=9||ints(av,1,8,v))return out_err(o,n,-4,"usage: ctx-ppp6 k port dsa vlan sid peer local tag");
  return out_ok(o,n,xgsproto_ctx_ppp6((int)v[0],(int)v[1],(int)v[2],(int)v[3],(int)v[4],(u64)v[5],(u64)v[6],(u64)v[7]));}
 if(seq_(c,"ctx-plain")){if(ac!=8||ints(av,1,7,v))return out_err(o,n,-4,"usage: ctx-plain k port dsa vlan peer local tag");
  return out_ok(o,n,xgsproto_ctx_plain((int)v[0],(int)v[1],(int)v[2],(int)v[3],(u64)v[4],(u64)v[5],(u64)v[6]));}
 if(seq_(c,"ctx-host")){if(ac!=3||ints(av,1,2,v))return out_err(o,n,-4,"usage: ctx-host k pport");return out_ok(o,n,xgsproto_ctx_host((int)v[0],(int)v[1]));}
 if(seq_(c,"ctx-fam")){if(ac!=3||ints(av,1,2,v))return out_err(o,n,-4,"usage: ctx-fam k fam");return out_ok(o,n,xgsproto_ctx_fam((int)v[0],(int)v[1]));}
 if(seq_(c,"ctx-ipip6")){if(ac!=10||ints(av,1,4,v)||!hex32ok(av[5])||!hex32ok(av[6])||ints(av,7,3,v+4))return out_err(o,n,-4,"usage: ctx-ipip6 k port dsa vlan lh rh peer local tag");
  return out_ok(o,n,xgsproto_ctx_ipip6((int)v[0],(int)v[1],(int)v[2],(int)v[3],av[5],av[6],(u64)v[4],(u64)v[5],(u64)v[6]));}
 if(seq_(c,"attach")){if(ac!=3||ints(av,1,2,v))return out_err(o,n,-4,"usage: attach port maxq");return out_ok(o,n,xgsproto_attach((int)v[0],(int)v[1]));}
 if(seq_(c,"detach-port")){if(ac!=2||ints(av,1,1,v))return out_err(o,n,-4,"usage: detach-port port");return out_ok(o,n,xgsproto_detach_port((int)v[0]));}
 if(seq_(c,"attach-host")){if(ac!=2||ints(av,1,1,v))return out_err(o,n,-4,"usage: attach-host port");return out_ok(o,n,xgsproto_attach_host((int)v[0]));}
 if(seq_(c,"recap")){if(ac!=2||ints(av,1,1,v))return out_err(o,n,-4,"usage: recap 0|1");return out_ok(o,n,xgsproto_recap((int)v[0]));}
 if(seq_(c,"call")){if(ac<2||ac>3||(ac==3 && ints(av,2,1,v)))return out_err(o,n,-4,"usage: call symbol [int]");
  int rc=ctl_call(av[1],ac-2,v,&r);return rc?out_err(o,n,rc,rc==-15?"pp2 guard not ready":rc==-7?"pp2 guard busy":"symbol not allowed"):out_ok(o,n,r);}
#if defined(XGS_U1_DIAGNOSTIC) && defined(HAVE_MGMT_GUARD)
 if(seq_(c,"mgmt-block")) {
  if(ac!=2 || ints(av,1,1,v) || v[0]<0 || v[0]>1)return out_err(o,n,-4,"usage: mgmt-block 0|1");
  mg_diag_block=(int)v[0]; return out_ok(o,n,0);
 }
#endif
 if(seq_(c,"mgmt-ready")) {
  if(ac!=1)return out_err(o,n,-4,"usage: mgmt-ready");
#ifdef HAVE_MGMT_GUARD
  return out_ok(o,n,xgsproto_mgmt_ready());
#else
  return out_ok(o,n,0);
#endif
 }
#ifdef XGS_AGENT_SFP
 /* SFP F1/F2 service: one answer line, fits CTL_LINE. */
 if(seq_(c,"sfp")){
  int m=xgssfp_cmd(ac-1,av+1,o,n);
  if(m<=0||m>=n||o[m-1]!='\n')return out_err(o,n,-4,"sfp: malformed answer");
  return m;
 }
#endif
 /* pp2-rate: PP2 TX token bucket of NPU line port 1..4 (cir 0 = off); OK 1 changed, OK 0 already so.
  * The TXP scheduler registers are indexed: under the PP2 gate.
  * dscp-pri: DSCP -> DSA PRI on the ASIC uplink (adapter.c qos_mark). */
 if(seq_(c,"pp2-rate")){if(ac!=4||ints(av,1,3,v)||v[1]<0||v[2]<0)return out_err(o,n,-4,"usage: pp2-rate port cir_kbps cbs_kB");
  r=mg_enter();if(r)return out_err(o,n,(int)r,r==-15?"pp2 guard not ready":"pp2 guard busy");
  r=xgsproto_pp2_rate((int)v[0],(u32)v[1],(u32)v[2]);
  mg_leave();
  return r<0?out_err(o,n,(int)r,r==-9?"port not ready":r==-10?"not supported on this USFP build":r==-8?"readback mismatch":"invalid argument"):out_ok(o,n,r);}
 if(seq_(c,"pp2-rate-get")){if(ac!=2||ints(av,1,1,v))return out_err(o,n,-4,"usage: pp2-rate-get port");
  int m=xgsproto_pp2_rate_get((int)v[0],o,n);return m<0?out_err(o,n,m,m==-9?"port not ready":"invalid argument"):m;}
 if(seq_(c,"dscp-pri")){if(ac!=2)return out_err(o,n,-4,"usage: dscp-pri hex128|off");
  return xgsproto_dscp_pri(av[1])?out_err(o,n,-1,"invalid table"):out_ok(o,n,0);}
 /* Shapers of sqm npu.qos (shape.c). */
 if(seq_(c,"shape")){if(ac!=13||ints(av,1,12,v))return out_err(o,n,-4,"usage: shape id dir group kbps mode quantum adj mpu cell target_us interval_us flags");
  r=xgsproto_shape(v);
  return r?out_err(o,n,(int)r,r==-10?"flag not supported":r==-8?"id holds frames of the other direction":"invalid argument"):out_ok(o,n,0);}
 if(seq_(c,"shape-key")){u8 tun[16];if(ac!=8||ints(av,1,6,v)||!hex32ok(av[7])||hex16(tun,av[7]))return out_err(o,n,-4,"usage: shape-key id slot port dsa code sid tun");
  return xgsproto_shape_key((int)v[0],(int)v[1],(int)v[2],(int)v[3],(int)v[4],(int)v[5],tun)?out_err(o,n,-1,"invalid argument"):out_ok(o,n,0);}
 if(seq_(c,"shape-del")){if(ac!=2||ints(av,1,1,v))return out_err(o,n,-4,"usage: shape-del id");
  return xgsproto_shape_del((int)v[0])?out_err(o,n,-1,"invalid argument"):out_ok(o,n,0);}
 if(seq_(c,"shape-commit")){if(ac!=1)return out_err(o,n,-4,"usage: shape-commit");
  r=xgsproto_shape_commit();
  return r<0?out_err(o,n,(int)r,r==-9?"port not ready":r==-4?"burst of port 0 is not the PMD's":r==-6?"dev_ops of port 0 unexpected":r==-11?"worker inside the retired table":r==-2?"ingress shaper on two ports":r==-8?"rx callback refused":"too many keys on a port"):out_ok(o,n,r);}
 if(seq_(c,"shape-get")){if(ac!=2||ints(av,1,1,v))return out_err(o,n,-4,"usage: shape-get id");
  int m=xgsproto_shape_get((int)v[0],o,n);return m<0?out_err(o,n,m,"invalid argument"):m;}
 /* PPPoE passthrough (pppoe_pt.c). */
 if(seq_(c,"pt-reset")){if(ac!=1)return out_err(o,n,-4,"usage: pt-reset");return out_ok(o,n,xgsproto_pt_reset());}
 if(seq_(c,"pt-wan")){if(ac!=9||ints(av,1,8,v))return out_err(o,n,-4,"usage: pt-wan w port dsa vlan mac max mask untag");
  return out_ok(o,n,xgsproto_pt_wan((int)v[0],(int)v[1],(int)v[2],(int)v[3],(u64)v[4],(int)v[5],(u32)v[6],(u32)v[7]));}
 if(seq_(c,"pt-down")){if(ac!=8||ints(av,1,7,v))return out_err(o,n,-4,"usage: pt-down d port dsa vlan w mask untag");
  return out_ok(o,n,xgsproto_pt_down((int)v[0],(int)v[1],(int)v[2],(int)v[3],(int)v[4],(u32)v[5],(u32)v[6]));}
 if(seq_(c,"pt-member")){if(ac!=6||ints(av,1,5,v))return out_err(o,n,-4,"usage: pt-member side slot port dsa policy");
  return out_ok(o,n,xgsproto_pt_member((int)v[0],(int)v[1],(int)v[2],(int)v[3],(int)v[4]));}
 if(seq_(c,"pt-leg")){if(ac!=6||ints(av,1,5,v))return out_err(o,n,-4,"usage: pt-leg side slot port dsa vlan");
  return out_ok(o,n,xgsproto_pt_leg((int)v[0],(int)v[1],(int)v[2],(int)v[3],(int)v[4]));}
 if(seq_(c,"pt-status")){if(ac!=1)return out_err(o,n,-4,"usage: pt-status");return xgsproto_pt_status(o,n);}
 /* IPv4 passthrough over IPIP6, DS-Lite or PPPoE (t4_pt.c). */
 if(seq_(c,"t4-reset")){if(ac!=1)return out_err(o,n,-4,"usage: t4-reset");return out_ok(o,n,xgsproto_t4_reset());}
 if(seq_(c,"t4-set")){if(ac!=16||ints(av,1,10,v)||!hex32ok(av[11])||!hex32ok(av[12])||ints(av,13,3,v+10))
   return out_err(o,n,-4,"usage: t4-set i wport wdsa wvlan dport ddsa dvlan wmac peer dmac local6 peer6 net mask mtu");
  return out_ok(o,n,xgsproto_t4_set((int)v[0],(int)v[1],(int)v[2],(int)v[3],(int)v[4],(int)v[5],(int)v[6],(u64)v[7],(u64)v[8],(u64)v[9],av[11],av[12],(u32)v[10],(u32)v[11],(int)v[12]));}
 if(seq_(c,"t4-ppp")){if(ac!=3||ints(av,1,2,v))return out_err(o,n,-4,"usage: t4-ppp i sid");return out_ok(o,n,xgsproto_t4_ppp((int)v[0],(int)v[1]));}
 if(seq_(c,"host-reset")){if(ac!=1)return out_err(o,n,-4,"usage: host-reset");return out_ok(o,n,xgsproto_host_reset());}
 if(seq_(c,"host-local4")){if(ac!=2||ints(av,1,1,v))return out_err(o,n,-4,"usage: host-local4 addr");return out_ok(o,n,xgsproto_host_local4((u32)v[0]));}
 if(seq_(c,"host-status")){if(ac!=1)return out_err(o,n,-4,"usage: host-status");return xgsproto_host_status(o,n);}
 if(seq_(c,"host-local6")){if(ac!=2||!hex32ok(av[1]))return out_err(o,n,-4,"usage: host-local6 hex");return out_ok(o,n,xgsproto_host_local6(av[1]));}
 if(seq_(c,"t4-local")){if(ac!=2||ints(av,1,1,v))return out_err(o,n,-4,"usage: t4-local addr");return out_ok(o,n,xgsproto_t4_local((u32)v[0]));}
 if(seq_(c,"t4-leg")){if(ac!=5||ints(av,1,4,v))return out_err(o,n,-4,"usage: t4-leg i port dsa vlan");
  return out_ok(o,n,xgsproto_t4_leg((int)v[0],(int)v[1],(int)v[2],(int)v[3]));}
 if(seq_(c,"t4-dleg")){if(ac!=5||ints(av,1,4,v))return out_err(o,n,-4,"usage: t4-dleg i port dsa vlan");
  return out_ok(o,n,xgsproto_t4_dleg((int)v[0],(int)v[1],(int)v[2],(int)v[3]));}
 /* PPPoE relay inside a bridge (br_relay.c). */
 if(seq_(c,"rl-reset")){if(ac!=1)return out_err(o,n,-4,"usage: rl-reset");return out_ok(o,n,xgsproto_rl_reset());}
 if(seq_(c,"rl-dom")){if(ac!=3||ints(av,1,2,v))return out_err(o,n,-4,"usage: rl-dom d age");return out_ok(o,n,xgsproto_rl_dom((int)v[0],(int)v[1]));}
 if(seq_(c,"rl-leg")){if(ac!=5||ints(av,1,4,v))return out_err(o,n,-4,"usage: rl-leg d port dsa vlan");
  return out_ok(o,n,xgsproto_rl_leg((int)v[0],(int)v[1],(int)v[2],(int)v[3]));}
 if(seq_(c,"rl-block")){if(ac!=4||ints(av,1,3,v))return out_err(o,n,-4,"usage: rl-block d a b");return out_ok(o,n,xgsproto_rl_block((int)v[0],(int)v[1],(int)v[2]));}
 if(seq_(c,"rl-excl")){if(ac!=3||ints(av,1,2,v))return out_err(o,n,-4,"usage: rl-excl d mac");return out_ok(o,n,xgsproto_rl_excl((int)v[0],(u64)v[1]));}
 /* Inbound SA lookup ports of bond slaves and bridge ports (adapter.c em, src/usfp-patches/esp_key.S). */
 if(seq_(c,"em-reset")){if(ac!=1)return out_err(o,n,-4,"usage: em-reset");return out_ok(o,n,xgsproto_em_reset());}
 if(seq_(c,"em-set")){if(ac!=3||ints(av,1,2,v))return out_err(o,n,-4,"usage: em-set port canon");return out_ok(o,n,xgsproto_em_set((int)v[0],(int)v[1]));}
 if(seq_(c,"em-vid")){if(ac!=4||ints(av,1,3,v))return out_err(o,n,-4,"usage: em-vid port vid lookup");return out_ok(o,n,xgsproto_em_vid((int)v[0],(int)v[1],(int)v[2]));}
 if(seq_(c,"em-status")){if(ac!=1)return out_err(o,n,-4,"usage: em-status");return xgsproto_em_status(o,n);}
 if(seq_(c,"rl-status")){if(ac!=1)return out_err(o,n,-4,"usage: rl-status");return xgsproto_rl_status(o,n);}
 if(seq_(c,"t4-status")){if(ac!=1)return out_err(o,n,-4,"usage: t4-status");return xgsproto_t4_status(o,n);}
 if(seq_(c,"pt-clients")){if(ac!=2||ints(av,1,1,v))return out_err(o,n,-4,"usage: pt-clients start");
  int m=xgsproto_pt_clients((int)v[0],o,n);return m<0?out_err(o,n,-1,"invalid argument"):m;}
 if(seq_(c,"dscp-pri-get")){int at=snprintf(o,(unsigned long)n,"OK ");at+=xgsproto_dscp_pri_state(o+at,n-at-1);
  return at+snprintf(o+at,(unsigned long)(n-at),"\n");}
 return out_err(o,n,-5,"unknown command");
}
/* The local socket carries the fixed numeric schema; AGNIC carries provisioning only. */
#define XGS_FREESTANDING 1
#include "../../switch/ml2/typed.c"
static void ctl_send(int fd,const char *s,int n){while(n>0){long w=send(fd,s,(unsigned long)n,MSG_NOSIGNAL);if(w<=0)return;s+=w;n-=(int)w;}}
/* One frame per connection: XGT3 + typed arguments, or the XGA2 readiness query. */
static void ctl_serve(int fd){
 char buf[4+ML2_ARGS],out[CTL_LINE];int have=0,idle=0;
 for(;;){
  struct pollfd p={fd,POLLIN,0};
  int polled=poll(&p,1,5);
  if(polled<0)return;
  if(!polled) { xgsproto_rpc_pump(); if((idle+=5)>=5000)return; continue; }
  idle=0;
  long r=read(fd,buf+have,(unsigned long)((int)sizeof buf-have));
  if(r<=0)return;
  have+=(int)r;
  if(have<4)continue;
  if(buf[0]=='X' && buf[1]=='G' && buf[2]=='T' && buf[3]=='3') {
   if(have<4+ML2_ARGS)continue;
   char command[ML2_TEXT_MAX];int target=0,multi=0;
   int rc=ml2_text_decode((const u8 *)buf+4,command,sizeof command,&target,&multi);
   int n=rc || target!=ML2_AGENT || multi?out_err(out,sizeof out,-4,"invalid typed agent operation"):ctl_exec(command,out,sizeof out);
   if(n<=0 || n>=(int)sizeof out)return;
   char header[8]={'X','G','T','3',0,0,0,0};for(int j=0;j<4;j++)header[4+j]=(char)((unsigned)n>>(24-8*j));
   ctl_send(fd,header,8);ctl_send(fd,out,n);return;
  }
  if(buf[0]!='X' || buf[1]!='G' || buf[2]!='A' || buf[3]!='2')return;
  if(have<24)continue;
  if(have!=24)return;
  int valid=(u8)buf[4]==0 && (u8)buf[5]==16;
  for(int j=6;j<24;j++)if(buf[j])valid=0;
  long ready=-4;
#ifdef HAVE_MGMT_GUARD
  if(valid)ready=mg_ready();
#else
  if(valid)ready=0;
#endif
  bzero_(buf+6,18);
  for(int j=0;j<4;j++)buf[8+j]=(char)((u32)ready>>(24-8*j));
  ctl_send(fd,buf,24);return;
 }
}
static void *ctl_main(void *arg){
 (void)arg;
 sigset_t all;sigfillset(&all);pthread_sigmask(SIG_BLOCK,&all,0);
 pthread_setname_np(pthread_self(),"agent-ctl");
 cpu_set_t cs;bzero_(&cs,sizeof(cs));cs.bits[0]=1;
 pthread_setaffinity_np(pthread_self(),sizeof(cs),&cs);
 for(;;){
  struct pollfd p={ctl_lfd,POLLIN,0};
  /* USFP never drains its NMP-guest notify queue, so while registered it is pumped here every 1 ms. */
  if(!xgsproto_rpc_registered())xgsproto_rpc_register();   /* -1 until the guest exists */
  xgsproto_direct_tick();
  xgsproto_aqm_start();
  xgsproto_hostq_start();
  if(poll(&p,1,xgsproto_rpc_registered()?1:1000)<=0){xgsproto_rpc_pump();continue;}
  int fd=accept(ctl_lfd,0,0);if(fd<0)continue;
  ctl_serve(fd);close(fd);
 }
 return 0;
}
/* Start the control thread. 0 ok / already running; -8 socket setup failed; -12 thread creation failed. */
int xgsproto_ctl_start(void){
 if(__atomic_load_n(&ctl_running,__ATOMIC_ACQUIRE))return 0;
 ctl_identity();
 const char *path=CTL_SOCK_DEFAULT;
 if(slen(path)>=(int)sizeof ctl_path)return -8;
 scopy(ctl_path,path,sizeof(ctl_path));
 struct sockaddr_un a;bzero_(&a,sizeof(a));a.sun_family=AF_UNIX;scopy(a.sun_path,ctl_path,sizeof(a.sun_path));
 int fd=socket(AF_UNIX,SOCK_STREAM,0);if(fd<0)return -8;
 unlink(ctl_path);
 if(bind(fd,(const void *)&a,sizeof(a)) || listen(fd,4)){close(fd);return -8;}
 chmod(ctl_path,0600);
 ctl_lfd=fd;
 __atomic_store_n(&ctl_running,1,__ATOMIC_RELEASE);
 pthread_t t;
 if(pthread_create(&t,0,ctl_main,0)){close(fd);ctl_lfd=-1;__atomic_store_n(&ctl_running,0,__ATOMIC_RELEASE);return -12;}
 pthread_detach(t);
 return 0;
}
int xgsproto_ctl_running(void){return __atomic_load_n(&ctl_running,__ATOMIC_ACQUIRE);}

/* AGNIC request processor (x86 npuctl -> rpc_dispatch). Runs every '\n'-terminated
 * provisioning request in [req,req+reqlen), writes the answers (each ending '\n') into
 * out[0..outcap) and returns the bytes written, -11 if a line exceeds CTL_LINE, or -1 on a
 * null/short output buffer. */
int xgsproto_ctl_rpc(const char *req,int reqlen,char *out,int outcap){
 if(!req||!out||outcap<2)return -1;
 char line[CTL_LINE+1];int li=0,at=0;
 for(int i=0;i<reqlen;i++){
  char ch=req[i];
  if(ch=='\n'){
   line[li]=0;char resp[CTL_LINE];
   int m=ctl_provision(line,resp,sizeof(resp));
   if(at+m>outcap)return at;                 /* out full: stop, return what fits */
   for(int k=0;k<m;k++)out[at++]=resp[k];
   li=0;
  } else {
   if(li>=CTL_LINE)return -11;
   line[li++]=ch;
  }
 }
 return at;
}

/* AGNIC custom message receiver on USFP's NMP guest. The guest API is LTO-inlined in usfp 2202, so
 * the guest fields are used at fixed offsets and guest_send_msg is rebuilt on guest_push_msg_to_q. */
#define XGS_RPC_CODE 0x3a
#define XGS_RPC_MAXREPLY 1008
/* struct nmp_guest field offsets (from MUSDK source) */
#define GO_ID        0x00     /* u8 guest->id */
#define GO_SENDLOCK  0x11     /* char send_lock.lock */
#define GO_CMDQ      0x18     /* struct nmp_guest_queue cmd_queue */
#define GO_CMDQ_PROD 0x40     /* cmd_queue.prod_virt (u32 *) */
#define GO_CMDQ_CONS 0x48     /* cmd_queue.cons_virt (u32 *) */
#define GO_SCHEDLOCK 0x10     /* char sched_lock.lock */
/* sizeof(struct nmp_guest_queue)=0x40 (len,pad,base_phys,base_virt,prod_phys,cons_phys,
 * prod_virt,cons_virt,prod_val,cons_val) -> notify_queue at 0x18+0x40=0x58. */
#define GO_NTFQ_LEN  0x58     /* notify_queue.len (u32, power of two) */
#define GO_NTFQ_BASE 0x68     /* notify_queue.base_addr_virt (struct cmd_desc *) */
#define GO_NTFQ_PROD 0x80     /* notify_queue.prod_virt (u32 *) */
#define GO_NTFQ_CONS 0x88     /* notify_queue.cons_virt (u32 *) */
#define GO_INTSCHED  0x2120   /* int internal_schedule */
#define RPC_DESC_SZ   64      /* sizeof(struct cmd_desc): idx u16, app u16, code u8, cid u8, ctype u8, flags u8, data[56] */
#define RPC_DESC_DATA 56
#define GO_APPCB     0x2100   /* app_cb.lf_type (int) */
#define GO_APP_LFID  0x2104   /* app_cb.lf_id (u8) */
#define GO_APP_EVMSK 0x2108   /* app_cb.ev_mask (u64) */
#define GO_APP_ARG   0x2110   /* app_cb.arg (void *) */
#define GO_APP_CB    0x2118   /* app_cb.guest_ev_cb (fn ptr) */
#define NMP_GUEST_LF_T_CUSTOM 3
#define CDT_CUSTOM 3
typedef int (*rpc_evcb_t)(void *arg,int client,unsigned id,unsigned code,unsigned indx,void *msg,unsigned len);
typedef int (*rpc_push_t)(void *q,unsigned char ct,unsigned char cid,unsigned char code,unsigned short indx,
                          void *msg,unsigned short len,int resp_req,unsigned cons,unsigned *prod);
/* Fixed addresses of the USFP build pinned by agent_init.c. */
#define RPC_GUEST_HANDLE (*(char **)0x61c658UL)   /* h_nmp_guest */
#define RPC_PUSH         ((rpc_push_t)0x49e0d0UL)  /* guest_push_msg_to_q */

static void *rpc_prev_cb, *rpc_prev_arg;
static volatile int rpc_registered;

/* Replicate guest_send_msg(guest, CDT_CUSTOM, guest->id, code, indx, msg, len, 0). */
static void rpc_reply(char *g,unsigned char code,unsigned short indx,void *msg,unsigned short len){
 void *q=g+GO_CMDQ;
 unsigned *prodv=*(unsigned **)(g+GO_CMDQ_PROD), *consv=*(unsigned **)(g+GO_CMDQ_CONS);
 char *lk=g+GO_SENDLOCK;
 while(__atomic_test_and_set(lk,__ATOMIC_ACQUIRE)){}
 unsigned cons=*consv, prod=*prodv;
 __atomic_thread_fence(__ATOMIC_ACQUIRE);
 int r=RPC_PUSH(q,CDT_CUSTOM,(unsigned char)g[GO_ID],code,indx,msg,len,0,cons,&prod);
 __atomic_thread_fence(__ATOMIC_RELEASE);
 if(!r)*prodv=prod;
 __atomic_clear(lk,__ATOMIC_RELEASE);
}
/* Agent message code: run the batch and answer; anything else: chain to the prior handler. */
static int rpc_dispatch(void *arg,int client,unsigned id,unsigned code,unsigned indx,void *msg,unsigned len){
 (void)arg;char *g=RPC_GUEST_HANDLE;
 /* AAPCS64 leaves the upper bits of u8/u16 arguments unspecified. */
 code&=0xffu;indx&=0xffffu;len&=0xffffu;
 if(code==XGS_RPC_CODE){
  /* Reply cap = one x86 custom buffer (XGS_NPUCTL_MAXMSG 1008 < MUSDK max_msg_size 1024); ctl_rpc
   * stops at the last response that fits. A custom message arrives as whole 56/64-byte descriptors
   * (the byte count is lost), so both directions end with a NUL. */
  for(unsigned i=0;i<len;i++)if(((const char *)msg)[i]==0){len=i;break;}
  char out[XGS_RPC_MAXREPLY];int m=xgsproto_ctl_rpc((const char *)msg,(int)len,out,sizeof(out)-1);
  if(m>0 && g){out[m]=0;rpc_reply(g,(unsigned char)code,(unsigned short)indx,out,(unsigned short)(m+1));}
  return 0;
 }
 if(rpc_prev_cb)return ((rpc_evcb_t)rpc_prev_cb)(rpc_prev_arg,client,id,code,indx,msg,len);
 return 0;
}
/* Register the dispatcher on the guest, saving (and chaining) any prior handler.
 * 0 ok / already; -1 no guest handle yet. */
int xgsproto_rpc_register(void){
 if(rpc_registered)return 0;
 char *g=RPC_GUEST_HANDLE;if(!g)return -1;
 rpc_prev_cb=*(void **)(g+GO_APP_CB);
 rpc_prev_arg=*(void **)(g+GO_APP_ARG);
 *(int *)(g+GO_APPCB)=NMP_GUEST_LF_T_CUSTOM;
 *(unsigned char *)(g+GO_APP_LFID)=(unsigned char)g[GO_ID];
 *(unsigned long *)(g+GO_APP_EVMSK)=~0UL;
 *(void **)(g+GO_APP_ARG)=0;
 __atomic_store_n((void **)(g+GO_APP_CB),(void *)rpc_dispatch,__ATOMIC_RELEASE);
 rpc_registered=1;
 return 0;
}
/* Restore the prior handler (chain is transparent either way). */
int xgsproto_rpc_unregister(void){
 if(!rpc_registered)return 0;
 char *g=RPC_GUEST_HANDLE;if(!g)return -1;
 *(void **)(g+GO_APP_ARG)=rpc_prev_arg;
 __atomic_store_n((void **)(g+GO_APP_CB),rpc_prev_cb,__ATOMIC_RELEASE);
 rpc_registered=0;
 return 0;
}
int xgsproto_rpc_registered(void){return rpc_registered;}
/* Drain USFP's NMP-guest notify queue (USFP never calls nmp_guest_schedule). Replicates the notify
 * half of nmp_guest_schedule under the guest's sched_lock and stays out while USFP pumps itself
 * (internal_schedule). Returns the number handled. */
static unsigned char rpc_msgbuf[RPC_DESC_DATA+RPC_DESC_SZ*32];
int xgsproto_rpc_pump(void){
 if(!rpc_registered)return 0;
 char *g=RPC_GUEST_HANDLE;if(!g)return 0;
 unsigned qlen=*(unsigned *)(g+GO_NTFQ_LEN);
 unsigned char *base=*(unsigned char **)(g+GO_NTFQ_BASE);
 volatile unsigned *prodv=*(volatile unsigned **)(g+GO_NTFQ_PROD), *consv=*(volatile unsigned **)(g+GO_NTFQ_CONS);
 if(!base||!prodv||!consv||qlen<2||qlen>32||(qlen&(qlen-1)))return 0;
 if(*(volatile int *)(g+GO_INTSCHED))return 0;
 unsigned prod=*prodv, cons=*consv;
 __atomic_thread_fence(__ATOMIC_ACQUIRE);
 int n=0;
 char *lk=g+GO_SCHEDLOCK;
 while(cons!=prod){
  int t=0;while(__atomic_test_and_set(lk,__ATOMIC_ACQUIRE)){if(++t>1000000)return n;}
  /* re-read under the lock (USFP may have consumed in between, e.g. during init) */
  cons=*consv;__atomic_thread_fence(__ATOMIC_ACQUIRE);
  if(cons==prod){__atomic_clear(lk,__ATOMIC_RELEASE);break;}
  unsigned char *d=base+(unsigned long)cons*RPC_DESC_SZ;
  unsigned next=d[7]&0x1f;                       /* flags: NUM_EXT_DESC */
  unsigned len=RPC_DESC_DATA+RPC_DESC_SZ*next, total=0;
  if(cons+1+next>qlen){                          /* wrap: tail of the message sits at ring start */
   unsigned post=(cons+1+next-qlen)*RPC_DESC_SZ;len-=post;
   for(unsigned i=0;i<post;i++)rpc_msgbuf[len+i]=base[i];
   total+=post;
  }
  for(unsigned i=0;i<len;i++)rpc_msgbuf[i]=d[8+i];
  total+=len;
  unsigned indx=(unsigned)d[0]|((unsigned)d[1]<<8);unsigned code=d[4],cid=d[5],ctype=d[6];
  cons=(cons+1+next)&(qlen-1);
  __atomic_thread_fence(__ATOMIC_RELEASE);
  *consv=cons;
  __atomic_clear(lk,__ATOMIC_RELEASE);
  int lf=ctype==1?1:ctype==2?2:NMP_GUEST_LF_T_CUSTOM;  /* CDT_PF/CDT_VF/else custom, as nmp_guest_schedule */
  rpc_dispatch(rpc_prev_arg,lf,cid,code,indx,rpc_msgbuf,total);
  n++;
 }
 return n;
}
