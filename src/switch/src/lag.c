/* 88E6193X trunk registers (port reg 0x05, Global2 0x07 mask and 0x08 mapping tables, per Linux
 * mv88e6xxx). Table accesses hold the named semaphore /xgs-lag; the vendor SDK does not use trunks. */
typedef unsigned short u16;
typedef unsigned long size_t;
typedef struct lua_State lua_State;
typedef int (*lua_CFunction)(lua_State *);
struct timespec { long tv_sec, tv_nsec; };
extern const char *lua_tolstring(lua_State *, int, size_t *) __attribute__((weak));
extern int lua_gettop(lua_State *) __attribute__((weak));
extern void lua_pushinteger(lua_State *, long long) __attribute__((weak));
extern void lua_createtable(lua_State *, int, int) __attribute__((weak));
extern void lua_setfield(lua_State *, int, const char *) __attribute__((weak));
extern void lua_pushcclosure(lua_State *, lua_CFunction, int) __attribute__((weak));
extern int luaL_error(lua_State *, const char *, ...) __attribute__((weak));
extern unsigned long strtoul(const char *, char **, int);
extern void *sem_open(const char *, int, ...);
extern int sem_timedwait(void *, const struct timespec *);
extern int sem_post(void *);
extern int clock_gettime(int, struct timespec *), usleep(unsigned int), getpid(void);
extern void *xgs_mdio_open(unsigned int) __attribute__((weak));
extern int xgs_mdio_read_switch(void *, unsigned char, unsigned char, unsigned char, u16 *) __attribute__((weak));
extern int xgs_mdio_write_switch(void *, unsigned char, unsigned char, unsigned char, u16) __attribute__((weak));
#define O_CREAT 0100
static void *mdio, *lag_sem;
static int num(lua_State *L, int idx, unsigned int max) {
 const char *s=lua_tolstring(L,idx,0);char *end;
 if(!s || *s=='-') return luaL_error(L,"invalid unsigned argument %d",idx);
 unsigned long n=strtoul(s,&end,0);
 if(!*s || *end || n>max) return luaL_error(L,"argument %d out of range",idx);
 return (int)n;
}
static int rd(int dev,int reg,u16 *value) { return xgs_mdio_read_switch(mdio,2,dev,reg,value); }
static int wr(int dev,int reg,u16 value) { return xgs_mdio_write_switch(mdio,2,dev,reg,value); }
static int lock(void) {
 struct timespec t;if(clock_gettime(0,&t))return -1;t.tv_sec+=2;
 return sem_timedwait(lag_sem,&t);
}
static int reg_read(lua_State *L){
 int dev=num(L,1,31),reg=num(L,2,31);u16 n;
 if(rd(dev,reg,&n))return luaL_error(L,"MDIO read failed");
 lua_pushinteger(L,n);return 1;
}
/* ctl1(port) -> raw; ctl1(port, trunk 0|1, id 0..15) -> raw after verified write */
static int ctl1(lua_State *L){
 int port=num(L,1,10);u16 v,back;
 if(port<1)return luaL_error(L,"trunk port must be 1..10");
 if(rd(port,5,&v))return luaL_error(L,"port control 1 read failed");
 if(lua_gettop(L)>=3){
  int trunk=num(L,2,1),id=num(L,3,15);
  u16 n=(u16)((v&~0x4f00)|(trunk?(0x4000|(id<<8)):0));
  if(n!=v){
   if(wr(port,5,n)||rd(port,5,&back))return luaL_error(L,"port control 1 write failed");
   if(back!=n)return luaL_error(L,"port control 1 readback mismatch (%d != %d)",back,n);
   v=back;
  }
 }
 lua_pushinteger(L,v);return 1;
}
/* indirect table read: pointer with update=0, then data */
static int table_rd(int reg,u16 ptr,u16 *v){ int r=wr(28,reg,ptr);if(!r)r=rd(28,reg,v);return r; }
/* mask(n) -> raw (bits 11:0); mask(n, hash 0|1, mask) -> raw after write+readback */
static int mask(lua_State *L){
 int n=num(L,1,7);u16 v=0;int r;
 if(lock())return luaL_error(L,"LAG semaphore timeout");
 if(lua_gettop(L)>=3){
  int hash=num(L,2,1),m=num(L,3,2047);
  r=wr(28,7,(u16)(0x8000|(n<<12)|(hash?0x800:0)|m));
  if(!r)r=table_rd(7,(u16)(n<<12),&v);
  sem_post(lag_sem);
  if(r)return luaL_error(L,"trunk mask write failed (%d)",r);
  if((v&0x7ff)!=m)return luaL_error(L,"trunk mask %d readback mismatch (%d != %d)",n,v&0x7ff,m);
 } else {
  r=table_rd(7,(u16)(n<<12),&v);sem_post(lag_sem);
  if(r)return luaL_error(L,"trunk mask read failed (%d)",r);
 }
 lua_pushinteger(L,v&0x0fff);return 1;
}
/* map(id) -> bits 10:0; map(id, map) -> after write+readback */
static int map(lua_State *L){
 int id=num(L,1,15);u16 v=0;int r;
 if(lock())return luaL_error(L,"LAG semaphore timeout");
 if(lua_gettop(L)>=2){
  int m=num(L,2,2047);
  r=wr(28,8,(u16)(0x8000|(id<<11)|m));
  if(!r)r=table_rd(8,(u16)(id<<11),&v);
  sem_post(lag_sem);
  if(r)return luaL_error(L,"trunk mapping write failed (%d)",r);
  if((v&0x7ff)!=m)return luaL_error(L,"trunk mapping %d readback mismatch (%d != %d)",id,v&0x7ff,m);
 } else {
  r=table_rd(8,(u16)(id<<11),&v);sem_post(lag_sem);
  if(r)return luaL_error(L,"trunk mapping read failed (%d)",r);
 }
 lua_pushinteger(L,v&0x7ff);return 1;
}
static int sleep_ms(lua_State *L){ usleep((unsigned int)num(L,1,10000)*1000u);return 0; }
static int now_ms(lua_State *L){
 struct timespec t;clock_gettime(1,&t); /* CLOCK_MONOTONIC */
 lua_pushinteger(L,(long long)t.tv_sec*1000+t.tv_nsec/1000000);return 1;
}
static int lgetpid(lua_State *L){ lua_pushinteger(L,getpid());return 1; }
/* libsbsp's MDIO bus lock (named semaphore /mvmdio-uio-genRdWr) and the SDK table locks have
 * no owner recovery: a tool killed while holding one hangs usfp, NetAgent and every later MDIO
 * user in sem_wait. Loading this library blocks the catchable termination signals (inherited
 * across fork/exec). SIGKILL cannot be blocked: never send it to these tools. */
extern int sigprocmask(int, const unsigned long *, unsigned long *);
static unsigned long xgs_sigset[16];
static void xgs_block_term_signals(void) {
 xgs_sigset[0]=(1UL<<0)|(1UL<<1)|(1UL<<2)|(1UL<<12)|(1UL<<14); /* SIGHUP SIGINT SIGQUIT SIGPIPE SIGTERM (bit = signo-1) */
 sigprocmask(0 /* SIG_BLOCK */,xgs_sigset,0);
}
int luaopen_lag(lua_State *L){
 xgs_block_term_signals();
 if(!mdio)mdio=xgs_mdio_open(0);
 if(!mdio)return luaL_error(L,"MDIO open failed");
 if(!lag_sem)lag_sem=sem_open("/xgs-lag",O_CREAT,0600,1);
 if(lag_sem==(void *)-1){lag_sem=0;return luaL_error(L,"LAG semaphore unavailable");}
 lua_createtable(L,0,8);
 #define METHOD(n,f) lua_pushcclosure(L,f,0);lua_setfield(L,-2,n)
 METHOD("read",reg_read);METHOD("ctl1",ctl1);METHOD("mask",mask);METHOD("map",map);
 METHOD("sleep_ms",sleep_ms);METHOD("now_ms",now_ms);METHOD("getpid",lgetpid);
 return 1;
}
