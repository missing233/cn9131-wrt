/* 88E6193X L2 QoS registers (port regs 0x04/0x07/0x08/0x09/0x0A, IEEE map 0x18, queue control 0x1C,
 * IP map 0x17, Global2 weights 0x1C). The 0x17 format is inferred, not verified on hardware. Table
 * accesses hold the vendor semaphore /mvmdio-uio-tbl. */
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
extern int clock_gettime(int, struct timespec *), usleep(unsigned int);
extern void *xgs_mdio_open(unsigned int) __attribute__((weak));
extern int xgs_mdio_read_switch(void *, unsigned char, unsigned char, unsigned char, u16 *) __attribute__((weak));
extern int xgs_mdio_write_switch(void *, unsigned char, unsigned char, unsigned char, u16) __attribute__((weak));
static void *mdio, *tbl_sem;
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
 return sem_timedwait(tbl_sem,&t);
}
static int reg_read(lua_State *L){
 int dev=num(L,1,31),reg=num(L,2,31);u16 n;
 if(rd(dev,reg,&n))return luaL_error(L,"MDIO read failed");
 lua_pushinteger(L,n);return 1;
}
/* writable bits per port register */
static int field_mask(int reg){
 switch(reg){case 4:return 0x0070;case 7:return 0xe000;case 8:return 0x0007;case 9:return 0x007f;case 10:return 0xffff;default:return 0;}
}
static int field(lua_State *L){
 int port=num(L,1,10),reg=num(L,2,31),mask=num(L,3,65535);u16 v,back;
 int allow=field_mask(reg);
 if(!allow||(mask&~allow))return luaL_error(L,"register %d mask 0x%x outside the QoS allowlist",reg,mask);
 if(rd(port,reg,&v))return luaL_error(L,"MDIO read failed");
 if(lua_gettop(L)>=4){
  int value=num(L,4,65535);
  if(port<1)return luaL_error(L,"QoS writes are limited to ports 1..10");
  if(value&~mask)return luaL_error(L,"value outside mask");
  u16 n=(u16)((v&~mask)|value);
  if(n!=v){
   if(wr(port,reg,n)||rd(port,reg,&back))return luaL_error(L,"MDIO write failed");
   if((back&mask)!=value)return luaL_error(L,"port %d register %d readback mismatch (0x%x != 0x%x)",port,reg,back&mask,value);
   v=back;
  }
 }
 lua_pushinteger(L,v&mask);return 1;
}
/* indirect table helpers: busy bit15 */
static int wait_idle(int port,int reg){
 for(int i=0;i<1000;i++){u16 n;if(rd(port,reg,&n))return -1;if(!(n&0x8000))return 0;usleep(10);}
 return -2;
}
static int tbl_read(int port,int reg,u16 ptrword,u16 datamask,u16 *v){
 int r=wait_idle(port,reg);
 if(!r)r=wr(port,reg,ptrword);
 if(!r)r=rd(port,reg,v);
 if(!r)*v&=datamask;
 return r;
}
static int tbl_write(int port,int reg,u16 ptrword,u16 data){
 int r=wait_idle(port,reg);
 if(!r)r=wr(port,reg,(u16)(0x8000|ptrword|data));
 if(!r)r=wait_idle(port,reg);
 return r;
}
/* generic masked table access; ptrword selects the entry, datamask the data bits */
static int table_op(lua_State *L,int port,int reg,u16 ptrword,u16 datamask,int can_write,int midx){
 u16 v=0;int r;
 if(!tbl_sem)return luaL_error(L,"SDK table semaphore unavailable");
 if(lock())return luaL_error(L,"table semaphore timeout");
 r=tbl_read(port,reg,ptrword,datamask,&v);
 if(!r&&lua_gettop(L)>=midx+1){
  int mask=num(L,midx,datamask),value=num(L,midx+1,datamask);
  if(!can_write){sem_post(tbl_sem);return luaL_error(L,"table entry is read-only");}
  if(port<1){sem_post(tbl_sem);return luaL_error(L,"QoS writes are limited to ports 1..10");}
  if(value&~mask){sem_post(tbl_sem);return luaL_error(L,"value outside mask");}
  u16 n=(u16)((v&~mask)|value);
  if(n!=v){
   r=tbl_write(port,reg,ptrword,n);
   if(!r)r=tbl_read(port,reg,ptrword,datamask,&v);
   if(!r&&v!=n){sem_post(tbl_sem);return luaL_error(L,"port %d table 0x%x entry 0x%x readback mismatch (0x%x != 0x%x)",port,reg,ptrword,v,n);}
  }
 }
 sem_post(tbl_sem);
 if(r)return luaL_error(L,"table access failed (%d)",r);
 lua_pushinteger(L,v);return 1;
}
static int ieee(lua_State *L){
 int port=num(L,1,10),table=num(L,2,7),ptr=num(L,3,7);
 return table_op(L,port,0x18,(u16)((table<<12)|(ptr<<9)),0x1ff,table==0||table==4,4);
}
static int ippmt(lua_State *L){
 int port=num(L,1,10),ptr=num(L,2,63);
 return table_op(L,port,0x17,(u16)(ptr<<9),0x1ff,1,3);
}
static int qctrl(lua_State *L){
 int port=num(L,1,10),ptr=num(L,2,127);
 if(lua_gettop(L)>=4&&(ptr!=0||num(L,4,7)>7))return luaL_error(L,"only queue control pointer 0 (scheduling 0..7) is writable");
 return table_op(L,port,0x1c,(u16)(ptr<<8),0xff,ptr==0,3);
}
/* Global2 0x1C QoS weight table, read only (UMSD Amethyst_gsysGetQoSWeight):
 * pointer bits 14:8 (0x40 = sequence length), data bits 7:0 (two queue numbers
 * per entry, bits 2:0 and 6:4). */
static int weight(lua_State *L){
 int ptr=num(L,1,127);u16 v=0;int r;
 if(!tbl_sem)return luaL_error(L,"SDK table semaphore unavailable");
 if(lock())return luaL_error(L,"table semaphore timeout");
 r=tbl_read(28,0x1c,(u16)(ptr<<8),0xff,&v);
 sem_post(tbl_sem);
 if(r)return luaL_error(L,"QoS weight read failed (%d)",r);
 lua_pushinteger(L,v);return 1;
}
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
int luaopen_qos(lua_State *L){
 xgs_block_term_signals();
 if(!mdio)mdio=xgs_mdio_open(0);
 if(!mdio)return luaL_error(L,"MDIO open failed");
 if(!tbl_sem)tbl_sem=sem_open("/mvmdio-uio-tbl",0);
 if(tbl_sem==(void *)-1)tbl_sem=0;
 lua_createtable(L,0,6);
 #define METHOD(n,f) lua_pushcclosure(L,f,0);lua_setfield(L,-2,n)
 METHOD("read",reg_read);METHOD("field",field);METHOD("ieee",ieee);
 METHOD("ippmt",ippmt);METHOD("qctrl",qctrl);METHOD("weight",weight);
 return 1;
}
