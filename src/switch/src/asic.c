/* 88E6193X register access over libsbsp MDIO; the SDK VTU semaphore covers each table transaction.
 * No driver init, switch reset or VTU flush is exposed. */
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
extern int sem_post(void *), sem_close(void *);
extern int clock_gettime(int, struct timespec *), usleep(unsigned int);
/* Vendor entries are weak: agent.so is preloaded into USFP, which has no libsbsp; npucmdd opens
 * librt, libgpiod and libsbsp globally before loading agent.so. */
extern void *xgs_mdio_open(unsigned int) __attribute__((weak));
extern void xgs_mdio_close(void *) __attribute__((weak));
extern int xgs_mdio_read_switch(void *, unsigned char, unsigned char, unsigned char, u16 *) __attribute__((weak));
extern int xgs_mdio_write_switch(void *, unsigned char, unsigned char, unsigned char, u16) __attribute__((weak));
extern int xgs_mdio_read_switch_dev(void *, unsigned char, unsigned char, unsigned char, u16, u16 *) __attribute__((weak));
extern int xgs_mdio_write_switch_dev(void *, unsigned char, unsigned char, unsigned char, u16, u16) __attribute__((weak));
static void *mdio, *vtu_sem, *atu_sem, *stats_sem, *pirl_sem;
static int num(lua_State *L, int idx, unsigned int max) {
 const char *s=lua_tolstring(L,idx,0);char *end;
 if(!s || *s=='-') return luaL_error(L,"invalid unsigned argument %d",idx);
 unsigned long n=strtoul(s,&end,0);
 if(!*s || *end || n>max) return luaL_error(L,"argument %d out of range",idx);
 return (int)n;
}
static int rd(int dev,int reg,u16 *value) { return xgs_mdio_read_switch(mdio,2,dev,reg,value); }
static int wr(int dev,int reg,u16 value) { return xgs_mdio_write_switch(mdio,2,dev,reg,value); }
static int wait_vtu(void) {
 for(int i=0;i<1000;i++){u16 n;if(rd(27,5,&n))return -1;if(!(n&0x8000))return 0;usleep(1000);}
 return -2;
}
static int sem_lock(void *sem) {
 struct timespec t;if(clock_gettime(0,&t))return -1;t.tv_sec+=2;
 return sem_timedwait(sem,&t);
}
static int lock(void) { return sem_lock(vtu_sem); }
static void field(lua_State *L,const char *name,int n){lua_pushinteger(L,n);lua_setfield(L,-2,name);}
static int reg_read(lua_State *L){
 int dev=num(L,1,31),reg=num(L,2,31);u16 n;
 if(rd(dev,reg,&n))return luaL_error(L,"MDIO read failed");
 lua_pushinteger(L,n);return 1;
}
static int reg_write(lua_State *L){
 int dev=num(L,1,10),reg=num(L,2,31),value=num(L,3,65535);
 /* Port state, VLAN map, PVID, VLAN admission, PAV, TCAM enable only. */
 if(reg!=4&&reg!=6&&reg!=7&&reg!=8&&reg!=11&&reg!=13)
  return luaL_error(L,"register is outside the port configuration allowlist");
 if(wr(dev,reg,value))return luaL_error(L,"MDIO write failed");
 u16 actual;if(rd(dev,reg,&actual)||actual!=value)return luaL_error(L,"port register readback mismatch");
 lua_pushinteger(L,actual);return 1;
}
static int next(lua_State *L,int stu){
 int key=num(L,1,stu?63:4095);u16 vid=0,fid=0,sid=0,d1=0,d2=0;int r;
 if(lock())return luaL_error(L,"VTU semaphore timeout");
 r=wait_vtu();
 if(!r)r=wr(27,stu?3:6,key);
 if(!r)r=wr(27,5,stu?0xe000:0xc000);
 if(!r)r=wait_vtu();
 if(!r)r=rd(27,6,&vid);
 if(!r)r=rd(27,2,&fid);
 if(!r)r=rd(27,3,&sid);
 if(!r)r=rd(27,7,&d1);
 if(!r)r=rd(27,8,&d2);
 sem_post(vtu_sem);
 if(r)return luaL_error(L,"VTU read failed (%d)",r);
 lua_createtable(L,0,6);field(L,"vid",vid&4095);field(L,"valid",!!(vid&4096));
 field(L,"fid",fid&4095);field(L,"sid",sid&63);field(L,"data1",d1);field(L,"data2",d2);
 field(L,"vid_word",vid);field(L,"fid_word",fid);field(L,"sid_word",sid);
 return 1;
}
static int vtu_next(lua_State *L){return next(L,0);}
static int stu_next(lua_State *L){return next(L,1);}
static int load(lua_State *L,int stu){
 int key=num(L,1,stu?63:4094),valid=num(L,2,1),d1=num(L,3,65535),d2=num(L,4,stu?63:65535);
 int fid=stu?0:num(L,5,4095),sid=stu?key:num(L,6,63),r;
 int fid_word=fid,sid_word=sid;
 if(!stu && lua_gettop(L)>6) {
  fid_word=num(L,7,65535);sid_word=num(L,8,65535);
  if((fid_word&4095)!=fid || (sid_word&63)!=sid)
   return luaL_error(L,"raw VTU controls disagree with FID/SID");
 }
 if(!stu && key==0)return luaL_error(L,"VID 0 is reserved");
 if(lock())return luaL_error(L,"VTU semaphore timeout");
 r=wait_vtu();
 if(!r)r=wr(27,6,(stu?0:key)|(valid?4096:0));
 if(!r)r=wr(27,7,d1);
 if(!r)r=wr(27,8,d2);
 if(!r&&!stu)r=wr(27,2,fid_word);
 if(!r)r=wr(27,3,sid_word);
 if(!r)r=wr(27,5,stu?0xd000:0xb000);
 if(!r)r=wait_vtu();
 sem_post(vtu_sem);
 if(r)return luaL_error(L,"VTU write failed (%d)",r);
 lua_pushinteger(L,1);return 1;
}
static int vtu_load(lua_State *L){return load(L,0);}
static int stu_load(lua_State *L){return load(L,1);}
static int wait_atu(void) {
 for(int i=0;i<1000;i++){u16 n;if(rd(27,11,&n))return -1;if(!(n&0x8000))return 0;usleep(1000);}
 return -2;
}
/* ATU get-next is scoped to one FID and uses the SDK's ATU semaphore.
 * A key of ff:ff:ff:ff:ff:ff starts enumeration; state 0 ends it. */
static int atu_next(lua_State *L) {
 int fid=num(L,1,4095);u16 mac[3],data=0;int r;
 for(int i=0;i<3;i++)mac[i]=num(L,i+2,65535);
 if(sem_lock(atu_sem))return luaL_error(L,"ATU semaphore timeout");
 r=wait_atu();
 if(!r)r=wr(27,1,fid);
 for(int i=0;!r&&i<3;i++)r=wr(27,13+i,mac[i]);
 if(!r)r=wr(27,11,0xc000);
 if(!r)r=wait_atu();
 if(!r)r=rd(27,12,&data);
 for(int i=0;!r&&i<3;i++)r=rd(27,13+i,&mac[i]);
 sem_post(atu_sem);
 if(r)return luaL_error(L,"ATU read failed (%d)",r);
 lua_createtable(L,0,7);field(L,"fid",fid);field(L,"state",data&15);
 field(L,"ports",(data>>4)&2047);field(L,"trunk",!!(data&0x8000));
 field(L,"mac01",mac[0]);field(L,"mac23",mac[1]);field(L,"mac45",mac[2]);
 return 1;
}
/* No global flush; only dynamic entries in the explicitly selected FID. */
static int atu_flush_dynamic(lua_State *L) {
 int fid=num(L,1,4094),r;
 if(!fid)return luaL_error(L,"FID 0 is outside the managed VLAN range");
 if(sem_lock(atu_sem))return luaL_error(L,"ATU semaphore timeout");
 r=wait_atu();if(!r)r=wr(27,1,fid);
 if(!r)r=wr(27,12,0); /* Flush, not move: port vector is zero. */
 if(!r)r=wr(27,11,0xe000);
 if(!r)r=wait_atu();sem_post(atu_sem);
 if(r)return luaL_error(L,"ATU scoped flush failed (%d)",r);
 lua_pushinteger(L,1);return 1;
}
/* Fast age of one ASIC port (as Linux mv88e6xxx_port_fast_age): move non-static entries of the port
 * to the null port; static entries and other ports are untouched. */
static int atu_flush_port(lua_State *L) {
 int port=num(L,1,10),fid=num(L,2,4094),r;
 if(port<1)return luaL_error(L,"port must be 1..10 (CPU port 0 holds pinned entries)");
 if(sem_lock(atu_sem))return luaL_error(L,"ATU semaphore timeout");
 r=wait_atu();if(!r)r=wr(27,1,fid);
 if(!r)r=wr(27,12,(u16)(0xf|((port|(0x1f<<5))<<4)));
 if(!r)r=wr(27,11,fid?0xe000:0xa000);
 if(!r)r=wait_atu();sem_post(atu_sem);
 if(r)return luaL_error(L,"ATU port flush failed (%d)",r);
 lua_pushinteger(L,1);return 1;
}
/* Port MIB counter read (UMSD Amethyst_statsReadCounter): Global1 0x1D op 4,
 * port field (hwport+1)<<5, bank 1 counters set bit 10, result in 0x1E:0x1F.
 * Serialized with the SDK stats semaphore; refuses if it is unavailable. */
static int wait_stats(void) {
 for(int i=0;i<1000;i++){u16 n;if(rd(27,0x1d,&n))return -1;if(!(n&0x8000))return 0;usleep(100);}
 return -2;
}
static int stats_read(lua_State *L) {
 int port=num(L,1,10),counter=num(L,2,63);u16 hi=0,lo=0;int r;
 if(port<1)return luaL_error(L,"stats port must be 1..10");
 if(!stats_sem)return luaL_error(L,"SDK stats semaphore unavailable");
 if(sem_lock(stats_sem))return luaL_error(L,"stats semaphore timeout");
 r=wait_stats();
 if(!r)r=wr(27,0x1d,(u16)(0x8000|(4<<12)|((port+1)<<5)|(counter&0x1f)|((counter&0x20)?0x400:0)));
 if(!r)r=wait_stats();
 if(!r)r=rd(27,0x1e,&hi);
 if(!r)r=rd(27,0x1f,&lo);
 sem_post(stats_sem);
 if(r)return luaL_error(L,"stats read failed (%d)",r);
 lua_pushinteger(L,((long long)hi<<16)|lo);return 1;
}
/* ATU load/purge of one entry: state 0 purges, 0xE static unicast, 0x7 MC_STATIC (multicast only;
 * 0xE on a multicast MAC would be a management entry and is refused), 1..7 dynamic unicast. */
static int atu_load(lua_State *L) {
 int fid=num(L,1,4095);u16 mac[3];int r;
 for(int i=0;i<3;i++)mac[i]=num(L,i+2,65535);
 int vec=num(L,5,2047),state=num(L,6,15);
 if(fid<1||fid>4094)return luaL_error(L,"FID must be 1..4094");
 if(mac[0]&0x0100){
  if(state!=0&&state!=0x7)return luaL_error(L,"multicast MAC: only purge (0) or MC_STATIC (7) is allowed");
 }else if(state!=0&&state!=0xe&&(state<1||state>7))return luaL_error(L,"unicast MAC: only purge (0), dynamic (1..7) or static unicast (14) is allowed");
 if(sem_lock(atu_sem))return luaL_error(L,"ATU semaphore timeout");
 r=wait_atu();
 if(!r)r=wr(27,12,(u16)((vec<<4)|state));
 for(int i=0;!r&&i<3;i++)r=wr(27,13+i,mac[i]);
 if(!r)r=wr(27,1,fid);
 if(!r)r=wr(27,11,0xb000);
 if(!r)r=wait_atu();
 sem_post(atu_sem);
 if(r)return luaL_error(L,"ATU load failed (%d)",r);
 lua_pushinteger(L,1);return 1;
}
/* ATU age time: Global1 0x0A bits 11:4, units of 3.75 s (0 disables aging). */
static int atu_age(lua_State *L) {
 u16 v;
 if(sem_lock(atu_sem))return luaL_error(L,"ATU semaphore timeout");
 int r=rd(27,10,&v);
 if(!r && lua_gettop(L)>=1) {
  int units=num(L,1,255);
  r=wr(27,10,(u16)((v&~0x0ff0)|(units<<4)));
  if(!r)r=rd(27,10,&v);
  if(!r && ((v>>4)&0xff)!=units)r=-3;
 }
 sem_post(atu_sem);
 if(r)return luaL_error(L,"ATU age access failed (%d)",r);
 lua_pushinteger(L,(v>>4)&0xff);return 1;
}
/* Ingress rate limiting (PIRL), UMSD Amethyst_pirlOperationPerform:
 * Global2 (dev 28) 0x09 command: busy bit15, op bits14:13 (0 read, 2 init
 * resource, 3 write), port bits12:8, resource bits7:5, register bits3:0;
 * 0x0A data. Ports 1..10, resources 0..7, resource registers 0..8.
 * Serialized with the SDK PIRL semaphore; writes are read back. */
static int wait_pirl(void) {
 for(int i=0;i<1000;i++){u16 n;if(rd(28,9,&n))return -1;if(!(n&0x8000))return 0;usleep(100);}
 return -2;
}
static int pirl_args(lua_State *L,int *port,int *res,int *reg,int need_reg){
 *port=num(L,1,10);*res=num(L,2,7);*reg=need_reg?num(L,3,8):0;
 if(*port<1)return luaL_error(L,"PIRL port must be 1..10");
 if(!pirl_sem)return luaL_error(L,"SDK PIRL semaphore unavailable");
 return 0;
}
static int pirl_rd(int port,int res,int reg,u16 *v){
 int r=wait_pirl();
 if(!r)r=wr(28,9,(u16)(0x8000|(0<<13)|(port<<8)|(res<<5)|reg));
 if(!r)r=wait_pirl();
 if(!r)r=rd(28,10,v);
 return r;
}
static int pirl_read(lua_State *L){
 int port,res,reg;u16 v=0;pirl_args(L,&port,&res,&reg,1);
 if(sem_lock(pirl_sem))return luaL_error(L,"PIRL semaphore timeout");
 int r=pirl_rd(port,res,reg,&v);
 sem_post(pirl_sem);
 if(r)return luaL_error(L,"PIRL read failed (%d)",r);
 lua_pushinteger(L,v);return 1;
}
static int pirl_write(lua_State *L){
 int port,res,reg;pirl_args(L,&port,&res,&reg,1);
 int value=num(L,4,65535);u16 back=0;
 if(sem_lock(pirl_sem))return luaL_error(L,"PIRL semaphore timeout");
 int r=wait_pirl();
 if(!r)r=wr(28,10,(u16)value);
 if(!r)r=wr(28,9,(u16)(0x8000|(3<<13)|(port<<8)|(res<<5)|reg));
 if(!r)r=wait_pirl();
 if(!r)r=pirl_rd(port,res,reg,&back);
 sem_post(pirl_sem);
 if(r)return luaL_error(L,"PIRL write failed (%d)",r);
 if(back!=value)return luaL_error(L,"PIRL readback mismatch (%d != %d)",back,value);
 lua_pushinteger(L,back);return 1;
}
static int pirl_init(lua_State *L){
 int port,res,reg;pirl_args(L,&port,&res,&reg,0);
 if(sem_lock(pirl_sem))return luaL_error(L,"PIRL semaphore timeout");
 int r=wait_pirl();
 if(!r)r=wr(28,9,(u16)(0x8000|(2<<13)|(port<<8)|(res<<5)));
 if(!r)r=wait_pirl();
 sem_post(pirl_sem);
 if(r)return luaL_error(L,"PIRL init failed (%d)",r);
 lua_pushinteger(L,1);return 1;
}
/* 6393X-family port policy management control (port reg 0x0E, indirect):
 * pointer bits 13:8, data bits 7:0, bit15 = update. Linux mv88e6393x_port_policy
 * read/write. Allowed pointers: 0x30 ingress monitor destination; 0x20/0x21/
 * 0x24/0x25 reserved-multicast-to-CPU bitmaps (01:80:C2:00:00:0x / 2x). */
static int policy_ptr_ok(int ptr){return ptr==0x30||ptr==0x20||ptr==0x21||ptr==0x24||ptr==0x25;}
static int policy_read(lua_State *L){
 int port=num(L,1,10),ptr=num(L,2,63);u16 v;
 if(!policy_ptr_ok(ptr))return luaL_error(L,"policy pointer not allowed");
 if(wr(port,0x0e,(u16)(ptr<<8))||rd(port,0x0e,&v))return luaL_error(L,"policy read failed");
 lua_pushinteger(L,v&0xff);return 1;
}
static int policy_write(lua_State *L){
 int port=num(L,1,10),ptr=num(L,2,63),data=num(L,3,255);u16 v;
 if(!policy_ptr_ok(ptr))return luaL_error(L,"policy pointer not allowed");
 if(wr(port,0x0e,(u16)(0x8000|(ptr<<8)|data)))return luaL_error(L,"policy write failed");
 if(wr(port,0x0e,(u16)(ptr<<8))||rd(port,0x0e,&v))return luaL_error(L,"policy readback failed");
 if((v&0xff)!=data)return luaL_error(L,"policy readback mismatch");
 lua_pushinteger(L,v&0xff);return 1;
}
/* Global2 0x05: egress monitor destination port in bits 4:0 (6393X family).
 * Other bits are preserved (measured value 0x041F: bit 10 set, dest 0x1F none). */
static int egress_monitor(lua_State *L){
 u16 v;
 if(rd(28,5,&v))return luaL_error(L,"egress monitor read failed");
 if(lua_gettop(L)>=1){int port=num(L,1,31);u16 n=(u16)((v&~0x1f)|port);
  if(wr(28,5,n)||rd(28,5,&v)||v!=n)return luaL_error(L,"egress monitor readback mismatch");}
 lua_pushinteger(L,v&0x1f);return 1;
}
/* SERDES ports 9/10, where a board puts SFP cages on the chip (maintenance path; the service is sfp.c in agent.so). Lanes 0/9/10, C45 dev 4 through the
 * Global2 SMI PHY command with libsbsp's PHY + bus semaphores. Reads: lanes 0/9/10.
 * Writes: lanes 9/10 BMCR (0x2000) only; port reg 0 C_MODE of 9/10 only (9/10/11). */
static int lane_ok(int lane,int write){return lane==9||lane==10||(!write&&lane==0);}
static int serdes_read(lua_State *L){
 int lane=num(L,1,10),reg=num(L,2,65535);u16 v;
 if(!lane_ok(lane,0))return luaL_error(L,"SERDES lane must be 0, 9 or 10");
 if(xgs_mdio_read_switch_dev(mdio,2,(unsigned char)lane,4,(u16)reg,&v))return luaL_error(L,"SERDES read failed");
 lua_pushinteger(L,v);return 1;
}
static int serdes_write(lua_State *L){
 int lane=num(L,1,10),reg=num(L,2,65535),value=num(L,3,65535);u16 v;
 if(!lane_ok(lane,1)||reg!=0x2000)return luaL_error(L,"only BMCR (0x2000) of SFP lanes 9/10 is writable");
 if(xgs_mdio_write_switch_dev(mdio,2,(unsigned char)lane,4,0x2000,(u16)value))return luaL_error(L,"SERDES write failed");
 if(xgs_mdio_read_switch_dev(mdio,2,(unsigned char)lane,4,0x2000,&v))return luaL_error(L,"SERDES readback failed");
 lua_pushinteger(L,v);return 1;   /* reset/restart bits self-clear: caller compares what matters */
}
static int cmode_set(lua_State *L){
 int port=num(L,1,10),cm=num(L,2,15);u16 v;
 if(port!=9&&port!=10)return luaL_error(L,"C_MODE is changed on SFP ports 9/10 only");
 if(cm!=9&&cm!=10&&cm!=11)return luaL_error(L,"C_MODE must be 9 (1000BASE-X), 10 (SGMII) or 11 (2500BASE-X)");
 if(rd(port,0,&v))return luaL_error(L,"port status read failed");
 if((v&15)!=cm&&wr(port,0,(u16)((v&~15)|cm)))return luaL_error(L,"port status write failed");
 if(rd(port,0,&v))return luaL_error(L,"port status readback failed");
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
int luaopen_asic(lua_State *L){
 xgs_block_term_signals();
 if(!mdio)mdio=xgs_mdio_open(0);
 if(!mdio)return luaL_error(L,"MDIO open failed");
 if(!vtu_sem)vtu_sem=sem_open("/mvmdio-uio-vtu",0);
 if(vtu_sem==(void *)-1){vtu_sem=0;return luaL_error(L,"SDK VTU semaphore unavailable");}
 if(!atu_sem)atu_sem=sem_open("/mvmdio-uio-atu",0);
 if(atu_sem==(void *)-1){atu_sem=0;return luaL_error(L,"SDK ATU semaphore unavailable");}
 /* Optional: only stats_read needs it, and refuses when absent. */
 if(!stats_sem)stats_sem=sem_open("/mvmdio-uio-stats",0);
 if(stats_sem==(void *)-1)stats_sem=0;
 /* Optional: only the PIRL functions need it, and refuse when absent. */
 if(!pirl_sem)pirl_sem=sem_open("/mvmdio-uio-pirl",0);
 if(pirl_sem==(void *)-1)pirl_sem=0;
 lua_createtable(L,0,21);
 #define METHOD(n,f) lua_pushcclosure(L,f,0);lua_setfield(L,-2,n)
 METHOD("read",reg_read);METHOD("write",reg_write);METHOD("vtu_next",vtu_next);
 METHOD("vtu_load",vtu_load);METHOD("stu_next",stu_next);METHOD("stu_load",stu_load);
 METHOD("atu_next",atu_next);METHOD("atu_flush_dynamic",atu_flush_dynamic);METHOD("atu_flush_port",atu_flush_port);
 METHOD("stats_read",stats_read);METHOD("atu_load",atu_load);METHOD("atu_age",atu_age);
 METHOD("pirl_read",pirl_read);METHOD("pirl_write",pirl_write);METHOD("pirl_init",pirl_init);
 METHOD("policy_read",policy_read);METHOD("policy_write",policy_write);METHOD("egress_monitor",egress_monitor);
 METHOD("serdes_read",serdes_read);METHOD("serdes_write",serdes_write);METHOD("cmode_set",cmode_set);
 return 1;
}
