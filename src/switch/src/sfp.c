/* SFP compatibility service inside agent.so: polls the board's cages every 200 ms, reads module
 * EEPROM and DDM, optionally holds TX_DISABLE low for PON ONU sticks, and on cages behind the
 * 88E6193X adapts the SERDES mode and in-band AN. Cages, I2C buses and pins come from the vendor
 * platform table; the only chip writes are C_MODE and SERDES BMCR of those cages' ports, the only
 * module writes are A0 bytes 0-95 and the A2 password entry on an explicit "sfp write". */
typedef unsigned long size_t;
extern int snprintf(char *,size_t,const char *,...);
extern int open(const char *,int,...);
extern int close(int);
extern long read(int,void *,size_t);
extern int ioctl(int,unsigned long,...);
extern int flock(int,int);
extern int usleep(unsigned int);
struct timespec { long tv_sec,tv_nsec; };
extern int clock_gettime(int,struct timespec *);
typedef unsigned long pthread_t;
typedef struct { unsigned long bits[16]; } cpu_set_t;
typedef struct { unsigned long bits[16]; } sigset_t;
extern int pthread_create(pthread_t *,const void *,void *(*)(void *),void *);
extern int pthread_detach(pthread_t);
extern pthread_t pthread_self(void);
extern int pthread_setaffinity_np(pthread_t,unsigned long,const cpu_set_t *);
extern int pthread_setname_np(pthread_t,const char *);
extern int pthread_sigmask(int,const sigset_t *,sigset_t *);
extern int sigfillset(sigset_t *);
#ifdef XGS_SFP_LAZY
/* agent.so must not pull vendor libraries into USFP at start-up: bind them on first use. */
#include "sfp_dl.h"
#else
extern void *xgs_mdio_open(unsigned int);
extern int xgs_mdio_read_switch(void *,unsigned char,unsigned char,unsigned char,unsigned short *);
extern int xgs_mdio_write_switch(void *,unsigned char,unsigned char,unsigned char,unsigned short);
extern int xgs_mdio_read_switch_dev(void *,unsigned char,unsigned char,unsigned char,unsigned short,unsigned short *);
extern int xgs_mdio_write_switch_dev(void *,unsigned char,unsigned char,unsigned char,unsigned short,unsigned short);
extern int xgs_mdio_read45(void *,unsigned char,unsigned char,unsigned short,unsigned short *);
extern int xgs_mdio_write45(void *,unsigned char,unsigned char,unsigned short,unsigned short);
extern void *xgs_plt_open(int);
extern const char *xgs_plt_get(void *,const char *);
extern void xgs_plt_close(void *);
extern void *gpiod_chip_open_by_number(unsigned int);
extern void *gpiod_chip_get_line(void *,unsigned int);
extern int gpiod_line_request_output(void *,const char *,int);
extern void gpiod_line_release(void *);
extern void gpiod_chip_close(void *);
#endif
#include "sfp_core.h"
#define XGS_EXPORT __attribute__((visibility("default")))

int hw_port_rd(int sw,int reg,u16 *v);
int hw_port_wr(int sw,int reg,u16 v);
int hw_serdes_rd(int lane,int reg,u16 *v);
int hw_serdes_wr(int lane,int reg,u16 v);
int hw_present(int phy,int bus,int addr);        /* 1 present, 0 absent, -1 unknown */
int hw_eeprom(int bus,int addr,int off,int len,u8 *buf,int block);  /* 0 ok */
int hw_eeprom_wr(int bus,int addr,int off,u8 v);  /* one byte, returns after the write cycle; 0 ok */
int hw_phy_rd(int bus,int reg,u16 *v);           /* copper SFP PHY at 0x56 */
int hw_gpio_hold(int idx,int chip,int line,int value,int hold);   /* 0 ok */
long hw_now_ms(void);
int hw_plt_open(void);                           /* vendor platform table, 0 ok */
const char *hw_plt_get(const char *key);         /* NULL when the key is absent */
void hw_plt_close(void);
int hw_na_find(int hint);                        /* pid running NA_EXE (hint first), 0 when none */
long hw_na_text(int pid);                        /* start of its r-xp mapping at file offset 0, -1 unknown */
int hw_na_mem(int pid,unsigned long va,u8 *b,int wr);   /* 4 bytes through /proc/<pid>/mem, 0 ok */
void hw_log(int warn,const char *msg);
int hw_led_set(int chip,int a,int b,int value);   /* speed lamp lines: bit 0 -> a, bit 1 -> b, as xgs_spled_speed_set; 0 ok */
int hw_led_vendor(const char *fmt,int phy,int a,int b);   /* one command to xgs-sff-event ("ledset %d %d %d"), 0 ok */
int hw_sff_pid(int hint);                        /* pid of xgs-sff-event (hint first), 0 when not running */
int hw_netdev(const char *mac,char *ndev,int *speed);   /* link speed of the NPU netdev with this MAC, 0 without carrier (ndev caches its name) */
int hw_aq_rd(int bus,int addr,int mmd,int reg,u16 *v);   /* Clause 45 PHY on an NPU MDIO bus, 0 ok */
int hw_aq_wr(int bus,int addr,int mmd,int reg,u16 v);
int hw_mac_link(const char *mac,char *ndev);     /* MAC of the NPU netdev with this address: 1 link, 0 none, -1 port not running */
int hw_mac_mode(const char *ndev,int sgmii);     /* 2500base-x or SGMII in-band: 1 switched, 0 already so, <0 failed */
int hw_mac_sgmii(const char *ndev);              /* MAC mode, read only: 1 SGMII, 0 1000base-x/2500base-x, -1 port not running */
int hw_cage_pause(const char *mac,char *ndev);   /* NPU cage port with link answers received pause frames: 1 written, 0 nothing to do, <0 not now */

#define SERDES_BMCR 0x2000
#define SERDES_BMSR 0x2001
#define SERDES_LPA  0x2005
#define SERDES_PHYS 0xa003
#define PHYS_SYNC   0x0020   /* receiver in sync: the partner is sending code groups */
#define BMCR_ANRESTART 0x0200
#define BMCR_PDOWN     0x0800
#define BMCR_ANENABLE  0x1000

#define MAX_CAGES 4
struct port {
 char name[8]; int sw, phy, bus, ee0, ee2, gchip, gline, ginv, sfpp;   /* sw: 88E6193X port, -1 on the NPU */
 int cfg_if, cfg_an, cfg_tx;
 int present, eeprom_ok, eeprom_byte, tries; long t_present, t_ddm, t_eeprom, t_retry, t_stat, t_a0;
 u8 a0[256], a2[256], a0_seen[96]; int a0_changed; struct sfp_info info; unsigned gen;
 struct sm sm; int cand_ok;
 int ap_cmode, ap_an, base_cmode, base_an, have_base, restored;
 int hold, hold_err;
 u16 reg0, reg1, bmcr, bmsr, lpa, phys; int link, an_done, signal, err, drift;
 char good_sn[17], an_seen_sn[17]; int good_idx; u8 good_cmode, good_an, an_seen_if;   /* an_seen_if: SUP_* linked with AN on */
 int led, lchip, la, lb; long ident; char mac[18], ndev[16];   /* NPU cage speed lamp: pin.speed lines, MAC of its NPU netdev */
};
static struct port ports[MAX_CAGES];
static int ncages;
static volatile char lk;
static void lock(void){while(__atomic_test_and_set(&lk,__ATOMIC_ACQUIRE))usleep(500);}  /* tick may hold it through an EEPROM read */
static void unlock(void){__atomic_clear(&lk,__ATOMIC_RELEASE);}
static int started, board_done, stopping;

/* NetAgent takes only 25000/10000/1000 on SFP SoC ports and answers 2500 with -EINVAL before USFP
 * sees it. On boards with NPU cages the 25000 entry of both tables becomes 2500 in the running
 * process (no SFP28 cage exists). Nothing is written unless both sites hold the original or the
 * fixed instruction. */
#define NA_EXE "/usr/marvell/NetAgent"
#define NA_TEXT_MIN 0xdbd8UL
static const struct { unsigned long off; u8 old[4], fix[4]; } na_sites[2]={
 {0xd990,{0x01,0x35,0x8c,0x52},{0x81,0x38,0x81,0x52}},   /* mov w1,#25000 -> #2500 */
 {0xdbd4,{0x00,0x35,0x8c,0x52},{0x80,0x38,0x81,0x52}},   /* mov w0,#25000 -> #2500 */
};
static struct { int pid, applied; const char *why; long t; } na;
/* NPU cages: the right (speed) lamp follows the port's own NPU link: 10G amber, 2.5G amber blinking
 * (SFP_BLINK_MS on, as long off), 1G green, dark otherwise. Values as xgs-sff-event uses them: 3 off,
 * 1 the 1G colour, 2 the 10G colour; bit 0 to the first pin.speed line, bit 1 to the second; 0 is
 * dark on the 138 and never written. xgs-sff-event keeps the left lamp; "ledset <phy> <left> 1" makes
 * it leave the right one alone until it receives 3, so it is sent when xgs-sff-event is found and
 * after it restarts. Lines are held only for the write, written every 500 ms. Identify: one
 * "ledset <phy> 1 2" or "ledset <phy> 0 0" per slot. */
#define SFP_BLINK_MS 1000
#define LAMP_SLOT_MS 500
#define LAMP_DARK 3
#define LAMP_GREEN 1
#define LAMP_AMBER 2
static long led_slot=-1;
static int sff_pid, night;
static int lamp_of(struct port *p,long now){
 if(night)return LAMP_DARK;
 int sp;
 if(hw_netdev(p->mac,p->ndev,&sp))sp=0;
 return sp>=10000?LAMP_AMBER:sp==2500?(now/SFP_BLINK_MS%2?LAMP_DARK:LAMP_AMBER):sp==1000?LAMP_GREEN:LAMP_DARK;
}
static void lamp_takeover(void){
 for(int i=0;i<ncages;i++)if(ports[i].led)hw_led_vendor("ledset %d %d %d",ports[i].phy,night?0:3,1);
}
static void led_tick(long now){
 long slot=now/LAMP_SLOT_MS;
 if(slot==led_slot)return;
 led_slot=slot;
 if(slot%4==0){
  int pid=hw_sff_pid(sff_pid);
  if(pid&&pid!=sff_pid)lamp_takeover();   /* found, or restarted and forgot the lamps it was told to leave */
  sff_pid=pid;
 }
 for(int i=0;i<ncages;i++){
  struct port *p=&ports[i];
  if(!p->led)continue;
  if(p->ident&&now>=p->ident){p->ident=0;hw_led_vendor("ledset %d %d %d",p->phy,night?0:3,1);}
  if(p->ident){int on=slot%2==0;hw_led_vendor("ledset %d %d %d",p->phy,on,on?2:0);continue;}
  hw_led_set(p->lchip,p->la,p->lb,lamp_of(p,now));
 }
}
static int lamp_night(int on){
 night=on;
 for(int i=0;i<ncages;i++)if(ports[i].led&&!ports[i].ident&&hw_led_vendor("ledset %d %d %d",ports[i].phy,on?0:3,1))return -1;
 return 0;
}
/* identify for secs (0 = stop); led_tick blinks both lamps from the next tick */
static int lamp_identify(struct port *p,int secs){
 if(!p->led)return -1;
 if(secs){p->ident=hw_now_ms()+secs*1000L;led_slot=-1;return 0;}
 if(!p->ident)return 0;
 p->ident=0;
 return hw_led_vendor("ledset %d %d %d",p->phy,night?0:3,1);
}
static void lamp_release(void){
 for(int i=0;i<ncages;i++){
  struct port *p=&ports[i];
  if(!p->led)continue;
  hw_led_set(p->lchip,p->la,p->lb,LAMP_DARK);
  hw_led_vendor("ledset %d %d %d",p->phy,3,3);
  p->ident=0;
 }
 sff_pid=0;
}
static int eq4(const u8 *a,const u8 *b){return a[0]==b[0]&&a[1]==b[1]&&a[2]==b[2]&&a[3]==b[3];}
static void na_fail(const char *why){
 if(na.why!=why){char m[96];snprintf(m,sizeof(m),"NetAgent 2500 fix not applied: %s",why);hw_log(1,m);}
 na.applied=0;na.why=why;
}
static void na_tick(long now){
 if(now<na.t)return;
 na.t=now+2000;
 int pid=hw_na_find(na.pid);
 if(!pid){na.pid=0;na_fail("netagent-not-running");return;}
 if(pid!=na.pid){na.pid=pid;na.applied=0;}
 long base=hw_na_text(pid);
 if(base<0){na_fail("maps");return;}
 u8 b[4];int need=0;
 for(int i=0;i<2;i++){
  if(hw_na_mem(pid,(unsigned long)base+na_sites[i].off,b,0)){na_fail("mem-read");return;}
  if(eq4(b,na_sites[i].old))need|=1<<i;
  else if(!eq4(b,na_sites[i].fix)){na_fail("unexpected-bytes");return;}
 }
 for(int i=0;i<2;i++)
  if((need>>i&1)&&hw_na_mem(pid,(unsigned long)base+na_sites[i].off,(u8 *)na_sites[i].fix,1)){na_fail("mem-write");return;}
 for(int i=0;i<2&&need;i++)
  if(hw_na_mem(pid,(unsigned long)base+na_sites[i].off,b,0)||!eq4(b,na_sites[i].fix)){na_fail("readback");return;}
 if(need){char m[64];snprintf(m,sizeof(m),"NetAgent %d: 2500 enabled on SFP ports",pid);hw_log(0,m);}
 na.applied=1;na.why="applied";
}

/* switch port of a cage behind the 88E6193X: the chip has SERDES on ports 9 and 10 only */
static int is_sfp_port(int sw){
 for(int i=0;i<ncages;i++)if(ports[i].sw==sw)return sw==9||sw==10;
 return 0;
}
/* Write guard: only C_MODE on port reg 0 and BMCR on the two SFP lanes. */
static int port_cmode_wr(struct port *p,int cmode){
 u16 v;if(!is_sfp_port(p->sw)||hw_port_rd(p->sw,0,&v))return -1;
 if((v&0xf)==cmode)return 0;
 if(hw_port_wr(p->sw,0,(u16)((v&~0xf)|cmode)))return -1;
 if(hw_port_rd(p->sw,0,&v)||(v&0xf)!=cmode)return -2;
 return 1;
}
static int bmcr_wr(struct port *p,u16 v){
 if(!is_sfp_port(p->sw))return -1;
 return hw_serdes_wr(p->sw,SERDES_BMCR,v);
}
/* Program (C_MODE, AN). C_MODE changes go SERDES power-down -> C_MODE -> power-up,
 * as Linux mv88e6xxx does around a cmode change. */
static int program(struct port *p,int cmode,int an,int restart){
 u16 b;int r=0;
 if(hw_port_rd(p->sw,0,&p->reg0))return -1;
 if((p->reg0&0xf)!=cmode){
  if(hw_serdes_rd(p->sw,SERDES_BMCR,&b)||bmcr_wr(p,(u16)(b|BMCR_PDOWN)))return -1;
  r=port_cmode_wr(p,cmode);if(r<0)return r;
  if(hw_serdes_rd(p->sw,SERDES_BMCR,&b)||bmcr_wr(p,(u16)(b&~BMCR_PDOWN)))return -1;
  restart=1;
 }
 if(hw_serdes_rd(p->sw,SERDES_BMCR,&b))return -1;
 u16 want=an?(u16)(b|BMCR_ANENABLE):(u16)(b&~BMCR_ANENABLE);
 if(want!=b||(an&&restart)){if(bmcr_wr(p,(u16)(want|(an?BMCR_ANRESTART:0))))return -1;}
 p->ap_cmode=cmode;p->ap_an=an;p->restored=0;
 return 0;
}
static void restore(struct port *p){
 if(!p->have_base||p->restored)return;
 if(!program(p,p->base_cmode,p->base_an,0))p->restored=1;
 p->ap_cmode=-1;
}
static void set_hold(struct port *p,int want){
 if(want==p->hold)return;
 int phys=0^p->ginv;              /* logical TX_DISABLE=0 (laser on) */
 int rc=hw_gpio_hold(p-ports,p->gchip,p->gline,phys,want);
 if(rc){p->hold_err++;if(want)return;}
 p->hold=want;
}
static void read_status(struct port *p){
 u16 b1=0;
 p->err=hw_port_rd(p->sw,0,&p->reg0)|hw_port_rd(p->sw,1,&p->reg1)|
  hw_serdes_rd(p->sw,SERDES_BMCR,&p->bmcr)|hw_serdes_rd(p->sw,SERDES_BMSR,&b1)|
  hw_serdes_rd(p->sw,SERDES_BMSR,&p->bmsr)|hw_serdes_rd(p->sw,SERDES_LPA,&p->lpa)|
  hw_serdes_rd(p->sw,SERDES_PHYS,&p->phys);
 p->link=!p->err&&(p->reg0&0x0800)!=0;     /* port status LINK: what NetAgent reports to x86 */
 p->an_done=(p->bmsr&0x20)!=0;
 p->signal=!p->err&&(p->phys&PHYS_SYNC)!=0;
}
static void compute_cand(struct port *p){
 if(p->sw<0)return;
 struct cand cur={(u8)p->ap_cmode,(u8)p->ap_an};int keep=p->link&&p->ap_cmode>=0;
 int an_seen=p->info.sn[0]&&sfp_eq(p->info.sn,p->an_seen_sn)?p->an_seen_if:0;
 p->sm.ncand=sfp_candidates(&p->info,p->cfg_if,p->cfg_an,an_seen,p->sm.cand);
 p->sm.idx=0;p->cand_ok=1;
 /* a working link is never disturbed by a late EEPROM read: keep the applied pair if allowed */
 if(keep)for(int i=0;i<p->sm.ncand;i++)if(p->sm.cand[i].cmode==cur.cmode&&p->sm.cand[i].an==cur.an){p->sm.idx=i;return;}
 /* per-module memory: start from the candidate that linked last time */
 if(p->info.sn[0]&&sfp_eq(p->info.sn,p->good_sn))
  for(int i=0;i<p->sm.ncand;i++)if(p->sm.cand[i].cmode==p->good_cmode&&p->sm.cand[i].an==p->good_an)p->sm.idx=i;
 p->ap_cmode=-1;
}
static void read_eeprom(struct port *p){
 u8 a0[256],a2[256];int ok=!hw_eeprom(p->bus,p->ee0,0,256,a0,p->eeprom_byte?1:16);
 if(ok&&!p->eeprom_byte&&(a0[0]==0xff||sfp_sum(a0,0,62)!=a0[63])){
  /* sequential reads broken on some ONU/MCU sticks: retry byte by byte */
  u8 b0[256];if(!hw_eeprom(p->bus,p->ee0,0,256,b0,1)&&sfp_sum(b0,0,62)==b0[63]){p->eeprom_byte=1;for(int i=0;i<256;i++)a0[i]=b0[i];}
 }
 if(!ok){p->tries++;return;}
 if(a0[0]==0xff||a0[0]==0x00){if(++p->tries<20)return;}   /* MCU still booting: retry ~20 s */
 int ddm=(a0[92]&0x40)!=0,a2ok=ddm&&!hw_eeprom(p->bus,p->ee2,0,256,a2,p->eeprom_byte?1:16);
 if(!a2ok)for(int i=0;i<256;i++)a2[i]=0xff;
 int same=p->eeprom_ok;for(int i=0;i<256;i++)if(p->a0[i]!=a0[i])same=0;
 for(int i=0;i<256;i++){p->a0[i]=a0[i];p->a2[i]=a2[i];}
 p->info.phy_id=-1;p->info.phy_mode=-1;
 if((a0[6]&0x08)){        /* 1000BASE-T: try the module PHY (88E1111 et al.) */
  u16 i2,i3,m;
  if(!hw_phy_rd(p->bus,2,&i2)&&!hw_phy_rd(p->bus,3,&i3)&&i2!=0xffff){
   p->info.phy_id=(long)i2<<16|i3;
   if(PHY_88E1111(p->info.phy_id)&&!hw_phy_rd(p->bus,27,&m))p->info.phy_mode=m&0xf;
  }
 }
 sfp_parse(&p->info,p->a0,a2ok?p->a2:0,p->sfpp);
 p->eeprom_ok=1;
 if(!same){p->gen++;compute_cand(p);}
}
static int same(const u8 *a,const u8 *b,int n){for(int i=0;i<n;i++)if(a[i]!=b[i])return 0;return 1;}
/* A0 0-95 can change without a re-insert (an ONU stick's MCU rebuilding its page, a write from
 * elsewhere): re-read it every 5 s. A change counts only when two reads in a row agree, so one bad
 * read never reprograms the SERDES. */
static void watch_a0(struct port *p){
 u8 b[96];
 if(hw_eeprom(p->bus,p->ee0,0,96,b,p->eeprom_byte?1:16))return;
 if(same(b,p->a0,96)){p->a0_changed=0;return;}
 if(p->a0_changed&&same(b,p->a0_seen,96)){p->a0_changed=0;read_eeprom(p);return;}
 for(int i=0;i<96;i++)p->a0_seen[i]=b[i];
 p->a0_changed=1;
}
/* A0 bytes off..off+len-1 with CC_BASE/CC_EXT recomputed. Starts from the module, not the cache: an
 * ONU stick may have changed its emulated page since the last read. pw (4 bytes or NULL) goes to the
 * SFF-8472 password entry A2 123-126 first; it stays entered until the module is power-cycled. A write
 * the module drops (write protect, wrong password) is undone byte by byte. Bytes written, or -2
 * unreadable, -3 not retained (module as before), -6 failed and the module differs from before. */
static int write_a0(struct port *p,int off,int len,const u8 *d,const u8 *pw){
 int blk=p->eeprom_byte?1:16,w=0,bad=0;u8 cur[96],want[96],back[96];
 if(hw_eeprom(p->bus,p->ee0,0,96,cur,blk))return -2;
 for(int i=0;pw&&i<4;i++)if(hw_eeprom_wr(p->bus,p->ee2,123+i,pw[i]))return -3;
 for(int i=0;i<96;i++)want[i]=i>=off&&i<off+len?d[i-off]:cur[i];
 want[63]=(u8)sfp_sum(want,0,62);want[95]=(u8)sfp_sum(want,64,94);
 for(int i=0;i<96&&!bad;i++)if(want[i]!=cur[i]){if(hw_eeprom_wr(p->bus,p->ee0,i,want[i]))bad=1;else w++;}
 if(!bad)bad=hw_eeprom(p->bus,p->ee0,0,96,back,blk)||!same(back,want,96);
 if(bad){
  for(int i=0;i<96;i++)if(want[i]!=cur[i])hw_eeprom_wr(p->bus,p->ee0,i,cur[i]);
  w=!hw_eeprom(p->bus,p->ee0,0,96,back,blk)&&same(back,cur,96)?-3:-6;
 }
 p->tries=0;read_eeprom(p);   /* the cache and gen follow the module before the answer; gen moves only on a change */
 return w;
}
static int hexbytes(const char *s,u8 *d,int n){
 for(int i=0;i<2*n;i++){int c=s[i],v=c>='0'&&c<='9'?c-'0':c>='a'&&c<='f'?c-'a'+10:-1;if(v<0)return -1;
  d[i/2]=(u8)(i&1?d[i/2]|v:v<<4);}
 return s[2*n]?-1:0;
}
/* decimal u32 (typed %u) -> 4 bytes, most significant first as entered at A2 123 */
static int u32be(const char *s,u8 *b){
 unsigned long v=0;if(!*s)return -1;
 for(;*s;s++){if(*s<'0'||*s>'9')return -1;v=v*10+(unsigned long)(*s-'0');if(v>0xffffffffUL)return -1;}
 for(int i=0;i<4;i++)b[i]=(u8)(v>>(24-8*i));return 0;
}
static void refresh_ddm(struct port *p){
 u8 b[16];if(hw_eeprom(p->bus,p->ee2,96,16,b,p->eeprom_byte?1:16))return;
 for(int i=0;i<16;i++)p->a2[96+i]=b[i];
 sfp_parse(&p->info,p->a0,p->a2,p->sfpp);
}
static void tick_port(struct port *p,long now){
 int pr=hw_present(p->phy,p->bus,p->ee0);
 if(pr<0)pr=p->present;
 if(pr&&!p->present){p->t_present=now;p->eeprom_ok=0;p->eeprom_byte=0;p->tries=0;p->cand_ok=0;p->t_eeprom=now+300;}
 if(!pr&&p->present){p->eeprom_ok=0;p->cand_ok=0;for(unsigned i=0;i<sizeof(p->info);i++)((u8 *)&p->info)[i]=0;p->info.kind=KIND_NONE;}
 p->present=pr;
 if(!pr){set_hold(p,p->cfg_tx==TX_NEVER);if(p->sw<0)return;
  sm_step(&p->sm,now,0,0,0);restore(p);
  if(now-p->t_stat>=2000){read_status(p);p->t_stat=now;}p->link=0;return;}
 /* not read yet, or read blank (MCU of an ONU stick still booting): keep trying, slower after 20 s */
 if((!p->eeprom_ok||!p->info.valid)&&now>=p->t_eeprom){read_eeprom(p);p->t_eeprom=now+(p->tries>20||p->eeprom_ok?10000:1000);}
 if(p->eeprom_ok&&p->info.a2_ok&&now-p->t_ddm>=5000){refresh_ddm(p);p->t_ddm=now;}
 if(p->eeprom_ok&&now-p->t_a0>=5000){watch_a0(p);p->t_a0=now;}
 set_hold(p,sfp_tx_hold(&p->info,1,p->cfg_tx));
 if(p->sw<0)return;
 if(!p->cand_ok){        /* EEPROM not readable (yet): treat as an unknown 1G module */
  struct sfp_info z;for(unsigned i=0;i<sizeof(z);i++)((u8 *)&z)[i]=0;z.kind=KIND_UNKNOWN;
  p->sm.ncand=sfp_candidates(&z,p->cfg_if,p->cfg_an,0,p->sm.cand);
 }
 read_status(p);
 if(p->err)return;
 int act=sm_step(&p->sm,now,1,p->link,p->signal);
 struct cand c=p->sm.cand[p->sm.idx<p->sm.ncand?p->sm.idx:0];
 /* someone else (NetAgent re-init, ethtool) changed the setting: put it back */
 int cur_an=(p->bmcr&BMCR_ANENABLE)!=0,cur_cm=p->reg0&0xf;
 if(!act&&p->ap_cmode>=0&&(cur_cm!=p->ap_cmode||cur_an!=p->ap_an)){p->drift++;act=1;}
 if((act||p->ap_cmode<0)&&now>=p->t_retry){
  if(program(p,c.cmode,c.an,act)){p->ap_cmode=-1;p->t_retry=now+5000;}   /* write refused: back off, no 200 ms hammering */
  read_status(p);
 }
 if(p->link&&p->sm.locked&&p->info.sn[0]){
  int i;for(i=0;i<16&&p->info.sn[i];i++)p->good_sn[i]=p->info.sn[i];p->good_sn[i]=0;
  p->good_cmode=c.cmode;p->good_an=c.an;
  u8 sup=c.cmode==CMODE_2500BASEX?SUP_2500X:c.cmode==CMODE_SGMII?SUP_SGMII:SUP_1000X;
  if(c.an&&!sfp_eq(p->info.sn,p->an_seen_sn)){
   for(i=0;i<16&&p->info.sn[i];i++)p->an_seen_sn[i]=p->info.sn[i];p->an_seen_sn[i]=0;
   p->an_seen_if=0;
  }
  if(c.an&&!(p->an_seen_if&sup)){
   p->an_seen_if|=sup;
   if(p->cand_ok)compute_cand(p);   /* drops that interface's AN-off candidate; the applied pair is kept */
  }
 }
}
static void baseline(void){
 for(int i=0;i<ncages;i++){
  struct port *p=&ports[i];u16 r,b;
  if(p->sw>=0&&!p->have_base&&!hw_port_rd(p->sw,0,&r)&&!hw_serdes_rd(p->sw,SERDES_BMCR,&b)){
   p->base_cmode=r&0xf;p->base_an=(b&BMCR_ANENABLE)!=0;p->have_base=1;p->restored=1;
  }
  p->ap_cmode=-1;p->info.kind=KIND_NONE;
 }
}
static int num(const char *s,int max){int v=0;if(!*s)return -1;for(;*s;s++){if(*s<'0'||*s>'9')return -1;v=v*10+(*s-'0');if(v>max)return -1;}return v;}
/* Leading decimal or 0x hex number of *s (advanced past it), -1 when there is none or it exceeds max. */
static int field(const char **s,int max){
 const char *p=*s;int v=0,base=10,n=0;
 if(p[0]=='0'&&p[1]=='x'){base=16;p+=2;}
 for(;;p++,n++){
  int d=*p>='0'&&*p<='9'?*p-'0':base==16&&*p>='a'&&*p<='f'?*p-'a'+10:base==16&&*p>='A'&&*p<='F'?*p-'A'+10:-1;
  if(d<0)break;v=v*base+d;if(v>max)return -1;
 }
 if(!n)return -1;*s=p;return v;
}
static const char *plt(const char *fmt,int i){char k[48];snprintf(k,sizeof(k),fmt,i);return hw_plt_get(k);}
/* "i2c1:<bus>:<addr>" of an SFF-8431/8472 key */
static int i2c_key(const char *v,int *bus,int *addr){
 if(!v||!sfp_prefix(v,"i2c1:"))return -1;v+=5;
 if((*bus=field(&v,255))<0||*v++!=':'||(*addr=field(&v,127))<0)return -1;
 return *v?-1:0;
}
/* "[-]gpio:<chip>:<line>" */
static int pin_key(const char *v,int *chip,int *line,int *inv){
 if(!v)return -1;*inv=*v=='-';if(*inv)v++;
 if(!sfp_prefix(v,"gpio:"))return -1;v+=5;
 if((*chip=field(&v,63))<0||*v++!=':'||(*line=field(&v,1023))<0)return -1;
 return *v?-1:0;
}
/* Cages from the vendor platform table. npu0.sff.event "phys:<n>:<phy>..." lists the PHYs whose
 * presence xgs-sff-event caches in /tmp/sff/<phy>. npu0.eth<phyN.eth>.port says where the cage is:
 * "1:<p>" = 88E6193X port p, "0:<n>" = an NPU port; npu0.phy<phy>.type "SFP+" is a 10G cage.
 * A table that does not fit leaves no cage. */
static int board_load(void){
 const char *v=hw_plt_get("npu0.sff.event");int n=-1,bad=0;
 if(v&&sfp_prefix(v,"phys:")){v+=5;n=field(&v,MAX_CAGES);}
 for(int i=0;i<n&&!bad;i++){
  struct port *p=&ports[i];int e,dev,at,b2,eth;const char *l;
  bad=*v++!=':'||(p->phy=field(&v,63))<0;
  if(bad)break;
  l=plt("npu0.phy%d.label",p->phy);
  int k=0;while(l&&k<7&&((l[k]>='0'&&l[k]<='9')||(l[k]>='A'&&l[k]<='Z')||(l[k]>='a'&&l[k]<='z'))){p->name[k]=l[k];k++;}
  p->name[k]=0;
  bad=!l||!k||l[k]||i2c_key(plt("npu0.phy%d.SFF-8431",p->phy),&p->bus,&p->ee0)||
   i2c_key(plt("npu0.phy%d.SFF-8472",p->phy),&b2,&p->ee2)||b2!=p->bus||
   pin_key(plt("npu0.phy%d.pin.tx_disable",p->phy),&p->gchip,&p->gline,&p->ginv);
  if(bad)break;
  const char *ev=plt("npu0.phy%d.eth",p->phy);
  bad=!ev||(eth=field(&ev,63))<0||*ev;
  if(bad)break;
  const char *pt=plt("npu0.eth%d.port",eth);
  bad=!pt||(dev=field(&pt,1))<0||*pt++!=':'||(at=field(&pt,63))<0||*pt;
  if(bad)break;
  p->sw=dev?at:-1;
  if(!dev){
   const char *ls=plt("npu0.phy%d.pin.speed",p->phy),*mc=plt("npu0.eth%d.mac",eth);
   int k=0;while(mc&&mc[k]&&k<17)k++;
   if(ls&&sfp_prefix(ls,"gpio:")&&k==17&&!mc[17]){
    ls+=5;p->lchip=field(&ls,63);
    p->led=p->lchip>=0&&*ls++==':'&&(p->la=field(&ls,1023))>=0&&*ls++==':'&&(p->lb=field(&ls,1023))>=0&&!*ls;
    for(k=0;k<18;k++)p->mac[k]=mc[k];
   }
  }
  const char *ty=plt("npu0.phy%d.type",p->phy);
  p->sfpp=ty&&sfp_eq(ty,"SFP+");
  if(dev&&at!=9&&at!=10)bad=1;
  for(e=0;e<i&&!bad;e++)bad=sfp_eq(ports[e].name,p->name)||ports[e].phy==p->phy||ports[e].bus==p->bus||(p->sw>=0&&ports[e].sw==p->sw);
 }
 ncages=n>0&&!bad&&!*v?n:0;
 return ncages;
}
/* On-board AQR412C ports of the NPU. The PHY firmware keeps the host side at 2500base-x for every line
 * rate with pause rate adaptation; here the 1G host interface register is set to SGMII in-band, 100M
 * keeps the firmware setting (SGMII symbol replication loses every frame on about every second link).
 * An ethtool set on the NPU netdev puts the MAC back to 1000base-x, which still reports link against
 * an SGMII host side, so with link up the MAC mode is compared with the one last set; a mismatch
 * takes the link-down path. No MDIO access while the MAC link is up and in the mode last set. */
#define AQ_MAX 4
#define AQ_VEND1 0x1e
#define AQ_CFG_1G 0x031c                 /* host interface at 1G */
#define AQ_CFG_MODE 0x0007
#define AQ_CFG_SGMII 0x0003
#define AQ_CFG_INBAND 0x0008
#define AQ_CFG_ADAPT 0x0180              /* rate adaptation method, 0 = none */
#define AQ_AN 7
#define AQ_AN_CTRL 0x0000
#define AQ_AN_RATE 0xc800                /* bits 3:1: 0 10M, 1 100M, 2 1G, 3 10G, 4 2.5G, 5 5G */
#define AQ_AN_STATE 0xc810               /* bits 13:9 = 4: connected */
#define AQ_STALL_MS 3000
#define AQ_RETRY_MS 5000
struct aq { char name[8], mac[18], ndev[16]; int bus, addr, prov, rate, sgmii; long t_down, t_retry; unsigned switched, written, failed; };
static struct aq aqs[AQ_MAX];
static int naq;
static void aq_load(void){
 naq=0;
 for(int phy=0;phy<64&&naq<AQ_MAX;phy++){
  const char *v=plt("npu0.phy%d.phy",phy);
  if(!v||!sfp_eq(v,"AQR412"))continue;
  struct aq *a=&aqs[naq];int eth,dev,k=0;
  const char *l=plt("npu0.phy%d.label",phy),*m=plt("npu0.phy%d.AQR412",phy),*ev=plt("npu0.phy%d.eth",phy);
  if(!l||!m||!sfp_prefix(m,"mdio45:")||!ev||(eth=field(&ev,63))<0||*ev)continue;
  m+=7;
  if((a->bus=field(&m,7))<0||*m++!=':'||(a->addr=field(&m,31))<0||*m)continue;
  const char *pt=plt("npu0.eth%d.port",eth),*mc=plt("npu0.eth%d.mac",eth);
  if(!pt||(dev=field(&pt,1))!=0||!mc)continue;      /* device 0 = the NPU's own MAC */
  while(mc[k]&&k<18)k++;
  if(k!=17)continue;
  for(k=0;k<18;k++)a->mac[k]=mc[k];
  for(k=0;k<7&&l[k];k++)a->name[k]=l[k];
  a->name[k]=0;a->ndev[0]=0;a->prov=0;a->rate=-1;a->sgmii=-1;a->t_down=a->t_retry=0;a->switched=a->written=a->failed=0;
  naq++;
 }
}
/* 1 = the register was changed, 0 = already set */
static int aq_provision(struct aq *a){
 u16 v,w;
 if(hw_aq_rd(a->bus,a->addr,AQ_VEND1,AQ_CFG_1G,&v))return -1;
 w=(u16)((v&~(AQ_CFG_MODE|AQ_CFG_ADAPT))|AQ_CFG_SGMII|AQ_CFG_INBAND);
 if(w==v)return 0;
 if(hw_aq_wr(a->bus,a->addr,AQ_VEND1,AQ_CFG_1G,w)||hw_aq_rd(a->bus,a->addr,AQ_VEND1,AQ_CFG_1G,&v)||v!=w)return -1;
 return 1;
}
/* line rate in Mbit/s while the PHY is connected, 0 otherwise */
static int aq_line(struct aq *a){
 static const int mbps[8]={10,100,1000,10000,2500,5000,0,0};
 u16 st,rt;
 if(hw_aq_rd(a->bus,a->addr,AQ_AN,AQ_AN_STATE,&st))return -1;
 if((st>>9&0x1f)!=4)return 0;
 if(hw_aq_rd(a->bus,a->addr,AQ_AN,AQ_AN_RATE,&rt))return -1;
 return mbps[rt>>1&7];
}
static void aq_tick(struct aq *a,long now){
 if(now<a->t_retry)return;
 int ml=hw_mac_link(a->mac,a->ndev);
 if(ml<0)return;
 if(!a->prov){
  int ch=aq_provision(a),mb=ch>0?aq_line(a):0;u16 c;
  if(ch<0||mb<0){a->failed++;a->t_retry=now+AQ_RETRY_MS;return;}
  a->prov=1;
  if(ch){
   a->written++;
   /* a link that came up before the write still runs the old host interface: negotiate again */
   if(mb==1000&&(hw_aq_rd(a->bus,a->addr,AQ_AN,AQ_AN_CTRL,&c)||hw_aq_wr(a->bus,a->addr,AQ_AN,AQ_AN_CTRL,(u16)(c|BMCR_ANRESTART)))){
    a->prov=0;a->failed++;a->t_retry=now+AQ_RETRY_MS;}
   return;
  }
 }
 if(ml&&(a->sgmii<0||hw_mac_sgmii(a->ndev)!=!a->sgmii)){a->t_down=0;return;}
 if(!a->t_down)a->t_down=now;
 int mb=aq_line(a);
 if(mb<0){a->failed++;a->t_retry=now+AQ_RETRY_MS;return;}
 if(mb!=10&&mb!=100&&mb!=1000&&mb!=2500)return;
 a->rate=mb;
 int r=hw_mac_mode(a->ndev,mb==1000);
 if(r<0){a->failed++;a->t_retry=now+AQ_RETRY_MS;return;}
 a->sgmii=mb==1000;
 if(r){a->switched++;a->t_down=now;return;}
 /* PHY connected, MAC already in the matching mode and still no link: a PHY reset put the
  * firmware's host interface back */
 if(now-a->t_down>=AQ_STALL_MS){a->prov=0;a->t_down=now;}
}
/* one line per port for the agent dump */
XGS_EXPORT int xgssfp_copper(char *o,int n){
 int at=0;
 lock();
 for(int i=0;i<naq&&at<n-1;i++){
  struct aq *a=&aqs[i];
  at+=snprintf(o+at,(size_t)(n-at),"COPPER port=%s mdio=%d:%d ndev=%s host=%s rate=%d provisioned=%d switched=%u written=%u failed=%u\n",
   a->name,a->bus,a->addr,a->ndev[0]?a->ndev:"-",a->sgmii<0?"-":a->sgmii?"sgmii":"2500base-x",a->rate,a->prov,a->switched,a->written,a->failed);
 }
 unlock();
 return at<n?at:n-1;
}
XGS_EXPORT void xgssfp_tick(long now){
 lock();
 if(!board_done&&!hw_plt_open()){board_load();aq_load();hw_plt_close();baseline();board_done=1;}
 if(!stopping)for(int i=0;i<ncages;i++)tick_port(&ports[i],now);
 if(!stopping)for(int i=0;i<naq;i++)aq_tick(&aqs[i],now);
 if(!stopping)for(int i=0;i<ncages;i++)if(ports[i].sw<0){na_tick(now);break;}
 if(!stopping)led_tick(now);
 /* NPU cages: the MAC is looked at every tick and written once per link */
 if(!stopping)for(int i=0;i<ncages;i++)if(ports[i].sw<0&&ports[i].mac[0])hw_cage_pause(ports[i].mac,ports[i].ndev);
 unlock();
}

static int pick(const char *s){for(int i=0;i<ncages;i++)if(sfp_eq(s,ports[i].name))return i;return -1;}
static int word(const char *s,const char *const *names,int n){for(int i=0;i<n;i++)if(sfp_eq(s,names[i]))return i;return -1;}
static int status_line(struct port *p,char *o,int n){
 struct sfp_info *s=&p->info;struct cand c=p->sm.cand[p->sm.idx<p->sm.ncand?p->sm.idx:0];
 int at=0;
#define AP(...) do{if(at<n-1)at+=snprintf(o+at,(size_t)(n-at),__VA_ARGS__);}while(0)
 AP("OK sfp port=%s%s present=%d gen=%u",p->name,p->sw<0?" attach=npu":"",p->present,p->gen);
 if(p->present&&p->eeprom_ok)
  AP(" kind=%s vendor=%s pn=%s sn=%s rev=%s date=%s wl=%d br=%d comp=%02x%02x%02x%02x%02x%02x%02x%02x conn=%02x len=%02x%02x%02x%02x%02x%02x cc=%d%d rd=%s",
   kind_names[s->kind],s->vendor,s->pn,s->sn,s->rev,s->date,s->wavelength,s->br_nom,
   s->comp[0],s->comp[1],s->comp[2],s->comp[3],s->comp[4],s->comp[5],s->comp[6],s->comp[7],s->connector,
   s->length[0],s->length[1],s->length[2],s->length[3],s->length[4],s->length[5],s->cc_base,s->cc_ext,p->eeprom_byte?"byte":"block");
 else if(p->present)AP(" kind=unknown eeprom=unread tries=%d",p->tries);
 if(p->present&&s->a2_ok)
  AP(" ddm=1 cal=%s ccd=%d temp=%d vcc=%d bias=%d txp=%d rxp=%d",s->ext_cal?"ext":"int",s->cc_dmi,s->temp,s->vcc,s->bias,s->txp,s->rxp);
 if(s->phy_id>0)AP(" phy=0x%08lx phymode=%d",s->phy_id,s->phy_mode);
 AP(" cfg=%s/%s/%s",if_names[p->cfg_if],an_names[p->cfg_an],tx_names[p->cfg_tx]);
 if(p->sw<0){AP(" txhold=%d holderr=%d na2500=%s\n",p->hold,p->hold_err,na.why?na.why:"pending");goto done;}
 if(p->present)
  AP(" cand=%d/%d want=%d/%d switches=%d locked=%d an_seen=%d",p->sm.idx+1,p->sm.ncand,c.cmode,c.an,p->sm.switches,p->sm.locked,
   p->info.sn[0]&&sfp_eq(p->info.sn,p->an_seen_sn));
 AP(" cmode=%d an=%d link=%d sig=%d an_done=%d txhold=%d holderr=%d reg0=0x%04x reg1=0x%04x bmcr=0x%04x bmsr=0x%04x lpa=0x%04x phys=0x%04x drift=%d err=%d base=%d/%d\n",
  p->reg0&0xf,(p->bmcr&BMCR_ANENABLE)!=0,p->link,p->signal,p->an_done,p->hold,p->hold_err,p->reg0,p->reg1,p->bmcr,p->bmsr,p->lpa,p->phys,p->drift,p->err!=0,p->base_cmode,p->base_an);
 done:
 #undef AP
 if(at>=n-1){at=n-1;o[at-1]='\n';}
 return at;
}
static int err(char *o,int n,int code,const char *t){return snprintf(o,(size_t)n,"ERR %d %s\n",code,t);}
static void start_thread(void);
/* the service thread runs and the platform table is read: on the first command of npud or switchd */
static void ready(void){
 start_thread();
 lock();
 if(!board_done&&!hw_plt_open()){board_load();aq_load();hw_plt_close();baseline();board_done=1;}
 unlock();
}
XGS_EXPORT int xgssfp_cmd(int ac,char **av,char *o,int n){
 if(ac<1)return err(o,n,-4,"usage: sfp version|config|status|eeprom|reread|write|night|identify|stop");
 if(sfp_eq(av[0],"version"))return snprintf(o,(size_t)n,"OK sfp proto=1 started=%d\n",started);
 ready();
 if(sfp_eq(av[0],"stop")){
  lock();stopping=1;
  for(int i=0;i<ncages;i++){set_hold(&ports[i],0);restore(&ports[i]);}
  lamp_release();
  unlock();return snprintf(o,(size_t)n,"OK 0\n");
 }
 /* the lamps live here because only USFP runs led_tick: switchd sends the night state and identify */
 if(sfp_eq(av[0],"night")){
  if(ac!=2||!(sfp_eq(av[1],"on")||sfp_eq(av[1],"off")))return err(o,n,-4,"usage: sfp night on|off");
  if(!board_done)return err(o,n,-9,"platform table not readable");
  lock();int rc=stopping?-1:lamp_night(sfp_eq(av[1],"on"));unlock();
  return rc?err(o,n,-1,"night state not set"):snprintf(o,(size_t)n,"OK 0\n");
 }
 if(!(sfp_eq(av[0],"config")||sfp_eq(av[0],"status")||sfp_eq(av[0],"reread")||sfp_eq(av[0],"write")||sfp_eq(av[0],"eeprom")||sfp_eq(av[0],"identify")))
  return err(o,n,-5,"unknown sfp command");
 if(ac<2)return err(o,n,-4,"missing port");
 if(!board_done)return err(o,n,-9,"platform table not readable");
 int i=pick(av[1]);if(i<0)return err(o,n,-1,"no such sfp cage on this board");
 struct port *p=&ports[i];
 if(sfp_eq(av[0],"config")){
  if(ac!=5)return err(o,n,-4,"usage: sfp config CAGE serdes an tx");
  int a=word(av[2],if_names,4),b=word(av[3],an_names,3),c=word(av[4],tx_names,3);
  if(a<0||b<0||c<0)return err(o,n,-1,"invalid value");
  if(p->sw<0&&(a||b))return err(o,n,-1,"serdes and an apply to switch-attached cages only");
  lock();stopping=0;
  int changed=a!=p->cfg_if||b!=p->cfg_an||c!=p->cfg_tx;
  if(a!=p->cfg_if||b!=p->cfg_an){p->cfg_if=a;p->cfg_an=b;if(p->eeprom_ok)compute_cand(p);else p->cand_ok=0;
   if(p->present){p->sm.t_change=hw_now_ms();p->sm.locked=0;p->ap_cmode=-1;}}
  p->cfg_tx=c;
  unlock();return snprintf(o,(size_t)n,"OK %d\n",changed);
 }
 if(sfp_eq(av[0],"status")){lock();int m=status_line(p,o,n);unlock();return m;}
 if(sfp_eq(av[0],"reread")){lock();p->eeprom_ok=0;p->tries=0;p->t_eeprom=0;unlock();return snprintf(o,(size_t)n,"OK 0\n");}
 if(sfp_eq(av[0],"write")){
  if(ac!=5&&ac!=6)return err(o,n,-4,"usage: sfp write CAGE off len hex32 [password]");
  u8 d[32],pw[4];int off=num(av[2],95),len=num(av[3],32);
  if(off<0||len<1||off+len>96||hexbytes(av[4],d,32)||(ac==6&&u32be(av[5],pw)))return err(o,n,-1,"invalid range");
  lock();
  if(!p->present||!p->eeprom_ok){unlock();return err(o,n,-9,"no module EEPROM");}
  int rc=write_a0(p,off,len,d,ac==6?pw:0);unlock();
  if(rc>=0)return snprintf(o,(size_t)n,"OK %d\n",rc);
  return err(o,n,rc,rc==-2?"eeprom read failed":rc==-3?"write not retained, module unchanged":"write failed, module differs from before");
 }
 if(sfp_eq(av[0],"identify")){
  int secs=ac==3?num(av[2],3600):-1;
  if(secs<0)return err(o,n,-4,"usage: sfp identify CAGE seconds");
  lock();int rc=stopping?-1:lamp_identify(p,secs);unlock();
  return rc?err(o,n,-1,"identify not started"):snprintf(o,(size_t)n,"OK 0\n");
 }
 if(sfp_eq(av[0],"eeprom")){
  if(ac!=5)return err(o,n,-4,"usage: sfp eeprom CAGE a0|a2 off len");
  int off=num(av[3],255),len=num(av[4],128);
  if(off<0||len<1||off+len>256||!(sfp_eq(av[2],"a0")||sfp_eq(av[2],"a2")))return err(o,n,-1,"invalid range");
  lock();
  if(!p->present||!p->eeprom_ok){unlock();return err(o,n,-9,"no module EEPROM");}
  const u8 *src=sfp_eq(av[2],"a0")?p->a0:p->a2;
  int at=snprintf(o,(size_t)n,"OK %u ",p->gen);static const char hx[]="0123456789abcdef";
  for(int k=0;k<len&&at+3<n;k++){o[at++]=hx[src[off+k]>>4];o[at++]=hx[src[off+k]&15];}
  o[at++]='\n';unlock();return at;
 }
 return err(o,n,-5,"unknown sfp command");
}

static void *mdio;
#define LANE_DEV 4
int hw_port_rd(int sw,int reg,u16 *v){return mdio?xgs_mdio_read_switch(mdio,2,(unsigned char)sw,(unsigned char)reg,v):-1;}
int hw_port_wr(int sw,int reg,u16 v){if(!is_sfp_port(sw)||reg!=0)return -1;return mdio?xgs_mdio_write_switch(mdio,2,(unsigned char)sw,0,v):-1;}
int hw_serdes_rd(int lane,int reg,u16 *v){if(!is_sfp_port(lane))return -1;return mdio?xgs_mdio_read_switch_dev(mdio,2,(unsigned char)lane,LANE_DEV,(unsigned short)reg,v):-1;}
int hw_serdes_wr(int lane,int reg,u16 v){if(!is_sfp_port(lane)||reg!=SERDES_BMCR)return -1;return mdio?xgs_mdio_write_switch_dev(mdio,2,(unsigned char)lane,LANE_DEV,(unsigned short)reg,v):-1;}
/* the PHY buses are opened once and kept; only the 1G host interface register and the AN restart
 * are ever written */
static void *aq_mdio[8];
static void *aq_bus(int bus){if(!aq_mdio[bus])aq_mdio[bus]=xgs_mdio_open((unsigned)bus);return aq_mdio[bus];}
int hw_aq_rd(int bus,int addr,int mmd,int reg,u16 *v){void *m=aq_bus(bus);return m&&xgs_mdio_read45(m,(unsigned char)addr,(unsigned char)mmd,(unsigned short)reg,v)>=0?0:-1;}
int hw_aq_wr(int bus,int addr,int mmd,int reg,u16 v){
 if(!((mmd==AQ_VEND1&&reg==AQ_CFG_1G)||(mmd==AQ_AN&&reg==AQ_AN_CTRL)))return -1;
 void *m=aq_bus(bus);return m&&xgs_mdio_write45(m,(unsigned char)addr,(unsigned char)mmd,(unsigned short)reg,v)>=0?0:-1;}
long hw_now_ms(void){struct timespec t;clock_gettime(1,&t);return t.tv_sec*1000+t.tv_nsec/1000000;}
/* xgs-sff-event keeps /tmp/sff/<phy> = present byte + 256-byte A0 cache (flock'd). */
int hw_present(int phy,int bus,int addr){
 char path[24];snprintf(path,sizeof(path),"/tmp/sff/%d",phy);
 int fd=open(path,0);
 if(fd<0){u8 b;return hw_eeprom(bus,addr,0,1,&b,1)?0:1;}
 char c=0;flock(fd,1);long r=read(fd,&c,1);close(fd);
 return r==1?(c&1):-1;
}
struct i2c_msg { unsigned short addr,flags,len; u8 *buf; };
struct i2c_rdwr { struct i2c_msg *msgs; unsigned int nmsgs; };
#define I2C_RDWR 0x0707
static int i2c_xfer(int fd,int addr,u8 reg,u8 *buf,int len){
 struct i2c_msg m[2]={{(unsigned short)addr,0,1,&reg},{(unsigned short)addr,1,(unsigned short)len,buf}};
 struct i2c_rdwr d={m,2};return ioctl(fd,I2C_RDWR,&d)==2?0:-1;
}
int hw_eeprom(int bus,int addr,int off,int len,u8 *buf,int block){
 char path[20];snprintf(path,sizeof(path),"/dev/i2c-%d",bus);
 int fd=open(path,2);if(fd<0)return -1;
 int rc=0;
 for(int k=0;k<len&&!rc;k+=block){int l=len-k<block?len-k:block;rc=i2c_xfer(fd,addr,(u8)(off+k),buf+k,l);}
 close(fd);return rc;
}
/* EEPROMs NACK their address during the internal write cycle (5-10 ms on 24C02-class parts) */
int hw_eeprom_wr(int bus,int addr,int off,u8 v){
 char path[20];snprintf(path,sizeof(path),"/dev/i2c-%d",bus);
 int fd=open(path,2);if(fd<0)return -1;
 u8 w[2]={(u8)off,v},b;struct i2c_msg m={(unsigned short)addr,0,2,w};struct i2c_rdwr d={&m,1};
 int rc=ioctl(fd,I2C_RDWR,&d)==1?0:-1;
 for(int k=0;!rc&&k<50;k++){usleep(1000);if(!i2c_xfer(fd,addr,(u8)off,&b,1))break;}
 close(fd);return rc;
}
int hw_phy_rd(int bus,int reg,u16 *v){
 char path[20];snprintf(path,sizeof(path),"/dev/i2c-%d",bus);
 int fd=open(path,2);if(fd<0)return -1;
 u8 b[2];int rc=i2c_xfer(fd,0x56,(u8)reg,b,2);close(fd);
 if(!rc)*v=(u16)(b[0]<<8|b[1]);return rc;
}
static void *gchip[MAX_CAGES],*gline[MAX_CAGES];
int hw_gpio_hold(int idx,int chip,int line,int value,int hold){
 if(!hold){if(gline[idx])gpiod_line_release(gline[idx]);if(gchip[idx])gpiod_chip_close(gchip[idx]);gline[idx]=gchip[idx]=0;return 0;}
 if(gline[idx])return 0;
 gchip[idx]=gpiod_chip_open_by_number((unsigned)chip);if(!gchip[idx])return -1;
 gline[idx]=gpiod_chip_get_line(gchip[idx],(unsigned)line);
 if(!gline[idx]||gpiod_line_request_output(gline[idx],"sfp-txon",value)<0){
  /* NetAgent/xgs-sff-event may hold it for a moment: retry next tick */
  gchip[idx]?gpiod_chip_close(gchip[idx]):(void)0;gline[idx]=gchip[idx]=0;return -1;
 }
 return 0;
}
static void *plt_handle;
int hw_plt_open(void){plt_handle=xgs_plt_open(0);return plt_handle?0:-1;}
const char *hw_plt_get(const char *key){return xgs_plt_get(plt_handle,key);}
void hw_plt_close(void){xgs_plt_close(plt_handle);plt_handle=0;}
extern long readlink(const char *,char *,size_t);
extern long pread(int,void *,size_t,long);
extern long pwrite(int,const void *,size_t,long);
struct na_dirent { unsigned long ino; long off; unsigned short reclen; unsigned char type; char name[256]; };
extern void *opendir(const char *);
extern struct na_dirent *readdir(void *);
extern int closedir(void *);
extern void syslog(int,const char *,...);
static int exe_is(int pid,const char *exe);
static int na_is(int pid){return exe_is(pid,NA_EXE);}
int hw_na_find(int hint){
 if(hint>0&&na_is(hint))return hint;
 void *d=opendir("/proc");if(!d)return 0;
 struct na_dirent *e;int pid=0;
 while(!pid&&(e=readdir(d))){
  int v=0,k=0;for(;e->name[k]>='0'&&e->name[k]<='9'&&k<9;k++)v=v*10+(e->name[k]-'0');
  if(k&&!e->name[k]&&na_is(v))pid=v;
 }
 closedir(d);return pid;
}
static unsigned long hexnum(const char **s){unsigned long v=0;for(;;(*s)++){int c=**s,d=c>='0'&&c<='9'?c-'0':c>='a'&&c<='f'?c-'a'+10:-1;if(d<0)return v;v=v<<4|(unsigned)d;}}
long hw_na_text(int pid){
 char p[32],buf[4096];snprintf(p,sizeof(p),"/proc/%d/maps",pid);
 int fd=open(p,0);if(fd<0)return -1;
 long n=read(fd,buf,sizeof(buf)-1);close(fd);if(n<=0)return -1;buf[n]=0;
 for(const char *l=buf;*l;){
  const char *s=l;unsigned long lo=hexnum(&s),hi=0;
  if(*s=='-'){s++;hi=hexnum(&s);}
  const char *e=s;while(*e&&*e!='\n')e++;
  static const char perm[]=" r-xp 00000000 ";int ok=1;
  for(int i=0;perm[i];i++)if(s[i]!=perm[i]){ok=0;break;}
  int nl=sizeof(NA_EXE)-1;
  if(ok&&e-s>nl&&e[-nl-1]==' '){for(int i=0;i<nl;i++)if(e[-nl+i]!=NA_EXE[i])ok=0;}else ok=0;
  if(ok&&hi>lo&&hi-lo>=NA_TEXT_MIN)return (long)lo;
  l=*e?e+1:e;
 }
 return -1;
}
int hw_na_mem(int pid,unsigned long va,u8 *b,int wr){
 char p[32];snprintf(p,sizeof(p),"/proc/%d/mem",pid);
 int fd=open(p,wr?2:0);if(fd<0)return -1;
 long r=wr?pwrite(fd,b,4,(long)va):pread(fd,b,4,(long)va);
 close(fd);return r==4?0:-1;
}
long xgs_led_vendor(const char *fmt,int phy,int a,int b);   /* asic_led.c: the vendor queue */
int hw_led_vendor(const char *fmt,int phy,int a,int b){return xgs_led_vendor(fmt,phy,a,b)?-1:0;}
#define SFF_EXE "/usr/bin/xgs-sff-event"
static int exe_is(int pid,const char *exe){
 char p[32],l[64];snprintf(p,sizeof(p),"/proc/%d/exe",pid);
 long n=readlink(p,l,sizeof(l)-1);if(n<=0)return 0;l[n]=0;
 return sfp_eq(l,exe);
}
int hw_sff_pid(int hint){
 if(hint>0&&exe_is(hint,SFF_EXE))return hint;
 void *d=opendir("/proc");if(!d)return 0;
 struct na_dirent *e;int pid=0;
 while(!pid&&(e=readdir(d))){
  int v=0,k=0;for(;e->name[k]>='0'&&e->name[k]<='9'&&k<9;k++)v=v*10+(e->name[k]-'0');
  if(k&&!e->name[k]&&exe_is(v,SFF_EXE))pid=v;
 }
 closedir(d);return pid;
}
static int rd_small(const char *path,char *b,int n){
 int fd=open(path,0);if(fd<0)return -1;
 long r=read(fd,b,(size_t)(n-1));close(fd);if(r<=0)return -1;b[r]=0;return 0;
}
static int mac_of(const char *nd,const char *mac){
 char path[64],b[32];snprintf(path,sizeof(path),"/sys/class/net/%s/address",nd);
 if(rd_small(path,b,sizeof(b)))return 0;
 for(int i=0;i<17;i++){char x=b[i]>='A'&&b[i]<='F'?(char)(b[i]+32):b[i],y=mac[i]>='A'&&mac[i]<='F'?(char)(mac[i]+32):mac[i];if(x!=y)return 0;}
 return 1;
}
int hw_netdev(const char *mac,char *ndev,int *speed){
 *speed=0;
 if(!ndev[0]||!mac_of(ndev,mac)){
  ndev[0]=0;void *d=opendir("/sys/class/net");if(!d)return -1;
  struct na_dirent *e;
  while(!ndev[0]&&(e=readdir(d))){
   int k=0;while(e->name[k]&&k<15)k++;
   if(e->name[0]=='.'||e->name[k]||!mac_of(e->name,mac))continue;
   for(int i=0;i<=k;i++)ndev[i]=e->name[i];
  }
  closedir(d);
  if(!ndev[0])return -1;
 }
 char path[64],b[24];
 snprintf(path,sizeof(path),"/sys/class/net/%s/carrier",ndev);
 if(rd_small(path,b,sizeof(b))||b[0]!='1')return 0;
 snprintf(path,sizeof(path),"/sys/class/net/%s/speed",ndev);
 if(!rd_small(path,b,sizeof(b)))for(int i=0;b[i]>='0'&&b[i]<='9';i++)*speed=*speed*10+(b[i]-'0');
 return 0;
}
int hw_led_set(int chip,int a,int b,int value){
 void *c=gpiod_chip_open_by_number((unsigned)chip);if(!c)return -1;
 void *la=gpiod_chip_get_line(c,(unsigned)a),*lb=gpiod_chip_get_line(c,(unsigned)b);int rc=-1;
 if(la&&lb&&gpiod_line_request_output(la,"sfp-speed",value&1)>=0){
  if(gpiod_line_request_output(lb,"sfp-speed",(value>>1)&1)>=0){rc=0;gpiod_line_release(lb);}
  gpiod_line_release(la);
 }
 gpiod_chip_close(c);return rc;
}
void hw_log(int warn,const char *msg){syslog(warn?(3<<3|4):(3<<3|6),"agent-sfp: %s",msg);}   /* LOG_DAEMON, WARNING/INFO */
static void *thread_main(void *arg){
 (void)arg;sigset_t all;sigfillset(&all);pthread_sigmask(0,&all,0);
 cpu_set_t cpus;for(int i=0;i<16;i++)cpus.bits[i]=0;cpus.bits[0]=1;
 pthread_setaffinity_np(pthread_self(),sizeof(cpus),&cpus);pthread_setname_np(pthread_self(),"agent-sfp");
 for(;;){xgssfp_tick(hw_now_ms());usleep(200000);}
 return 0;
}
/* Maintenance/verification path (agent.so Lua entries): the same library loaded by
 * NPU `lua`: package.loadlib(lib,"luaopen_sfp")().cmd("status F1"). The Lua API is
 * referenced weakly so that dlopen inside USFP (no liblua) still resolves (RTLD_NOW).
 * Termination signals are blocked like the ASIC entries: never leave a libsbsp semaphore held. */
typedef struct lua_State lua_State;
extern const char *lua_tolstring(lua_State *,int,size_t *) __attribute__((weak));
extern const char *lua_pushstring(lua_State *,const char *) __attribute__((weak));
extern void lua_createtable(lua_State *,int,int) __attribute__((weak));
extern void lua_setfield(lua_State *,int,const char *) __attribute__((weak));
extern void lua_pushcclosure(lua_State *,int (*)(lua_State *),int) __attribute__((weak));
extern int sigprocmask(int,const unsigned long *,unsigned long *);
static int l_cmd(lua_State *L){
 const char *s=lua_tolstring(L,1,0);char buf[512],out[1024];char *av[16];int ac=0,i=0;
 if(!s)s="";for(;s[i]&&i<(int)sizeof(buf)-1;i++)buf[i]=s[i];buf[i]=0;
 char *p=buf;while(*p&&ac<16){while(*p==' ')p++;if(!*p)break;av[ac++]=p;while(*p&&*p!=' ')p++;if(*p)*p++=0;}
 int m=xgssfp_cmd(ac,av,out,sizeof(out));if(m<0)m=0;if(m>=(int)sizeof(out))m=sizeof(out)-1;out[m]=0;
 lua_pushstring(L,out);return 1;
}
XGS_EXPORT int luaopen_sfp(lua_State *L){
 static unsigned long set[16];set[0]=(1UL<<0)|(1UL<<1)|(1UL<<2)|(1UL<<12)|(1UL<<14);sigprocmask(0,set,0);
 lua_createtable(L,0,1);lua_pushcclosure(L,l_cmd,0);lua_setfield(L,-2,"cmd");return 1;
}
/* One instance per USFP: a second copy loaded from another path finds the lock taken. */
static void start_thread(void){
 if(started)return;
 int fd=open("/tmp/sfp.lock",0x41,0600);           /* O_CREAT|O_WRONLY */
 if(fd<0||flock(fd,6)){if(fd>=0)close(fd);return;}      /* LOCK_EX|LOCK_NB; fd kept open = held */
 if(!mdio)mdio=xgs_mdio_open(0);
 if(!mdio)return;
 pthread_t t;if(pthread_create(&t,0,thread_main,0))return;
 pthread_detach(t);started=1;
}
