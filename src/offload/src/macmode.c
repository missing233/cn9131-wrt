/* Included by adapter.c. Host interface of an NPU wire port whose copper PHY changes it with the line
 * rate: SGMII with in-band signalling at 1G, 2500base-x otherwise. At 1000 the kernel configures
 * 1000base-x; the GMAC is then put into SGMII in-band here, as mvpp2_gmac_config does for SGMII. */
#define GMAC_CTRL0 0x00
#define  GMAC_C0_EN 0x0001u              /* port enabled: set by the kernel when the link is up */
#define  GMAC_C0_1000X 0x0002u
#define GMAC_CTRL2 0x08
#define  GMAC_C2_INBAND 0x0001u
#define  GMAC_C2_PCS 0x0008u
#define  GMAC_C2_RESET 0x0040u
#define GMAC_AN 0x0c
#define  GMAC_AN_FORCE_DOWN 0x0001u
#define  GMAC_AN_FORCE_PASS 0x0002u
#define  GMAC_AN_INBAND 0x0004u
#define  GMAC_AN_BYPASS 0x0008u
#define  GMAC_AN_MII 0x0020u
#define  GMAC_AN_GMII 0x0040u
#define  GMAC_AN_SPEED_EN 0x0080u
#define  GMAC_AN_FC_AN 0x0800u
#define  GMAC_AN_FULL 0x1000u
#define  GMAC_AN_DUPLEX_EN 0x2000u
#define GMAC_STATUS0 0x10
#define  GMAC_ST_LINK 0x0001u
#define GMAC_CTRL4 0x90
#define  GMAC_C4_RX_FC 0x0008u           /* answer received pause frames (1G/2.5G MAC) */
#define XLG_CTRL0 0x100                  /* the 10G MAC of the same port follows the GMAC block */
#define  XLG_C0_EN 0x0001u               /* port enabled: set by the kernel when the link is up */
#define  XLG_C0_RX_FC 0x0080u            /* answer received pause frames (10G/5G MAC) */
#define XLG_STATUS 0x10c
#define  XLG_ST_LINK 0x0001u
#define MAC_NREG ((XLG_STATUS+4)/4)
#define PP2_PORT_NAME_OFF 0x6c48UL       /* struct pp2_port: linux_name */

#define USFP_SOCA_SPEED_SET 0x43b4b8UL    /* int soca_armada_port_speed_set(u32 port,u32 mbps) */
#define USFP_SOCA_AUTONEG_SET 0x43ac40UL  /* int soca_armada_port_autoneg_set(u32 port,u32 on) */
#define USFP_SOCA_PORTS ((const u32 *)0x5ec700UL)   /* 1 = SoC wire port */
#define ETH_DATA_STARTED_OFF 0x109aUL     /* rte_eth_dev_data flags, bit 3 = dev_started */
#define PP2_PORT_PARENT_OFF 0xe8UL
#define PP2_PORT_GOP_OFF 0x6c10UL         /* mac_data.gop_index */
#define PP2_INST_GMAC_VA 0x98UL
#define PP2_INST_GMAC_SIZE 0xa8UL
static volatile u32 *gmac_of(int port){
 u8 *pp=pp2_port_of(port);if(!pp)return 0;
 u64 inst=*(u64 *)(pp+PP2_PORT_PARENT_OFF);if(!inst)return 0;
 u64 va=*(u64 *)(inst+PP2_INST_GMAC_VA);
 return va?(volatile u32 *)(va+(u64)pp[PP2_PORT_GOP_OFF]**(u32 *)(inst+PP2_INST_GMAC_SIZE)):0;
}
static int port_started(int port){
 u64 data=port_data(port);
 return data&&USFP_SOCA_PORTS[port]==1&&(*(u16 *)(data+ETH_DATA_STARTED_OFF)&8);
}
extern int ioctl(int,unsigned long,...);
struct mm_ethtool_cmd { u32 cmd,supported,advertising; u16 speed; u8 duplex,port,phy_address,transceiver,autoneg,rest[25]; };
struct mm_ifreq { char name[16]; void *data; char pad[16]; };
static int kernel_get(int port,int *speed,int *autoneg){
 struct mm_ethtool_cmd ec;struct mm_ifreq ifr;
 for(unsigned i=0;i<sizeof(ec);i++)((u8 *)&ec)[i]=0;
 for(unsigned i=0;i<sizeof(ifr);i++)((u8 *)&ifr)[i]=0;
 const char *nm=(const char *)pp2_port_of(port)+PP2_PORT_NAME_OFF;
 for(int i=0;i<15&&nm[i];i++)ifr.name[i]=nm[i];
 ec.cmd=1;ifr.data=&ec;                              /* ETHTOOL_GSET */
 int fd=socket(2,2,0);if(fd<0)return -1;             /* AF_INET, SOCK_DGRAM */
 int r=ioctl(fd,0x8946,&ifr);close(fd);              /* SIOCETHTOOL */
 if(r)return -1;
 *speed=ec.speed;*autoneg=ec.autoneg;return 0;
}
static int usfp_autoneg(int port,int on){return ((int(*)(u32,u32))USFP_SOCA_AUTONEG_SET)((u32)port,(u32)on);}
static int usfp_speed(int port,int mbps){return ((int(*)(u32,u32))USFP_SOCA_SPEED_SET)((u32)port,(u32)mbps);}
static void barrier(void){__asm__ volatile("dsb st");}
static void mac_wait(void){usleep(100);}
static u32 gmac_rd(int port,volatile u32 *g,int off){(void)port;return g[off/4];}
#define USFP_PPIO_GET_RX_PAUSE 0x486a60UL /* int pp2_ppio_get_rx_pause(ppio,int *en): the state MUSDK keeps, no hardware access */
static int usfp_rx_pause_get(int port,int *on){u64 ppio=pp2_ppio_of(port);return ppio?((int(*)(u64,int *))USFP_PPIO_GET_RX_PAUSE)(ppio,on):-1;}
#define FC_SET_ADDR 0x509df8UL            /* mrvl_ops.flow_ctrl_set: where the x86 side's pause request arrives */
#define FC_GET_ADDR 0x509fe0UL            /* mrvl_ops.flow_ctrl_get */

/* why the last switch of a port failed: step (1 kernel read, 2 autonegotiation, 3 speed, 4 speed not taken,
 * 5 GMAC not as the kernel leaves it, 6 MAC stayed in reset, 7 register read back differently), the register, what was
 * written and what came back; reset_us: how long the MAC took to leave reset on the last write */
struct mac_err { int step; u32 reg, want, got, reset_us; };
static struct mac_err mac_err[NPORT];
static int mac_fail(int port,int step,u32 reg,u32 want,u32 got){
 struct mac_err *e=&mac_err[port];e->step=step;e->reg=reg;e->want=want;e->got=got;return -8;
}
#define MAC_RESET_TRIES 1000              /* 100 us apart */

/* 1 = written, 0 = already SGMII in-band, -8 = not the state the kernel leaves a 1000base-x port in
 * (nothing written), the MAC did not leave reset, or a register did not read back as written (mac_err) */
static int gmac_sgmii(int port,volatile u32 *g){
 u32 c0=g[GMAC_CTRL0/4],c2=g[GMAC_CTRL2/4],an=g[GMAC_AN/4];
 u32 n0=c0&~GMAC_C0_1000X,n2=(c2&~GMAC_C2_RESET)|GMAC_C2_INBAND|GMAC_C2_PCS;
 u32 nan=(an&~(GMAC_AN_FORCE_DOWN|GMAC_AN_FORCE_PASS|GMAC_AN_BYPASS|GMAC_AN_MII|GMAC_AN_GMII|GMAC_AN_FULL|GMAC_AN_FC_AN))
  |GMAC_AN_INBAND|GMAC_AN_SPEED_EN|GMAC_AN_DUPLEX_EN;
 if(n0==c0&&n2==c2&&nan==an)return 0;
 if(!(c0&GMAC_C0_1000X))return mac_fail(port,5,GMAC_CTRL0,c0|GMAC_C0_1000X,c0);
 if(!(c2&GMAC_C2_PCS)||(c2&GMAC_C2_RESET))return mac_fail(port,5,GMAC_CTRL2,(c2&~GMAC_C2_RESET)|GMAC_C2_PCS,c2);
 /* port type and the in-band bits only change with the link forced down and the MAC in reset */
 g[GMAC_AN/4]=(an&~GMAC_AN_FORCE_PASS)|GMAC_AN_FORCE_DOWN;barrier();
 g[GMAC_CTRL2/4]=c2|GMAC_C2_RESET;barrier();
 g[GMAC_CTRL0/4]=n0;barrier();
 g[GMAC_CTRL2/4]=n2;barrier();
 g[GMAC_AN/4]=nan;barrier();
 int i=0;u32 v;
 while((v=gmac_rd(port,g,GMAC_CTRL2))&GMAC_C2_RESET){
  if(++i>MAC_RESET_TRIES)return mac_fail(port,6,GMAC_CTRL2,n2,v);
  mac_wait();
 }
 mac_err[port].reset_us=(u32)i*100;
 /* PORT_EN belongs to the kernel, which clears it when the forced link down reaches it */
 if(((v=gmac_rd(port,g,GMAC_CTRL0))^n0)&~GMAC_C0_EN)return mac_fail(port,7,GMAC_CTRL0,n0,v);
 if((v=gmac_rd(port,g,GMAC_CTRL2))!=n2)return mac_fail(port,7,GMAC_CTRL2,n2,v);
 if((v=gmac_rd(port,g,GMAC_AN))!=nan)return mac_fail(port,7,GMAC_AN,nan,v);
 return 1;
}
/* 1 link, 0 none, -1 port not running */
static int mac_link(int port){
 volatile u32 *g;
 if(port<1||port>4||!port_started(port)||!(g=gmac_of(port)))return -1;
 return g[GMAC_STATUS0/4]&GMAC_ST_LINK?1:0;
}
/* 1 SGMII, 0 1000base-x or 2500base-x, -1 port not running. An ethtool set on the NPU netdev makes the kernel
 * write 1000base-x again, and its PCS still syncs to an SGMII host side with autonegotiation bypass: link up,
 * every frame lost. Read only. */
static int mac_sgmii(int port){
 volatile u32 *g;
 if(port<1||port>4||!port_started(port)||!(g=gmac_of(port)))return -1;
 return g[GMAC_CTRL0/4]&GMAC_C0_1000X?0:1;
}
unsigned long xgsproto_mac_switches[NPORT];
/* 1 switched, 0 already so, -9 port not running, -15/-7 PP2 gate, -8 refused by USFP, the kernel or the MAC
 * (mac_err says where). Under the PP2 gate: the speed entry is the one the SOCA thread runs for the x86 side.
 * 2500base-x is the port as the kernel boots it: speed 2500 with autonegotiation on. */
static int mac_mode(int port,int sgmii){
 int speed,autoneg,want=sgmii?1000:2500,ch=0,r,got=0;
 volatile u32 *g;
 if(port<1||port>4||!port_started(port)||!(g=gmac_of(port)))return -9;
 if((r=mg_enter()))return r;
 if(kernel_get(port,&speed,&autoneg)){r=mac_fail(port,1,0,0,0);goto out;}
 if(!sgmii&&speed==want&&autoneg){r=0;goto out;}
 /* with autonegotiation on the kernel accepts a speed and keeps its interface */
 if(autoneg){
  if(usfp_autoneg(port,0)){r=mac_fail(port,2,0,0,1);goto out;}
  ch=1;
 }
 if(speed!=want){
  if(usfp_speed(port,want)){r=mac_fail(port,3,0,(u32)want,(u32)speed);goto out;}
  if(kernel_get(port,&got,&autoneg)||got!=want){r=mac_fail(port,4,0,(u32)want,(u32)got);goto out;}
  ch=1;
 }
 if(sgmii)r=gmac_sgmii(port,g);
 else {
  if(usfp_autoneg(port,1)){r=mac_fail(port,2,0,1,0);goto out;}
  r=1;
 }
 if(r>=0){r|=ch;if(r){xgsproto_mac_switches[port]++;mac_err[port].step=0;}}
out:
 mg_leave();
 return r;
}

/* Receive pause of the SFP cage ports. A 10GBASE-T module linked below 10G rate-matches with pause
 * frames (as phylink RATE_MATCH_PAUSE), so a cage with link answers pause unless the x86 side asked
 * for RX off with pause autonegotiation off. The bit is XLG_CTRL0 bit 7 at 10G/5G, GMAC_CTRL4 bit 3
 * below. The kernel clears it on every MAC configuration, so it is written once per link, and only
 * after the kernel has set the port enable bit (its read-modify-write would otherwise lose it). */
#define FC_CONF_MODE 0x0c                 /* rte_eth_fc_conf: mode (bit 0 RX, bit 1 TX), autoneg u8 at 0x11 */
#define FC_CONF_AUTONEG 0x11
#define FC_CONF_SIZE 0x14
#define FC_GMAC 1
#define FC_XLG 2
static u8 fc_cage[NPORT],fc_off[NPORT],fc_seen[NPORT],fc_bad[NPORT];   /* fc_seen: MACs that had link when the bit was last written; fc_bad: that write read back differently */
unsigned long xgsproto_pause_sets[NPORT],xgsproto_pause_failed[NPORT];
/* MACs with link that the kernel has enabled */
static int fc_link(volatile u32 *g){
 return ((g[GMAC_STATUS0/4]&GMAC_ST_LINK)&&(g[GMAC_CTRL0/4]&GMAC_C0_EN)?FC_GMAC:0)|((g[XLG_STATUS/4]&XLG_ST_LINK)&&(g[XLG_CTRL0/4]&XLG_C0_EN)?FC_XLG:0);
}
static int fc_on(int port,volatile u32 *g,int link){
 return ((link&FC_XLG)&&(gmac_rd(port,g,XLG_CTRL0)&XLG_C0_RX_FC))||((link&FC_GMAC)&&(gmac_rd(port,g,GMAC_CTRL4)&GMAC_C4_RX_FC));
}
static int fc_bit(int port,volatile u32 *g,int off,u32 bit,int want){
 u32 v=g[off/4],n=want?v|bit:v&~bit;
 if(n==v)return 0;
 g[off/4]=n;barrier();
 xgsproto_pause_sets[port]++;
 if(gmac_rd(port,g,off)!=n){xgsproto_pause_failed[port]++;return -8;}
 return 1;
}
/* under the PP2 gate, the MACs with link: 1 written, 0 already so, -8 read back differently */
static int fc_write(int port,volatile u32 *g,int link){
 int want=!fc_off[port],a=0,b=0;
 if(link&FC_XLG)a=fc_bit(port,g,XLG_CTRL0,XLG_C0_RX_FC,want);
 if(link&FC_GMAC)b=fc_bit(port,g,GMAC_CTRL4,GMAC_C4_RX_FC,want);
 return a<0||b<0?-8:a|b;
}
static int fc_port_of(void *dev){
 for(int p=1;p<=4;p++)if(aq_dev(p)==(u8 *)dev&&fc_cage[p])return p;
 return 0;
}
/* mrvl_ops.flow_ctrl_set of the wrapped ports (aqm.c aq_ops); the SOCA thread, which holds the PP2 gate.
 * A cage keeps its receive pause here: the PMD gets the request with the RX state MUSDK already has, so that it
 * only acts on TX, and with pause autonegotiation on, which it otherwise refuses. */
static int fc_set(void *dev,void *conf){
 int p=fc_port_of(dev),cached=0;volatile u32 *g;u8 c[FC_CONF_SIZE];
 if(!p)return ((int(*)(void *,void *))FC_SET_ADDR)(dev,conf);
 usfp_rx_pause_get(p,&cached);               /* port not open yet: MUSDK opens it with RX off */
 for(int i=0;i<FC_CONF_SIZE;i++)c[i]=((u8 *)conf)[i];
 u32 mode=*(u32 *)(c+FC_CONF_MODE);
 int off=!c[FC_CONF_AUTONEG]&&!(mode&1);
 *(u32 *)(c+FC_CONF_MODE)=(mode&2)|(cached?1u:0);c[FC_CONF_AUTONEG]=1;
 int r=((int(*)(void *,void *))FC_SET_ADDR)(dev,c);
 if(r)return r;
 fc_off[p]=(u8)off;
 if(fc_seen[p]&&port_started(p)&&(g=gmac_of(p))&&fc_write(p,g,fc_seen[p])<0){fc_bad[p]=1;r=-5;}
 return r;
}
/* mrvl_ops.flow_ctrl_get: a cage reports its setting, as ethtool -a does on Linux, not what MUSDK remembers. The x86
 * side reads it once as the link comes up, before the bit is written, so the MAC itself is reported only when the
 * write for this link read back differently. */
static int fc_get(void *dev,void *conf){
 int r=((int(*)(void *,void *))FC_GET_ADDR)(dev,conf),p=fc_port_of(dev),rx;volatile u32 *g;
 if(r||!p)return r;
 rx=!fc_off[p];
 if(fc_bad[p]&&port_started(p)&&(g=gmac_of(p)))rx=fc_on(p,g,fc_link(g));
 u32 *mode=(u32 *)((u8 *)conf+FC_CONF_MODE);
 *mode=(*mode&2)|(rx?1u:0);
 ((u8 *)conf)[FC_CONF_AUTONEG]=!fc_off[p];
 return r;
}
/* 1 = flow_ctrl_set and flow_ctrl_get of the wrapped ports go through here, 0 = not yet (no port installed) or not found */
static int fc_hook(void){
 static int done;
 if(done||!aq_ops[OPS_DEV_START])return done;
 int n=0;
 for(int i=0;i<MRVL_OPS_SIZE/8;i++){
  if(aq_ops[i]==FC_SET_ADDR){__atomic_store_n(&aq_ops[i],(u64)fc_set,__ATOMIC_RELEASE);n|=1;}
  else if(aq_ops[i]==FC_GET_ADDR){__atomic_store_n(&aq_ops[i],(u64)fc_get,__ATOMIC_RELEASE);n|=2;}
 }
 return done=n==3;
}
/* Every tick of the cage: 1 written, 0 nothing to do (no enabled MAC with link, or this link already has it), -9 port not running,
 * -15/-7 PP2 gate (the next tick tries again), -8 read back differently (not tried again on this link) */
static int cage_pause(int port){
 volatile u32 *g;int link,r;
 if(port<1||port>4)return -9;
 if(!port_started(port)||!(g=gmac_of(port))){fc_seen[port]=0;return -9;}
 fc_cage[port]=1;fc_hook();
 link=fc_link(g);
 if(!link||link==fc_seen[port]){fc_seen[port]=(u8)link;return 0;}
 if((r=mg_enter()))return r;
 r=fc_write(port,g,link);
 fc_bad[port]=r<0;
 mg_leave();
 fc_seen[port]=(u8)link;
 return r;
}
static int mac_port_of(const char *ndev){
 for(int p=1;ndev[0]&&p<=4;p++){
  const char *nm=(const char *)pp2_port_of(p);
  if(!nm)continue;
  nm+=PP2_PORT_NAME_OFF;
  int i=0;while(i<16&&nm[i]&&nm[i]==ndev[i])i++;
  if(i<16&&!nm[i]&&!ndev[i])return p;
 }
 return 0;
}
#ifdef XGS_AGENT_SFP
int xgssfp_copper(char *,int);
int hw_netdev(const char *mac,char *ndev,int *speed);
int hw_mac_link(const char *mac,char *ndev){
 int speed;
 if(hw_netdev(mac,ndev,&speed))return -1;
 return mac_link(mac_port_of(ndev));
}
int hw_mac_mode(const char *ndev,int sgmii){return mac_mode(mac_port_of(ndev),sgmii);}
int hw_mac_sgmii(const char *ndev){return mac_sgmii(mac_port_of(ndev));}
int hw_cage_pause(const char *mac,char *ndev){
 int speed;
 if(hw_netdev(mac,ndev,&speed))return -1;
 return cage_pause(mac_port_of(ndev));
}
#endif
static void mac_dump(int fd){
 char line[640];int len;
 for(int p=1;p<=4;p++){
  volatile u32 *g=port_started(p)?gmac_of(p):0;
  if(!g)continue;
  struct mac_err *e=&mac_err[p];int on=-1;
  len=snprintf(line,sizeof(line),"MAC port=%d ndev=%s ctrl0=%04x ctrl2=%04x an=%04x status=%04x switches=%lu fail=%d reg=%02x want=%04x got=%04x reset_us=%u\n",p,
   (const char *)pp2_port_of(p)+PP2_PORT_NAME_OFF,g[GMAC_CTRL0/4],g[GMAC_CTRL2/4],g[GMAC_AN/4],g[GMAC_STATUS0/4],xgsproto_mac_switches[p],
   e->step,e->reg,e->want,e->got,e->reset_us);
  write(fd,line,len);
  if(!fc_cage[p])continue;
  on=fc_link(g);
  len=snprintf(line,sizeof(line),"PAUSE port=%d link=%d rx=%d want=%d sets=%lu failed=%lu\n",p,on,fc_on(p,g,on),!fc_off[p],xgsproto_pause_sets[p],xgsproto_pause_failed[p]);
  write(fd,line,len);
 }
#ifdef XGS_AGENT_SFP
 len=xgssfp_copper(line,sizeof(line));if(len>0)write(fd,line,len);
#endif
}
