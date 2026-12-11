/* SFP pure logic: SFF-8472 parsing that never rejects a module, candidate (C_MODE, AN) list, and
 * the per-port adaptive state machine. */
#ifndef SFP_CORE_H
#define SFP_CORE_H
typedef unsigned char u8;
typedef unsigned short u16;

/* 88E6393X port status register 0x00 C_MODE values (Linux port.h). */
#define CMODE_1000BASEX 0x9
#define CMODE_SGMII     0xa
#define CMODE_2500BASEX 0xb

enum { KIND_NONE, KIND_UNKNOWN, KIND_FIBER, KIND_PON, KIND_BIDI, KIND_COPPER, KIND_FIBER_2G5, KIND_100M,
 KIND_FIBER_10G, KIND_CABLE_10G, KIND_COPPER_10G };
static const char *const kind_names[]={"none","unknown","fiber","pon-onu","bidi","copper","fiber-2.5g","100m",
 "fiber-10g","cable-10g","copper-10g"};
enum { CFG_AUTO=0, CFG_ON=1, CFG_OFF=2 };                 /* an */
enum { IF_AUTO=0, IF_1000X=1, IF_SGMII=2, IF_2500X=3 };    /* serdes */
enum { TX_AUTO=0, TX_NEVER=1, TX_VENDOR=2 };               /* tx_disable policy */
static const char *const if_names[]={"auto","1000base-x","sgmii","2500base-x"};
static const char *const an_names[]={"auto","on","off"};
static const char *const tx_names[]={"auto","never","vendor"};

struct sfp_info {
 int valid;                 /* A0 read and identifier is SFP/SFP+ (0x03) */
 u8 id, connector, comp[8], br_nom, length[6], ext, diag, enh, sff8472;   /* length: A0 bytes 14-19, ext: byte 36 */
 int wavelength;
 char vendor[17], pn[17], rev[5], sn[17], date[9];
 int cc_base, cc_ext;       /* 1 ok, 0 bad */
 int ddm, ext_cal, a2_ok, cc_dmi;
 int temp, vcc, bias, txp, rxp; /* 1/256 C, 100 uV, 2 uA, 0.1 uW, 0.1 uW (after calibration) */
 int kind, quirk_2500;
 /* copper SFP PHY (I2C 0x56), -1 unknown */
 long phy_id; int phy_mode;
};

static int sfp_sum(const u8 *p,int from,int to){int s=0;for(int i=from;i<=to;i++)s+=p[i];return s&0xff;}
static int sfp_allsame(const u8 *p,int from,int to,u8 v){for(int i=from;i<=to;i++)if(p[i]!=v)return 0;return 1;}
static void sfp_str(char *d,const u8 *s,int n){
 int k=0;for(int i=0;i<n;i++){u8 c=s[i];d[k++]=(c>0x20&&c<0x7f&&c!='='&&c!='"'&&c!='\\')?(char)c:'_';}
 while(k>0&&d[k-1]=='_')k--;d[k]=0;
}
static int sfp_lower(int c){return c>='A'&&c<='Z'?c+32:c;}
static int sfp_has(const char *s,const char *w){
 for(;*s;s++){int i=0;while(w[i]&&sfp_lower(s[i])==sfp_lower(w[i]))i++;if(!w[i])return 1;}
 return 0;
}
static int sfp_eq(const char *a,const char *b){while(*a&&*a==*b){a++;b++;}return *a==*b;}
static int sfp_prefix(const char *s,const char *p){while(*p){if(*s++!=*p++)return 0;}return 1;}

/* PON ONU sticks run an ONU behind the SFP interface: a TX_DISABLE pulse resets the stick or makes
 * it deregister from the OLT, so their TX stays enabled while the port is down. A stick is known by
 * name only: an entry below, or "ONU"/"PON" in the vendor name or PN. Compliance codes cannot tell:
 * BASE-PX (byte 6 bit 7) is the EPON optics class that plain PX10/PX20 transceivers declare too,
 * while sticks declare 1000BASE-LX, 10GBASE-LR or nothing. Vendor is exact, PN a prefix.
 * q2500: Linux drivers/net/phy/sfp.c quirk, the host side runs 2500BASE-X although the EEPROM
 * says 1000BASE-X. */
static const struct { const char *vendor,*pn; int q2500; } sfp_sticks[]={
 {"ALCATELLUCENT","G010SP",1},{"ALCATELLUCENT","3FE46541AA",1},{"HUAWEI","MA5671A",1},
 {"Lantech","8330-262D-E",1},{"FS","GPON-ONU-34-20BI",1},
 {"HALNy","HL-GSFP",0},{"UBNT","UF-INSTANT",0},
 {"ODI","DFP34X2C2",0},{"ODI","DFP-34X-2C2",0},{"CIGE","XE-99S",0},
};

/* IEEE754 single from 4 big-endian bytes (A2 external calibration). */
static float sfp_f32(const u8 *p){union{unsigned u;float f;}x;x.u=(unsigned)p[0]<<24|(unsigned)p[1]<<16|(unsigned)p[2]<<8|p[3];return x.f;}
static int sfp_s16(const u8 *p){int v=p[0]<<8|p[1];return v>=0x8000?v-0x10000:v;}
static int sfp_u16(const u8 *p){return p[0]<<8|p[1];}
static int sfp_slope(const u8 *p,int adc,int off){ /* unsigned fixed 8.8 slope, signed offset */
 long v=((long)(p[0]<<8|p[1])*adc)/256+off;return (int)v;
}

/* Parse A0 (256 bytes) and, when present, A2 (256 bytes). Never fails.
 * sfpp: the cage is SFP+ (10GBASE-R), so 10G Ethernet modules get their own kinds. */
static void sfp_parse(struct sfp_info *s,const u8 *a0,const u8 *a2,int sfpp){
 long phy=s->phy_id;int pm=s->phy_mode;
 for(unsigned i=0;i<sizeof(*s);i++)((u8 *)s)[i]=0;
 s->phy_id=phy;s->phy_mode=pm;
 s->id=a0[0];s->connector=a0[2];
 for(int i=0;i<8;i++)s->comp[i]=a0[3+i];
 s->br_nom=a0[12];for(int i=0;i<6;i++)s->length[i]=a0[14+i];
 s->ext=a0[36];
 s->wavelength=a0[60]<<8|a0[61];
 sfp_str(s->vendor,a0+20,16);sfp_str(s->pn,a0+40,16);sfp_str(s->rev,a0+56,4);
 sfp_str(s->sn,a0+68,16);sfp_str(s->date,a0+84,8);
 s->diag=a0[92];s->enh=a0[93];s->sff8472=a0[94];
 s->cc_base=sfp_sum(a0,0,62)==a0[63] && !sfp_allsame(a0,0,62,0);
 s->cc_ext=sfp_sum(a0,64,94)==a0[95];
 /* 0x03 = SFP/SFP+; accept 0x0b (DWDM SFP) and unknown-but-programmed too
  * (rewritten ONU sticks sometimes carry 0x00): the module is used anyway. */
 s->valid=!(sfp_allsame(a0,0,95,0xff)||sfp_allsame(a0,0,95,0));
 s->ddm=(s->diag&0x40)!=0;s->ext_cal=(s->diag&0x10)!=0;
 if(s->ddm&&a2&&!sfp_allsame(a2,96,105,0xff)){
  s->a2_ok=1;s->cc_dmi=sfp_sum(a2,0,94)==a2[95];
  int t=sfp_s16(a2+96),v=sfp_u16(a2+98),b=sfp_u16(a2+100),tx=sfp_u16(a2+102),rx=sfp_u16(a2+104);
  if(s->ext_cal){
   /* SFF-8472 9.3 external calibration constants A2 56..91 */
   float r=sfp_f32(a2+56)*rx*rx*rx*rx+sfp_f32(a2+60)*rx*rx*rx+sfp_f32(a2+64)*rx*rx+sfp_f32(a2+68)*rx+sfp_f32(a2+72);
   rx=r<0?0:r>65535?65535:(int)(r+0.5f);
   b=sfp_slope(a2+76,b,sfp_s16(a2+78));tx=sfp_slope(a2+80,tx,sfp_s16(a2+82));
   t=sfp_slope(a2+84,t,sfp_s16(a2+86));v=sfp_slope(a2+88,v,sfp_s16(a2+90));
  }
  s->temp=t;s->vcc=v;s->bias=b;s->txp=tx;s->rxp=rx;
 }
 u8 e1g=s->comp[3],eth10g=s->comp[0];
 int stick=sfp_has(s->vendor,"ONU")||sfp_has(s->vendor,"PON")||sfp_has(s->pn,"ONU")||sfp_has(s->pn,"PON");
 for(unsigned i=0;i<sizeof(sfp_sticks)/sizeof(sfp_sticks[0]);i++)
  if(sfp_eq(s->vendor,sfp_sticks[i].vendor)&&sfp_prefix(s->pn,sfp_sticks[i].pn)){stick=1;s->quirk_2500=sfp_sticks[i].q2500;}
 if(!s->valid)s->kind=KIND_UNKNOWN;
 else if(stick)s->kind=KIND_PON;
 /* SFP+ cable technology (byte 8); 10GBASE-T by SFF-8024 code 0x16/0x1c or RJ45 at 10 GBd, before
  * the optics bits because 10GBASE-T modules commonly declare 10GBASE-SR */
 else if(sfpp&&s->comp[5]&0x0c)s->kind=KIND_CABLE_10G;
 else if(sfpp&&(s->ext==0x16||s->ext==0x1c||(s->connector==0x22&&s->br_nom>=100)))s->kind=KIND_COPPER_10G;
 else if(sfpp&&s->comp[0]&0xf0)s->kind=KIND_FIBER_10G;
 else if(e1g&0x08)s->kind=KIND_COPPER;
 else if(e1g&0xc0)s->kind=KIND_BIDI;     /* BASE-BX10, BASE-PX: single-fibre optics */
 else if(e1g&0x07)s->kind=KIND_FIBER;
 else if(e1g&0x30||(s->br_nom>0&&s->br_nom<=3))s->kind=KIND_100M;
 else if(s->br_nom>=0x19&&s->br_nom<=0x20&&!(eth10g&0xf0))s->kind=KIND_FIBER_2G5;
 else s->kind=KIND_UNKNOWN;
}

/* 88E1111 copper SFP PHY: ID 0x01410cc0/mask fff0; HWCFG mode reg 27 bits 3:0. */
#define PHY_88E1111(id) (((id)&0xfffffff0L)==0x01410cc0L)

struct cand { u8 cmode, an; };
#define NCAND 6
#define SUP_2500X 1
#define SUP_SGMII 2
#define SUP_1000X 4
/* Host interfaces the module declares (SFF-8472 compliance codes and rate, as Linux sfp_parse_support
 * reads them). 1000BASE-T and 2.5GBASE-T mean a copper line that also runs at lower rates: SGMII and
 * 1000BASE-X on the host side. Nothing declared: 1000BASE-X. kind is not looked at, except that a PON
 * stick keeps its one interface. */
static int sfp_support(const struct sfp_info *s){
 int m=0,t=(s->comp[3]&0x08)||s->ext==0x1e;
 if(s->quirk_2500)return SUP_2500X;
 if(s->kind==KIND_PON)return SUP_1000X;
 if((s->br_nom>=0x19&&s->br_nom<=0x20&&!(s->comp[0]&0xf0))||s->ext==0x1e)m|=SUP_2500X;
 if(t)m|=SUP_SGMII|SUP_1000X;
 if(!m||(s->comp[3]&0xf7))m|=SUP_1000X;
 return m;
}
/* both: under AN auto try the other AN setting too */
static int cand_add(struct cand *c,int n,u8 cmode,int cfg_an,int an_seen,int off_first,int both){
 if(cfg_an==CFG_ON||(cfg_an==CFG_AUTO&&an_seen)){c[n].cmode=cmode;c[n++].an=1;return n;}
 if(cfg_an==CFG_OFF){c[n].cmode=cmode;c[n++].an=0;return n;}
 c[n].cmode=cmode;c[n++].an=!off_first;
 if(both){c[n].cmode=cmode;c[n++].an=off_first;}
 return n;
}
/* Candidate (C_MODE, AN) list for one module under the configured overrides.
 * Returns the count; index 0 is tried first. Every module gets the same order over the interfaces it
 * declares, fastest first; which one runs is decided by the link (sm_step). A copper module whose
 * host side changes with the line rate is found again the same way after the link drops.
 * an_seen: the interfaces (SUP_*) this module has linked on with AN on. A partner that negotiates must never be left
 * forced (some ONU sticks stop accepting frames when they start up against a forced link), so it
 * gets no AN-off candidate on that interface under AN auto. */
static int sfp_candidates(const struct sfp_info *s,int cfg_if,int cfg_an,int an_seen,struct cand *c){
 int n=0,sup=cfg_if==IF_SGMII?SUP_SGMII:cfg_if==IF_2500X?SUP_2500X:cfg_if==IF_1000X?SUP_1000X:sfp_support(s);
 /* the module PHY says which host interface it runs, when it could be read */
 if(cfg_if==IF_AUTO&&PHY_88E1111(s->phy_id)&&s->phy_mode>=0){
  int m=s->phy_mode&0xf;
  if(m==0x8){c[n].cmode=CMODE_1000BASEX;c[n++].an=1;}
  else if(m==0xc){c[n].cmode=CMODE_1000BASEX;c[n++].an=0;}
  else {c[n].cmode=CMODE_SGMII;c[n++].an=1;}
  if(cfg_an!=CFG_AUTO)c[0].an=cfg_an==CFG_ON;
  return n;
 }
 /* AN auto: PON sticks and 2500BASE-X most often run without AN: off first */
 if(sup&SUP_2500X)n=cand_add(c,n,CMODE_2500BASEX,cfg_an,an_seen&SUP_2500X,1,1);
 /* SGMII without in-band signalling carries no speed: forced only when it is the configured interface */
 if(sup&SUP_SGMII)n=cand_add(c,n,CMODE_SGMII,cfg_an,an_seen&SUP_SGMII,0,cfg_if==IF_SGMII);
 if(sup&SUP_1000X)n=cand_add(c,n,CMODE_1000BASEX,cfg_an,an_seen&SUP_1000X,s->kind==KIND_PON,1);
 return n;
}

/* TX_DISABLE: keep the laser on (hold the pin) for PON ONU sticks, which reset
 * or deregister from the OLT on every TX_DISABLE pulse (vendor NetAgent pulses
 * it on every x86 admin down/up of PortF1/F2). */
static int sfp_tx_hold(const struct sfp_info *s,int present,int policy){
 if(policy==TX_NEVER)return 1;
 if(policy==TX_VENDOR||!present)return 0;
 return s->kind==KIND_PON;
}

#define DWELL_AN_MS   3000   /* AN on: generous for slow AN partners */
#define DWELL_NOAN_MS 2000
#define DWELL_MAX_MS  10000
#define SETTLE_MS     1500   /* after insertion: module power-up, EEPROM read */
#define HOLDDOWN_MS   10000  /* after a link loss: stay on the good candidate (ONU reboot) */
struct sm {
 int present, link, ncand, idx, locked, switches, rounds;
 long t_change, t_down;
 struct cand cand[NCAND];
};
/* Returns 1 when the hardware must be (re)programmed to cand[idx]. signal: the SERDES is in sync, the
 * partner is sending. Candidates rotate only while the partner sends and the link stays down; with
 * no signal there is nothing to judge a mode by, and a partner still starting up must not meet a
 * mode switched to on a timer. A locked link whose partner went silent (module reset) goes back
 * to cand[0] at once, so the partner starts up against the preferred mode. */
static int sm_step(struct sm *m,long now,int present,int link,int signal){
 int act=0;
 if(present!=m->present){
  m->present=present;m->locked=0;m->switches=0;m->rounds=0;m->t_change=now;m->link=0;
  if(present){m->idx=0;m->t_change=now+SETTLE_MS;act=1;}
  return act;
 }
 if(!present||m->ncand<=0)return 0;
 if(link){
  if(!m->link){m->locked=1;m->rounds=0;}
  m->link=1;return 0;
 }
 if(m->link){m->link=0;m->t_down=now;m->t_change=now+(m->locked?HOLDDOWN_MS:0);}
 if(!signal){
  if(m->locked&&m->idx!=0){m->idx=0;m->locked=0;m->switches++;m->t_change=now;return 1;}
  if(m->t_change<now)m->t_change=now;
  return 0;
 }
 if(m->ncand<2||now<m->t_change)return 0;
 int dwell=m->cand[m->idx].an?DWELL_AN_MS:DWELL_NOAN_MS;
 for(int r=0;r<m->rounds&&dwell<DWELL_MAX_MS;r++)dwell*=2;
 if(dwell>DWELL_MAX_MS)dwell=DWELL_MAX_MS;
 if(now-m->t_change<dwell)return 0;
 m->idx=(m->idx+1)%m->ncand;if(m->idx==0&&m->rounds<8)m->rounds++;
 m->switches++;m->t_change=now;m->locked=0;
 return 1;
}
#endif
