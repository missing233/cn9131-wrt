/* Vendor library binding for the SFP service inside agent.so (sfp.c, XGS_SFP_LAZY).
 * agent.so is LD_PRELOADed and must not add DT_NEEDED entries, so librt, libgpiod and
 * libsbsp are opened on the first hardware access. libsbsp uses libgpiod/librt symbols
 * without declaring them, hence RTLD_GLOBAL for those two; appending to the global scope
 * never rebinds a symbol USFP already resolved. A failed bind is permanent. */
extern void *dlopen(const char *,int);
extern void *dlsym(void *,const char *);
#define SFPDL_NOW 2
#define SFPDL_GLOBAL 0x100
enum { F_MOPEN, F_MRD, F_MWR, F_MRDD, F_MWRD, F_POPEN, F_PGET, F_PCLOSE, F_MRD45, F_MWR45,
       F_GOPEN, F_GLINE, F_GREQ, F_GREL, F_GCLOSE, F_N };
static void *sfpdl_fn[F_N];
static int sfpdl_state;                       /* 0 untried, 1 bound, -1 failed */
static int sfpdl_bind(void){
 if(sfpdl_state)return sfpdl_state>0?0:-1;
 static const char *const sbsp[]={"xgs_mdio_open","xgs_mdio_read_switch","xgs_mdio_write_switch",
  "xgs_mdio_read_switch_dev","xgs_mdio_write_switch_dev","xgs_plt_open","xgs_plt_get","xgs_plt_close",
  "xgs_mdio_read45","xgs_mdio_write45"};
 static const char *const gpiod[]={"gpiod_chip_open_by_number","gpiod_chip_get_line",
  "gpiod_line_request_output","gpiod_line_release","gpiod_chip_close"};
 sfpdl_state=-1;
 if(!dlopen("librt.so.1",SFPDL_NOW|SFPDL_GLOBAL))return -1;
 void *g=dlopen("libgpiod.so.2",SFPDL_NOW|SFPDL_GLOBAL);if(!g)return -1;
 void *s=dlopen("libsbsp.so.1",SFPDL_NOW);if(!s)return -1;
 for(int i=0;i<10;i++)if(!(sfpdl_fn[F_MOPEN+i]=dlsym(s,sbsp[i])))return -1;
 for(int i=0;i<5;i++)if(!(sfpdl_fn[F_GOPEN+i]=dlsym(g,gpiod[i])))return -1;
 sfpdl_state=1;return 0;
}
typedef unsigned char sfpdl_u8; typedef unsigned short sfpdl_u16;
static void *xgs_mdio_open(unsigned int bus){
 return sfpdl_bind()?0:((void *(*)(unsigned int))sfpdl_fn[F_MOPEN])(bus);}
static int xgs_mdio_read_switch(void *m,sfpdl_u8 a,sfpdl_u8 p,sfpdl_u8 r,sfpdl_u16 *v){
 return sfpdl_bind()?-1:((int (*)(void *,sfpdl_u8,sfpdl_u8,sfpdl_u8,sfpdl_u16 *))sfpdl_fn[F_MRD])(m,a,p,r,v);}
static int xgs_mdio_write_switch(void *m,sfpdl_u8 a,sfpdl_u8 p,sfpdl_u8 r,sfpdl_u16 v){
 return sfpdl_bind()?-1:((int (*)(void *,sfpdl_u8,sfpdl_u8,sfpdl_u8,sfpdl_u16))sfpdl_fn[F_MWR])(m,a,p,r,v);}
static int xgs_mdio_read_switch_dev(void *m,sfpdl_u8 a,sfpdl_u8 p,sfpdl_u8 d,sfpdl_u16 r,sfpdl_u16 *v){
 return sfpdl_bind()?-1:((int (*)(void *,sfpdl_u8,sfpdl_u8,sfpdl_u8,sfpdl_u16,sfpdl_u16 *))sfpdl_fn[F_MRDD])(m,a,p,d,r,v);}
static int xgs_mdio_write_switch_dev(void *m,sfpdl_u8 a,sfpdl_u8 p,sfpdl_u8 d,sfpdl_u16 r,sfpdl_u16 v){
 return sfpdl_bind()?-1:((int (*)(void *,sfpdl_u8,sfpdl_u8,sfpdl_u8,sfpdl_u16,sfpdl_u16))sfpdl_fn[F_MWRD])(m,a,p,d,r,v);}
static int xgs_mdio_read45(void *m,sfpdl_u8 a,sfpdl_u8 d,sfpdl_u16 r,sfpdl_u16 *v){
 return sfpdl_bind()?-1:((int (*)(void *,sfpdl_u8,sfpdl_u8,sfpdl_u16,sfpdl_u16 *))sfpdl_fn[F_MRD45])(m,a,d,r,v);}
static int xgs_mdio_write45(void *m,sfpdl_u8 a,sfpdl_u8 d,sfpdl_u16 r,sfpdl_u16 v){
 return sfpdl_bind()?-1:((int (*)(void *,sfpdl_u8,sfpdl_u8,sfpdl_u16,sfpdl_u16))sfpdl_fn[F_MWR45])(m,a,d,r,v);}
static void *xgs_plt_open(int k){
 return sfpdl_bind()?0:((void *(*)(int))sfpdl_fn[F_POPEN])(k);}
static const char *xgs_plt_get(void *h,const char *key){
 return sfpdl_bind()?0:((const char *(*)(void *,const char *))sfpdl_fn[F_PGET])(h,key);}
static void xgs_plt_close(void *h){
 if(!sfpdl_bind())((void (*)(void *))sfpdl_fn[F_PCLOSE])(h);}
static void *gpiod_chip_open_by_number(unsigned int n){
 return sfpdl_bind()?0:((void *(*)(unsigned int))sfpdl_fn[F_GOPEN])(n);}
static void *gpiod_chip_get_line(void *c,unsigned int l){
 return sfpdl_bind()?0:((void *(*)(void *,unsigned int))sfpdl_fn[F_GLINE])(c,l);}
static int gpiod_line_request_output(void *l,const char *who,int v){
 return sfpdl_bind()?-1:((int (*)(void *,const char *,int))sfpdl_fn[F_GREQ])(l,who,v);}
static void gpiod_line_release(void *l){
 if(!sfpdl_bind())((void (*)(void *))sfpdl_fn[F_GREL])(l);}
static void gpiod_chip_close(void *c){
 if(!sfpdl_bind())((void (*)(void *))sfpdl_fn[F_GCLOSE])(c);}
