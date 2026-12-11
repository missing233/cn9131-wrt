/* Port LEDs over the control channel ("call xgsasic_led <int>"); runs in USFP's control thread: no
 * allocation, bounded waits, all hardware via libsbsp. Argument bits 7:0 target, 15:8 op, 31:16
 * value, 39:32 extra. Only the LED registers are written (88E6193X port reg 0x16 pointer 0, AQR412C
 * MMD 0x1E 0xC430-0xC437). */
typedef unsigned short u16;
typedef unsigned long size_t;
struct timespec { long tv_sec, tv_nsec; };
typedef struct lua_State lua_State;

extern void *xgs_mdio_open(unsigned int) __attribute__((weak));
extern int xgs_mdio_read_switch_led(void *, unsigned char, unsigned char, unsigned char, u16 *) __attribute__((weak));
extern int xgs_mdio_write_switch_led(void *, unsigned char, unsigned char, unsigned char, u16) __attribute__((weak));
extern int xgs_mdio_read45(void *, unsigned char, unsigned char, u16, u16 *) __attribute__((weak));
extern int xgs_mdio_write45(void *, unsigned char, unsigned char, u16, u16) __attribute__((weak));
extern int mq_open(const char *, int, ...) __attribute__((weak));
extern int mq_send(int, const char *, size_t, unsigned int) __attribute__((weak));
extern int mq_close(int) __attribute__((weak));
extern int snprintf(char *, size_t, const char *, ...);
extern int usleep(unsigned int);
extern int *__errno_location(void);
extern long long strtoll(const char *, char **, int);
void asic_cut_yield(void);	/* asic_hw.c: the switch bus is the STP cut's while one is pending */
/* weak: present only when loaded from the NPU's lua for bench tests */
extern const char *lua_tolstring(lua_State *, int, size_t *) __attribute__((weak));
extern void lua_pushinteger(lua_State *, long long) __attribute__((weak));
extern void lua_pushcclosure(lua_State *, int (*)(lua_State *), int) __attribute__((weak));
extern int luaL_error(lua_State *, const char *, ...) __attribute__((weak));

#define O_WRONLY	01
#define O_NONBLOCK	04000
#define EAGAIN		11
#define SMI_ADDR	2	/* 88E6193X on NPU MDIO bus 0 (board: mdio22:0:2) */
#define AQR_BUS		1	/* AQR412C on NPU MDIO bus 1 (board: mdio45:1:0..3) */
#define AQR_MMD		0x1e

enum {
	OP_VERSION = 0,		/* -> library version */
	OP_VENDOR_SET = 1,	/* value = left | right<<4: "ledset <phy> <l> <r>" */
	OP_VENDOR_IDENTIFY = 2,	/* value = seconds (0 = stop): "ledidentify <phy> <s>" */
	OP_SW_READ = 3,		/* 88E6193X port LED control pointer 0 -> value */
	OP_SW_WRITE = 4,	/* value (0..0xff) -> pointer 0, read back */
	OP_AQR_READ = 5,	/* extra = 0,1,2,7 -> 1E.C430+extra */
	OP_AQR_WRITE = 6,	/* value -> 1E.C430+extra, read back */
	OP_SLEEP = 7,		/* value = milliseconds (<= 1000) */
};
#define VERSION 1

#define E_ARG	(-1)
#define E_OPEN	(-2)
#define E_IO	(-3)
#define E_BUSY	(-4)	/* vendor queue full for > 1 s */
#define E_MQ	(-5)	/* vendor queue missing (xgs-sff-event not running) */
#define E_VERIFY (-6)

static void *mdio_sw, *mdio_aqr;	/* opened once, kept for the life of the process */

static int sw(void) { if (!mdio_sw) mdio_sw = xgs_mdio_open(0); return mdio_sw ? 0 : E_OPEN; }
static int aqr(void) { if (!mdio_aqr) mdio_aqr = xgs_mdio_open(AQR_BUS); return mdio_aqr ? 0 : E_OPEN; }

static long vendor(const char *fmt, int phy, int a, int b)
{
	char buf[64];
	int n = snprintf(buf, sizeof(buf), fmt, phy, a, b);
	int q = mq_open("/xgs_sff_event", O_WRONLY | O_NONBLOCK);
	long rc = 0;

	if (q == -1)
		return E_MQ;
	/* depth 10, drained by xgs-sff-event every 200 ms: retry for up to 1 s */
	for (int i = 0;; i++) {
		if (mq_send(q, buf, (size_t)n + 1, 0) == 0)
			break;
		if (*__errno_location() != EAGAIN || i >= 50) {
			rc = *__errno_location() == EAGAIN ? E_BUSY : E_IO;
			break;
		}
		usleep(20000);
	}
	mq_close(q);
	return rc;
}

/* the vendor queue for the SFP service's lamp takeover */
long xgs_led_vendor(const char *fmt, int phy, int a, int b) { return vendor(fmt, phy, a, b); }

static int aqr_reg(int extra, u16 *reg)
{
	if (extra != 0 && extra != 1 && extra != 2 && extra != 7)
		return E_ARG;
	*reg = (u16)(0xc430 + extra);
	return 0;
}

long xgsasic_led(long arg)
{
	int t = (int)(arg & 0xff), op = (int)((arg >> 8) & 0xff);
	int value = (int)((arg >> 16) & 0xffff), extra = (int)((arg >> 32) & 0xff);
	u16 d, reg;
	int rc;

	if (arg < 0 || (arg >> 40))
		return E_ARG;
	switch (op) {
	case OP_VERSION:
		return VERSION;
	case OP_VENDOR_SET:
		if (t > 31 || (value & 0xf) > 3 || ((value >> 4) & 0xf) > 4 || (value >> 8))
			return E_ARG;
		return vendor("ledset %d %d %d", t, value & 0xf, (value >> 4) & 0xf);
	case OP_VENDOR_IDENTIFY:
		if (t > 31 || value > 3600)
			return E_ARG;
		return vendor("ledidentify %d %d", t, value, 0);
	case OP_SW_READ:
	case OP_SW_WRITE:
		if (t < 1 || t > 10 || (op == OP_SW_WRITE && value > 0xff))
			return E_ARG;
		if ((rc = sw()))
			return rc;
		if (op == OP_SW_WRITE) {
			asic_cut_yield();
			if (xgs_mdio_write_switch_led(mdio_sw, SMI_ADDR, (unsigned char)t, 0, (u16)value) < 0)
				return E_IO;
			usleep(1000);
		}
		asic_cut_yield();
		if (xgs_mdio_read_switch_led(mdio_sw, SMI_ADDR, (unsigned char)t, 0, &d) < 0)
			return E_IO;
		if (op == OP_SW_WRITE && (d & 0xff) != value)
			return E_VERIFY;
		return d;
	case OP_AQR_READ:
	case OP_AQR_WRITE:
		if (t > 3 || aqr_reg(extra, &reg))
			return E_ARG;
		if ((rc = aqr()))
			return rc;
		if (op == OP_AQR_WRITE && xgs_mdio_write45(mdio_aqr, (unsigned char)t, AQR_MMD, reg, (u16)value) < 0)
			return E_IO;
		if (xgs_mdio_read45(mdio_aqr, (unsigned char)t, AQR_MMD, reg, &d) < 0)
			return E_IO;
		if (op == OP_AQR_WRITE && d != value)
			return E_VERIFY;
		return d;
	case OP_SLEEP:
		if (value > 1000)
			return E_ARG;
		usleep((unsigned int)value * 1000);
		return 0;
	}
	return E_ARG;
}

/* bench test entry: lua -e 'f=package.loadlib("/tmp/agent.so","luaopen_asic_led")() print(f("0x100"))' */
static int lua_call_led(lua_State *L)
{
	const char *s = lua_tolstring(L, 1, 0);
	char *end;
	long long v;

	if (!s)
		return luaL_error(L, "argument must be an integer string");
	v = strtoll(s, &end, 0);
	if (!*s || *end)
		return luaL_error(L, "argument must be an integer string");
	lua_pushinteger(L, xgsasic_led((long)v));
	return 1;
}

int luaopen_asic_led(lua_State *L)
{
	if (!lua_pushcclosure)
		return 0;
	lua_pushcclosure(L, lua_call_led, 0);
	return 1;
}
