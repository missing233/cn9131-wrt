#include "sfp_speed.h"
#include <stdio.h>
#include <string.h>

#define BASE_S    3.0   /* the 10G step reaches the NPU in ~1 s; pport sends only the latest queued request */
#define DWELL_S   5.0   /* manual AN probing: the host link follows a request within 3 s */
#define DWELL_MAX 60.0  /* doubled each round: GPON sticks link 1.5-16 s after the NPU reconfigured */
#define ECHO_S    3.0   /* after a request the x86 readback echoes it (pport cache, 1 s NPU poll) */

/* Linux 6.6 drivers/net/phy/sfp.c: T_START_UP, T_START_UP_BAD_GPON */
#define T_START_UP          0.3
#define T_START_UP_BAD_GPON 60.0

/* Linux 6.6.116 drivers/net/phy/sfp.c sfp_quirks[] (lines 441-497), same order and match rule.
 * Fixups that only touch TX_FAULT/LOS handling or PHY access have no effect here. */
enum { QM_NONE, QM_2500BASEX, QM_OEM_2_5G, QM_UBNT_UF_INSTANT };
enum { QF_NONE, QF_IGNORE_TX_FAULT, QF_LONG_STARTUP, QF_FS_10GT, QF_HALNY_GSFP, QF_ROLLBALL, QF_ROLLBALL_CC };
static const struct { const char *vendor, *part; unsigned char modes, fixup; } QUIRKS[] = {
	{ "ALCATELLUCENT", "G010SP", QM_2500BASEX, QF_IGNORE_TX_FAULT },
	{ "ALCATELLUCENT", "3FE46541AA", QM_2500BASEX, QF_LONG_STARTUP },
	{ "FS", "SFP-10G-T", QM_NONE, QF_FS_10GT },
	{ "FS", "GPON-ONU-34-20BI", QM_2500BASEX, QF_IGNORE_TX_FAULT },
	{ "HALNy", "HL-GSFP", QM_NONE, QF_HALNY_GSFP },
	{ "HG GENUINE", "MXPD-483II", QM_2500BASEX, QF_NONE },
	{ "HUAWEI", "MA5671A", QM_2500BASEX, QF_IGNORE_TX_FAULT },
	{ "FS", "SFP-2.5G-T", QM_OEM_2_5G, QF_NONE },
	{ "Lantech", "8330-262D-E", QM_2500BASEX, QF_NONE },
	{ "UBNT", "UF-INSTANT", QM_UBNT_UF_INSTANT, QF_NONE },
	{ "Walsun", "HXSX-ATRC-1", QM_NONE, QF_FS_10GT },
	{ "Walsun", "HXSX-ATRI-1", QM_NONE, QF_FS_10GT },
	{ "OEM", "SFP-GE-T", QM_NONE, QF_IGNORE_TX_FAULT },
	{ "OEM", "SFP-10G-T", QM_NONE, QF_ROLLBALL_CC },
	{ "OEM", "SFP-2.5G-T", QM_OEM_2_5G, QF_NONE },
	{ "OEM", "SFP-2.5G-BX10-D", QM_2500BASEX, QF_NONE },
	{ "OEM", "SFP-2.5G-BX10-U", QM_2500BASEX, QF_NONE },
	{ "OEM", "RTSFP-10", QM_NONE, QF_ROLLBALL_CC },
	{ "OEM", "RTSFP-10G", QM_NONE, QF_ROLLBALL_CC },
	{ "Turris", "RTSFP-10", QM_NONE, QF_ROLLBALL },
	{ "Turris", "RTSFP-10G", QM_NONE, QF_ROLLBALL },
};
#define NQUIRKS (int)(sizeof QUIRKS / sizeof *QUIRKS)

/* sfp_strlen: trailing spaces and NULs do not count */
static size_t field_len(const unsigned char *s, size_t max)
{
	size_t n = 0;
	for (size_t i = 0; i < max; i++) if (s[i] != ' ' && s[i]) n = i + 1;
	return n;
}
static int field_is(const char *q, const unsigned char *s, size_t len) { return strlen(q) == len && !memcmp(q, s, len); }

static int lookup_quirk(const unsigned char *a0)
{
	size_t vs = field_len(a0 + 20, 16), ps = field_len(a0 + 40, 16);
	for (int i = 0; i < NQUIRKS; i++)
		if (field_is(QUIRKS[i].vendor, a0 + 20, vs) && field_is(QUIRKS[i].part, a0 + 40, ps)) return i + 1;
	return 0;
}

const char *spd_quirk_name(int quirk)
{
	static char b[40];
	if (quirk < 1 || quirk > NQUIRKS) return NULL;
	snprintf(b, sizeof b, "%s %s", QUIRKS[quirk - 1].vendor, QUIRKS[quirk - 1].part);
	return b;
}

#define BIT(byte, n) ((a0[byte] >> (n)) & 1)
#define ADD(i) (m->ifaces |= (i), m->speeds |= (i))

/* Linux 6.6.116 drivers/net/phy/sfp-bus.c sfp_parse_support (lines 148-347), with the quirk's
 * EEPROM fixups (extended compliance code) applied first as sfp_sm_mod_probe does */
void spd_parse(const unsigned char a0[128], spd_module *m)
{
	memset(m, 0, sizeof *m);
	m->quirk = lookup_quirk(a0);
	int qm = m->quirk ? QUIRKS[m->quirk - 1].modes : QM_NONE, qf = m->quirk ? QUIRKS[m->quirk - 1].fixup : QF_NONE;
	m->t_start_up = qf == QF_LONG_STARTUP ? T_START_UP_BAD_GPON : T_START_UP;
	unsigned ecc = qf == QF_FS_10GT ? 0x1c : qf == QF_ROLLBALL_CC ? 0x16 : a0[36];

	unsigned br = a0[12], xmax = a0[66], xmin = a0[67], br_min = 0, br_nom = 0, br_max = 0;
	int passive = BIT(8, 2), active = BIT(8, 3);
	if (br) {
		if (br != 255) {
			br_nom = br * 100;
			br_min = br_nom - br * xmin;
			br_max = br_nom + br * xmax;
		} else if (xmax) {
			br_nom = 250 * xmax;
			br_max = br_nom + br_nom * xmin / 100;
			br_min = br_nom - br_nom * xmin / 100;
		}
		if (br_min == br_max && passive) br_min = 0;
	}
	if (a0[3] & 0xf0) ADD(SPD_IF_10GBASER);                      /* 10GBASE-SR/LR/LRM/ER */
	if (a0[6] & 0x07) ADD(SPD_IF_1000BASEX);                     /* 1000BASE-SX/LX/CX */
	if (BIT(6, 3)) { ADD(SPD_IF_1000BASEX); m->ifaces |= SPD_IF_SGMII; }   /* 1000BASE-T */
	int pxbx = BIT(6, 7) || BIT(6, 6);
	if (pxbx && br_min <= 1300 && br_max >= 1200) ADD(SPD_IF_1000BASEX);
	if (BIT(6, 5) || BIT(6, 4)) ADD(SPD_IF_100BASEX);
	if (pxbx && br_nom == 100) ADD(SPD_IF_100BASEX);
	if ((passive || active) && br_nom) {
		if (br_min <= 12000 && br_max >= 10300) ADD(SPD_IF_10GBASER);
		if (br_min <= 3200 && br_max >= 3100) ADD(SPD_IF_2500BASEX);
		if (br_min <= 1300 && br_max >= 1200) ADD(SPD_IF_1000BASEX);
	}
	if (passive && BIT(60, 0)) ADD(SPD_IF_10GBASER);
	if (active && (BIT(60, 0) || BIT(60, 2))) ADD(SPD_IF_10GBASER);
	switch (ecc) {
	case 0x01: if (br_min <= 28000 && br_max >= 25000) ADD(SPD_IF_25GBASER); break;
	case 0x02: ADD(SPD_IF_25GBASER); m->speeds |= SPD_LM_OTHER; break;
	case 0x03: case 0x04: m->speeds |= SPD_LM_OTHER; break;
	case 0x0b: m->speeds |= SPD_LM_OTHER; ADD(SPD_IF_25GBASER); break;
	case 0x0c: case 0x0d: ADD(SPD_IF_25GBASER); break;
	case 0x16: case 0x1c: ADD(SPD_IF_10GBASER); break;
	case 0x1d: ADD(SPD_IF_5GBASER); break;
	case 0x1e: ADD(SPD_IF_2500BASEX); break;
	}
	if (BIT(10, 0) || BIT(10, 2) || BIT(10, 4)) {                /* Fibre Channel 100/200/400 MBytes/s */
		if (br >= 31) ADD(SPD_IF_2500BASEX);
		if (br >= 12) ADD(SPD_IF_1000BASEX);
	}
	if (!m->speeds && br_nom) {
		if (br_min <= 1300 && br_max >= 1200) ADD(SPD_IF_1000BASEX);
		if (br_min <= 3200 && br_max >= 2500) ADD(SPD_IF_2500BASEX);
	}
	m->an = 1;
	switch (qm) {
	case QM_2500BASEX: ADD(SPD_IF_2500BASEX); break;
	case QM_OEM_2_5G: ADD(SPD_IF_2500BASEX); m->an = 0; break;
	/* mainline sfp_quirk_ubnt_uf_instant (after 6.6): link modes and interfaces 1000BASE-X only, with Autoneg */
	case QM_UBNT_UF_INSTANT: m->ifaces = m->speeds = SPD_IF_1000BASEX; m->an = 1; break;
	}
}

/* Linux 6.6.116 drivers/net/phy/phylink.c phylink_sfp_interface_preference (line 3023) */
static const unsigned PREF[] = { SPD_IF_25GBASER, SPD_IF_10GBASER, SPD_IF_5GBASER, SPD_IF_2500BASEX,
                                 SPD_IF_SGMII, SPD_IF_1000BASEX, SPD_IF_100BASEX };

/* the cage's interfaces (no SGMII, no 5GBASE-R; 2500BASE-X only through the NetAgent fix) and the speed
 * of the link modes each one validates (mvpp2 MAC capabilities) */
static unsigned cage_ifaces(int avail2500) { return SPD_IF_10GBASER | SPD_IF_1000BASEX | (avail2500 ? SPD_IF_2500BASEX : 0); }
static int speed_of(unsigned i) { return i == SPD_IF_10GBASER ? 10000 : i == SPD_IF_2500BASEX ? 2500 : 1000; }

/* phylink_sfp_config_optical: the common interfaces must validate some link mode, the preferred one must
 * validate a link mode itself; in-band AN per phylink_pcs_neg_mode (none on 10GBASE-R) */
int spd_select(const spd_module *m, int avail2500, spd_mode *out)
{
	unsigned common = m->ifaces & cage_ifaces(avail2500);
	if (!(common & m->speeds)) return -1;
	for (size_t i = 0; i < sizeof PREF / sizeof *PREF; i++) {
		if (!(common & PREF[i])) continue;
		if (!(m->speeds & PREF[i])) return -1;
		*out = (spd_mode){ speed_of(PREF[i]), PREF[i] == SPD_IF_10GBASER ? 0 : m->an };
		return 0;
	}
	return -1;
}

static void setup(spd_cage *c, const spd_in *in, double now)
{
	snprintf(c->module, sizeof c->module, "%s", in->module);
	c->avail2500 = in->avail2500;
	c->man_speed = in->man_speed; c->man_an = in->man_an;
	spd_parse(in->a0, &c->mod);
	c->ncand = c->idx = c->rounds = c->switches = c->linked = 0;
	c->unsupported = c->capped = 0;
	c->t = now;
	c->t_ready = now + c->mod.t_start_up;
	spd_mode m;
	if (in->man_speed) {
		/* 2500 without the NetAgent fix is not sent */
		c->capped = in->man_speed == 2500 && !in->avail2500;
		if (c->capped) return;
		if (in->man_speed == 10000 || in->man_an) c->cand[c->ncand++] = (spd_mode){ in->man_speed, in->man_speed != 10000 && in->man_an == 1 };
		else { c->cand[c->ncand++] = (spd_mode){ in->man_speed, 1 }; c->cand[c->ncand++] = (spd_mode){ in->man_speed, 0 }; }
		return;
	}
	spd_mode with;
	c->unsupported = spd_select(&c->mod, in->avail2500, &m) < 0;
	c->capped = !in->avail2500 && !spd_select(&c->mod, 1, &with) && with.speed == 2500;
	if (c->unsupported) return;
	/* sfp_an on/off with the automatic speed: that AN on 1000/2500BASE-X */
	if (in->man_an && m.speed != 10000) m.an = in->man_an == 1;
	c->cand[c->ncand++] = m;
}

static int same(spd_mode a, spd_mode b) { return a.speed == b.speed && a.an == b.an; }

/* request the current candidate; a speed change goes through 10000 without AN first: USFP changes
 * the speed with the NPU port's AN as it is, and with AN on the NPU keeps the old SerDes mode */
static int apply(spd_cage *c, double now, spd_mode *out, double *wake)
{
	spd_mode w = c->cand[c->idx], base = { 10000, 0 };
	c->state = c->ncand > 1 ? "probing" : "starting";
	if (w.speed != 10000 && w.speed != c->applied.speed && !same(c->applied, base)) {
		*out = c->applied = base;
		c->t = now + BASE_S;
		c->t_req = now;
		*wake = BASE_S;
		return 1;
	}
	*out = c->applied = w;
	c->t = c->t_req = now;
	*wake = ECHO_S;
	return 1;
}

int spd_step(spd_cage *c, const spd_in *in, double now, spd_mode *out, double *wake)
{
	*wake = 0;
	if (!in->present) { c->module[0] = 0; c->ncand = 0; c->state = "absent"; return 0; }
	if (strcmp(c->module, in->module ? in->module : "") || in->man_speed != c->man_speed || in->man_an != c->man_an ||
	    in->avail2500 != c->avail2500) {
		if (!in->a0) { c->module[0] = 0; c->ncand = 0; c->state = in->admin_up ? "reading" : "port-down"; return 0; }
		setup(c, in, now);
	}
	if (!c->ncand) { c->state = c->capped ? "unavailable" : "unsupported"; return 0; }
	/* a 1G stick at 10GBASE-R gives the NPU short bursts of 10G link: only the speed asked for is a
	 * link, and only once the readback is the NPU's and not the echo of the request */
	spd_mode want = c->cand[c->idx];
	if (in->carrier && in->link.speed == want.speed && now - c->t_req >= ECHO_S && (!c->man_an || want.speed == 10000 || in->link.an == want.an)) {
		if (!c->linked) {
			for (int i = 0; i < c->ncand; i++) if (same(c->cand[i], in->link)) c->idx = i;
			c->applied = in->link;
			c->linked = 1; c->rounds = 0; c->down = 0;
		}
		c->state = "linked";
		return 0;
	}
	if (c->linked) { c->linked = 0; c->t = now; c->rounds = 0; }
	if (!in->admin_up) { c->state = "port-down"; c->down = 1; return 0; }
	/* the NPU port restarted by an up after a down has no link until a speed request, and netifd may
	 * have set another mode while down: the mode is requested again at once */
	if (c->down) { c->down = 0; c->applied.speed = 0; c->t = now; }
	/* a carrier during the echo window is looked at again when it ends: no link event follows */
	double echo = in->carrier && now - c->t_req < ECHO_S ? c->t_req + ECHO_S - now : 0;
	c->state = c->ncand > 1 ? "probing" : now < c->t_ready || now - c->t_req < ECHO_S ? "starting" : "no-link";
	if (now < c->t) { *wake = echo && echo < c->t - now ? echo : c->t - now; return 0; }
	if (!same(c->applied, c->cand[c->idx])) return apply(c, now, out, wake);
	if (c->ncand < 2) { *wake = echo; return 0; }
	/* manual speed, automatic AN: AN on and off in turn until one links, the dwell doubling each round */
	double dwell = DWELL_S;
	for (int r = 0; r < c->rounds && dwell < DWELL_MAX; r++) dwell *= 2;
	if (dwell > DWELL_MAX) dwell = DWELL_MAX;
	if (now - c->t < dwell) { *wake = echo && echo < dwell - (now - c->t) ? echo : dwell - (now - c->t); return 0; }
	c->idx = (c->idx + 1) % c->ncand;
	if (!c->idx) c->rounds++;
	c->switches++;
	return apply(c, now, out, wake);
}
