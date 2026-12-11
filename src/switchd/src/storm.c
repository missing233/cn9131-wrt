/* Storm control / PIRL parameters. The rate search follows UMSD Amethyst_gpirlCustomSetup_sr2c;
 * floating point order is fixed so results are bit-exact. */
#include "l2.h"
#include <math.h>

int storm_custom_setup(double rate, double burst, int mode, storm_setup *out, const char **why)
{
	if (!(rate > 0) || fmod(rate, 1) != 0) { *why = "invalid-rate"; return 0; }
	if (!(burst >= 1600) || fmod(burst, 1) != 0) { *why = "invalid-burst"; return 0; }
	double irl = 500000000;
	if (mode == 0) irl = irl / 8;
	double target = rate * 1000.0;
	int have = 0;
	double dmin = 1.0;
	for (int j = 1; j <= 0x1FFE; j++) {
		if (floor(0xFFFFFF / (double)j + 0.5) >= burst + 1) {
			double brf = floor(target / irl * j + 0.5);
			if (brf < 0xFFFF) {
				double r = irl * (brf / j);
				double d = fabs((target - r) / target);
				if (dmin > d) {
					dmin = d;
					out->inc = j; out->brf = brf; out->cbs = j * burst; out->delta = d;
					have = 1;
					if (d == 0) break;
				}
			}
		}
	}
	if (!have) { *why = "rate-out-of-range"; return 0; }
	return 1;
}
static double lmod(double a, double b) { return a - floor(a / b) * b; }
sv *storm_resource_words(double mask, const storm_setup *s, int mode)
{
	sv *w = sv_arr();
	sv_push(w, sv_num(mask));
	sv_push(w, sv_num(0));
	sv_push(w, sv_num(mode * 16384 + lmod(s->inc, 8192)));
	sv_push(w, sv_num(lmod(s->brf, 65536)));
	sv_push(w, sv_num(lmod(s->cbs, 65536)));
	sv_push(w, sv_num(lmod(floor(s->cbs / 65536), 256)));
	sv_push(w, sv_num(0)); sv_push(w, sv_num(0)); sv_push(w, sv_num(0));
	return w;
}
