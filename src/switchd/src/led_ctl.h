/* Front panel LED driver (led_ctl.c). */
#ifndef SWITCHD_LED_CTL_H
#define SWITCHD_LED_CTL_H
#include "chip.h"
#include "board.h"
#include "common.h"
#include <time.h>
#include <math.h>
#include <ctype.h>
/* npu.ko portleds: advances when a port lamp request may have changed (sysfs_notify, once a second at most) */
#define LEDCTL_GEN "/sys/module/npu/parameters/portleds_gen"
typedef struct ledctl {
	chip *chip;
	sv *(*sections)(void *ud);        /* switchd UCI sections (the led section) */
	void *ud;
	int night, minutes;
	long long identify_until[BD_MAXP];   /* now_mono() ms per BD->led_list entry; 0 = not identifying */
	char applied[BD_MAXP][16];        /* "<left mode>/<ledset right>" on the lamps per BD->led_list entry; "" = unknown */
	char boot[64];                    /* NPU boot id the applied modes belong to */
	char owner[2][64];                /* system led section driving the green / red status lamp; "" = switchd */
	int follow;                       /* a speed lamp colour follows the link speed in software (led_right) */
	int failed;                       /* last apply failed */
	char error[256];
	double at;                        /* time of the last apply that sent calls */
} ledctl;
sv *ledctl_config(ledctl *l, const char **why);
/* Takes every lamp to its LED class request (night: off); identifying ports are left alone.
 * force forgets what is on the lamps; boot keeps the vendor's power-on state when nothing differs. */
sv *ledctl_apply(ledctl *l, sv *cfg, int force, int boot);
/* reads the lamp registers back ("read" = port -> register value) and replays drifted ports */
sv *ledctl_check(ledctl *l, sv *cfg);
/* Each request sets or stops identify on its own ports only; other ports keep their deadline. */
sv *ledctl_identify(ledctl *l, sv *cfg, const char *who, double secs, const char **why);
/* Earliest identify deadline in now_mono() ms, 0 when none. */
long long ledctl_identify_next(const ledctl *l);
/* Restores the ports whose identify ended by now; NULL when none did.
 * Without cfg the deadlines are dropped and nothing is sent. */
sv *ledctl_identify_expire(ledctl *l, sv *cfg, long long now_ms);
sv *ledctl_fault(int on, const char **why);
sv *ledctl_status(ledctl *l, sv *cfg);
void ledctl_minute(ledctl *l, sv *cfg);
/* Port lamps no system led section names are set back to their default request (netdev on the own
 * port, link rx tx: the chips' power-on mode); /etc/init.d/led leaves a removed section's lamp as it
 * was. Writes only the LED class attributes; returns the number of lamps reset. */
int ledctl_port_defaults(sv *system_sections);
/* status lamp colours driven by the system package's led sections (led_status_owners); 1 = changed */
int ledctl_owners(ledctl *l, sv *owners);
/* drops the "# ledctl" crontab lines; restart reloads cron (procd rc), NULL = do not reload */
void ledctl_cron_drop(int (*restart)(const char *service));
#endif
