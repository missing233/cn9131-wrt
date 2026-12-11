/* Port and status lamp logic (led.c). */
#ifndef SWITCHD_LED_H
#define SWITCHD_LED_H
#include "common.h"
enum { LED_OP_VERSION = 0, LED_OP_VENDOR_SET = 1, LED_OP_IDENTIFY = 2, LED_OP_SW_READ = 3, LED_OP_SW_WRITE = 4, LED_OP_AQR_READ = 5, LED_OP_AQR_WRITE = 6, LED_OP_SLEEP = 7 };
#define LED_SYMBOL "xgsasic_led"
#define LED_SETTLE_MS 500
#define LED_AQR_LEFT 2
#define LED_AQR_LINKACT 0x406f
#define LED_AQR_LINK 0x4060
#define LED_AQR_ON 0x0100
#define LED_SW_OFF 0xee
#define LED_IDENTIFY_DEFAULT 60
#define LED_IDENTIFY_MAX 3600
#define LED_CRON_TAG "# ledctl"
double led_arg(double t, double op, double value, double extra);
const char *led_argstr(double t, double op, double value, double extra);
double led_sw_value(double def, const char *mode);
int led_hhmm(const char *s);                          /* -1 = nil */
sv *led_config(sv *sections, const char **why);       /* the switchd led section (night schedule) */
int led_night_active(sv *cfg, int has_now, double now_min);
/* LED class device of a port's link/activity lamp, of its speed lamp colours (RJ45 ports) */
const char *led_class_of(const char *port);
const char *led_speed_class_of(const char *port, int amber);
int led_has_speed(const char *port);
/* speed lamp colour request: hw (netdev link_100 / link_1000 in hardware) | on | off */
const char *led_speed_request(sv *attrs, int amber, const char **source);
int led_right(const char *green, const char *amber, int carrier, double speed, int *follows);
int led_is_npu_gpio(const char *port);
/* lamp mode for the LED class attributes {present, trigger, brightness, offloaded, link, rx, tx}:
 * linkact | link | on | off | soft-off (dark under a software trigger: direct write, the vendor keeps
 * the port); *source = hardware | static | software trigger, rate limited | absent */
const char *led_class_mode(sv *attrs, const char **source);
/* calls taking the lamps from have to want ({port = "<left mode>/<ledset right>"}; a port missing in have
 * is unknown) */
sv *led_plan(sv *want, sv *have);
sv *led_verify_plan(sv *applied);
sv *led_identify_plan(sv *have, sv *ports, double secs, const char **why);
sv *led_status_owners(sv *system_sections, const char *green, const char *red);
char *led_batch(const char *path, const char *sha, sv *calls);
sv *led_chunks(sv *lines, int max_lines, int max_bytes);
sv *led_parse(const char *out);
const char *led_judge(sv *parsed, int ncalls, int nload, const char **detail);
sv *led_cron_lines(sv *cfg, const char *cmd);
char *led_merge_crontab(const char *text, sv *lines);
sv *led_status_params(sv *cfg, int night);
#endif
