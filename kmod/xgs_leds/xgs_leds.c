// SPDX-License-Identifier: GPL-2.0
/* leds: the front status lamp (MCU 0x40 on the x86 SMBus) as two LED class devices plus
 * fault/night/exclusive policy. sysinit passes the bus number; an i2c_adapter is never dereferenced
 * (its layout differs from the vendor kernel). */
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/i2c.h>
#include <linux/leds.h>
#include <linux/mutex.h>
#include <linux/reboot.h>

#define MCU_ADDR	0x40
#define REG_GREEN	0xf2
#define REG_RED		0xf3
#define V_OFF		0x00
#define V_ON		0x01
#define V_BLINK		0x51
#define HW_BLINK_MS	500	/* half period reported for the hardware blink (not measured) */

static int i2c_bus = -1;
module_param(i2c_bus, int, 0444);
MODULE_PARM_DESC(i2c_bus, "i2c bus number of the MCU (required; the loader finds it by adapter name)");
static bool exclusive = true;
module_param(exclusive, bool, 0644);
MODULE_PARM_DESC(exclusive, "never light red and green together (red wins)");
static bool boot_blink = true;
module_param(boot_blink, bool, 0644);
MODULE_PARM_DESC(boot_blink, "green blink while booting and on reboot");
static bool night_fault = true;
module_param(night_fault, bool, 0644);
MODULE_PARM_DESC(night_fault, "keep a latched fault visible in night mode");

struct xgs_led {
	struct led_classdev cdev;
	u8 reg;
	u8 want;	/* V_OFF / V_ON / V_BLINK requested by the LED core */
};

static struct i2c_adapter *adap;
static DEFINE_MUTEX(xgs_leds_lock);
static struct xgs_led leds[2];	/* 0 green, 1 red */
static bool fault, night;
static int hw[2] = { -1, -1 };	/* last value written/read per register, -1 unknown */
static bool registered;

static int mcu_read(u8 reg)
{
	union i2c_smbus_data d;
	int rc = i2c_smbus_xfer(adap, MCU_ADDR, 0, I2C_SMBUS_READ, reg, I2C_SMBUS_BYTE_DATA, &d);

	return rc < 0 ? rc : d.byte;
}

static int mcu_write(int idx, u8 v)
{
	union i2c_smbus_data d = { .byte = v };
	int rc;

	if (hw[idx] == v)
		return 0;
	rc = i2c_smbus_xfer(adap, MCU_ADDR, 0, I2C_SMBUS_WRITE, leds[idx].reg, I2C_SMBUS_BYTE_DATA, &d);
	if (rc < 0) {
		hw[idx] = -1;
		pr_warn_ratelimited("leds: write 0x%02x=0x%02x failed: %d\n", leds[idx].reg, v, rc);
		return rc;
	}
	hw[idx] = v;
	return 0;
}

/* Combine the LED core requests with fault/night/exclusive; caller holds the lock. */
static int apply(void)
{
	u8 g = leds[0].want, r = leds[1].want;
	int rc;

	if (fault) {
		g = V_OFF;
		r = V_ON;
	}
	if (night) {
		g = V_OFF;
		if (!(fault && night_fault))
			r = V_OFF;
	}
	if (exclusive && g != V_OFF && r != V_OFF)
		g = V_OFF;
	/* SFOS order: switch the other colour off first, then light this one. */
	if (g == V_OFF) {
		rc = mcu_write(0, g);
		return mcu_write(1, r) ?: rc;
	}
	rc = mcu_write(1, r);
	return mcu_write(0, g) ?: rc;
}

static int set_blocking(struct led_classdev *cdev, enum led_brightness b)
{
	struct xgs_led *x = container_of(cdev, struct xgs_led, cdev);
	int rc;

	mutex_lock(&xgs_leds_lock);
	x->want = b ? V_ON : V_OFF;
	rc = apply();
	mutex_unlock(&xgs_leds_lock);
	return rc;
}

static int blink_set(struct led_classdev *cdev, unsigned long *on, unsigned long *off)
{
	struct xgs_led *x = container_of(cdev, struct xgs_led, cdev);
	int rc;

	if (!((*on == 0 && *off == 0) || (*on == HW_BLINK_MS && *off == HW_BLINK_MS)))
		return -EINVAL;	/* LED core blinks in software */
	*on = *off = HW_BLINK_MS;
	mutex_lock(&xgs_leds_lock);
	x->want = V_BLINK;
	rc = apply();
	mutex_unlock(&xgs_leds_lock);
	return rc;
}

static int param_set_policy(const char *val, const struct kernel_param *kp)
{
	bool v, was;
	int rc = kstrtobool(val, &v);

	if (rc)
		return rc;
	mutex_lock(&xgs_leds_lock);
	was = *(bool *)kp->arg;
	*(bool *)kp->arg = v;
	rc = registered ? apply() : 0;
	mutex_unlock(&xgs_leds_lock);
	if (kp->arg == &fault && registered && v != was)
		pr_info("leds: fault indication %s\n", v ? "latched" : "cleared");
	return rc;
}

static const struct kernel_param_ops policy_ops = {
	.set = param_set_policy,
	.get = param_get_bool,
};
module_param_cb(fault, &policy_ops, &fault, 0644);
MODULE_PARM_DESC(fault, "latched fault indication (red on); write 0 to acknowledge");
module_param_cb(night, &policy_ops, &night, 0644);
MODULE_PARM_DESC(night, "night mode: lamp dark (see night_fault)");

static int reboot_cb(struct notifier_block *nb, unsigned long action, void *data)
{
	if (!boot_blink)
		return NOTIFY_DONE;
	mutex_lock(&xgs_leds_lock);
	if (!fault) {
		leds[0].want = V_BLINK;
		leds[1].want = V_OFF;
		night = false;
		apply();
	}
	mutex_unlock(&xgs_leds_lock);
	return NOTIFY_DONE;
}
static struct notifier_block reboot_nb = { .notifier_call = reboot_cb };

static bool plausible(int v)
{
	return v == V_OFF || v == V_ON || v == V_BLINK || v == 0x29;
}

/* Try one bus: only reads 0xf2/0xf3. Returns the adapter (referenced) or NULL. */
static struct i2c_adapter *try_bus(int nr)
{
	struct i2c_adapter *a = i2c_get_adapter(nr);
	union i2c_smbus_data d;
	int g, r;

	if (!a)
		return NULL;
	g = i2c_smbus_xfer(a, MCU_ADDR, 0, I2C_SMBUS_READ, REG_GREEN, I2C_SMBUS_BYTE_DATA, &d);
	g = g < 0 ? g : d.byte;
	r = g < 0 ? g : i2c_smbus_xfer(a, MCU_ADDR, 0, I2C_SMBUS_READ, REG_RED, I2C_SMBUS_BYTE_DATA, &d);
	r = r < 0 ? r : d.byte;
	if (g >= 0 && r >= 0 && plausible(g) && plausible(r))
		return a;
	i2c_put_adapter(a);
	return NULL;
}

static u8 want_of(int v)
{
	return v == V_OFF ? V_OFF : v == V_ON ? V_ON : V_BLINK;
}

int xgs_leds_init(void)
{
	static const char * const names[2] = { "xgs:green:status", "xgs:red:status" };
	int i, rc, v[2];

	if (i2c_bus < 0) {
		pr_info("leds: i2c_bus not given (the loader looks it up by adapter name)\n");
		return -EINVAL;
	}
	adap = try_bus(i2c_bus);
	if (!adap) {
		pr_info("leds: status LED MCU 0x%02x not found on i2c-%d\n", MCU_ADDR, i2c_bus);
		return -ENODEV;
	}
	leds[0].reg = REG_GREEN;
	leds[1].reg = REG_RED;
	v[0] = mcu_read(REG_GREEN);
	v[1] = mcu_read(REG_RED);
	for (i = 0; i < 2; i++)
		hw[i] = v[i] < 0 ? -1 : v[i];
	/* red constant left by the previous load of this module = latched fault */
	if (v[1] == V_ON)
		fault = true;
	mutex_lock(&xgs_leds_lock);
	for (i = 0; i < 2; i++)
		leds[i].want = v[i] < 0 ? V_OFF : want_of(v[i]);
	if (fault)
		leds[1].want = V_OFF;	/* the red comes from the latch, not from a request */
	if (boot_blink && !fault) {
		leds[0].want = V_BLINK;
		leds[1].want = V_OFF;
	}
	apply();
	mutex_unlock(&xgs_leds_lock);
	for (i = 0; i < 2; i++) {
		struct led_classdev *c = &leds[i].cdev;

		c->name = names[i];
		c->max_brightness = 1;
		c->brightness = leds[i].want != V_OFF;
		c->brightness_set_blocking = set_blocking;
		c->blink_set = blink_set;
		rc = led_classdev_register(NULL, c);
		if (rc) {
			while (--i >= 0)
				led_classdev_unregister(&leds[i].cdev);
			i2c_put_adapter(adap);
			adap = NULL;
			return rc;
		}
	}
	mutex_lock(&xgs_leds_lock);
	registered = true;
	mutex_unlock(&xgs_leds_lock);
	register_reboot_notifier(&reboot_nb);
	pr_info("leds: status LED on i2c-%d green=0x%02x red=0x%02x%s\n",
		i2c_bus, v[0] & 0xff, v[1] & 0xff, fault ? ", fault latched from previous run" : "");
	return 0;
}

void xgs_leds_exit(void)
{
	if (!adap)
		return;
	unregister_reboot_notifier(&reboot_nb);
	mutex_lock(&xgs_leds_lock);
	registered = false;
	mutex_unlock(&xgs_leds_lock);
	/* lamp keeps its last state; only the LED devices go away */
	led_classdev_unregister(&leds[1].cdev);
	led_classdev_unregister(&leds[0].cdev);
	i2c_put_adapter(adap);
	adap = NULL;
}

static int __init xgs_leds_mod_init(void)
{
	return xgs_leds_init();
}

static void __exit xgs_leds_mod_exit(void)
{
	xgs_leds_exit();
}

module_init(xgs_leds_mod_init);
module_exit(xgs_leds_mod_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("XGS136 front-panel status LED (SMBus MCU 0x40)");
MODULE_SOFTDEP("pre: i2c-piix4 led-class");
