// SPDX-License-Identifier: GPL-2.0
/* portleds: front port lamps as LED class devices with netdev trigger offload: link/activity per
 * port and, on RJ45 ports, the speed lamp (green 100M, amber 1G). switchd drives the hardware and
 * is notified through the gen parameter, at most once a second. */
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/leds.h>
#include <linux/netdevice.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/sysfs.h>
#include <linux/workqueue.h>
#include <net/net_namespace.h>

#define LINK BIT(TRIGGER_NETDEV_LINK)
#define LINKACT (BIT(TRIGGER_NETDEV_LINK) | BIT(TRIGGER_NETDEV_RX) | BIT(TRIGGER_NETDEV_TX))
#define MAX_LEDS 64
#define NAME_SIZE 64	/* LED_MAX_NAME_SIZE (private to drivers/leds) */

static char *ports;
module_param(ports, charp, 0644);
MODULE_PARM_DESC(ports, "netdev[@100|@1000]=LED name, comma separated (Port1=green:lan-1,Port1@100=green:speed-lan-1,...): "
		 "link/activity lamp, speed lamp colour lit at 100M / 1G; read at start");
static unsigned int gen;
module_param(gen, uint, 0444);
MODULE_PARM_DESC(gen, "advances when a lamp request may have changed (sysfs_notify)");

struct port_led {
	struct led_classdev cdev;
	unsigned long mode;	/* netdev hardware mode */
	unsigned long speed;	/* speed lamp colour: its only hardware mode (link_100 / link_1000); 0 = link/activity lamp */
	char netdev[IFNAMSIZ];
	char name[NAME_SIZE];
};

static struct port_led *leds;
static int nleds;
static unsigned long last_notify;

static void notify_fn(struct work_struct *w)
{
	last_notify = jiffies;
	WRITE_ONCE(gen, gen + 1);
	sysfs_notify(&THIS_MODULE->mkobj.kobj, "parameters", MODULE_PARAM_PREFIX "gen");
}
static DECLARE_DELAYED_WORK(notify_work, notify_fn);

/* the first change is reported at once, later ones fold into one report per second */
static void changed(void)
{
	unsigned long next = last_notify + HZ;

	schedule_delayed_work(&notify_work, time_before(jiffies, next) ? next - jiffies : 0);
}

static void set_brightness(struct led_classdev *c, enum led_brightness b)
{
	/* No trigger: the lamp is forced on or off and no netdev mode is active. /etc/init.d/led only
	 * sets mode flags, so the next netdev activation must start from none. */
	if (!c->trigger)
		container_of(c, struct port_led, cdev)->mode = 0;
	changed();
}

static int hw_is_supported(struct led_classdev *c, unsigned long flags)
{
	unsigned long speed = container_of(c, struct port_led, cdev)->speed;

	if (speed)
		return flags == speed ? 0 : -EOPNOTSUPP;
	return flags == LINK || flags == LINKACT ? 0 : -EOPNOTSUPP;
}

static int hw_set(struct led_classdev *c, unsigned long flags)
{
	if (hw_is_supported(c, flags))
		return -EOPNOTSUPP;
	container_of(c, struct port_led, cdev)->mode = flags;
	changed();
	return 0;
}

static int hw_get(struct led_classdev *c, unsigned long *flags)
{
	*flags = container_of(c, struct port_led, cdev)->mode;
	return 0;
}

/* The trigger only compares the pointer with its own net_device and reads the name; front port
 * netdevs are never unregistered while the system runs, so no reference is kept. */
static struct device *hw_device(struct led_classdev *c)
{
	struct net_device *nd = dev_get_by_name(&init_net, container_of(c, struct port_led, cdev)->netdev);

	if (!nd)
		return NULL;
	dev_put(nd);
	return &nd->dev;
}

static int parse(char *s)
{
	char *item, *eq, *at;

	while ((item = strsep(&s, ",")) && *item) {
		eq = strchr(item, '=');
		if (nleds == MAX_LEDS || !eq || eq == item || !eq[1] || strlen(eq + 1) >= NAME_SIZE)
			goto bad;
		*eq = 0;
		at = strchr(item, '@');
		leds[nleds].speed = 0;
		if (at) {
			*at++ = 0;
			if (!strcmp(at, "100"))
				leds[nleds].speed = BIT(TRIGGER_NETDEV_LINK_100);
			else if (!strcmp(at, "1000"))
				leds[nleds].speed = BIT(TRIGGER_NETDEV_LINK_1000);
			else
				goto bad;
		}
		if (!*item || strlen(item) >= IFNAMSIZ)
			goto bad;
		strscpy(leds[nleds].netdev, item, IFNAMSIZ);
		strscpy(leds[nleds].name, eq + 1, NAME_SIZE);
		nleds++;
	}
	return nleds ? 0 : -EINVAL;
bad:
	pr_err("portleds: bad ports entry '%s'\n", item);
	return -EINVAL;
}

static void unregister_all(void)
{
	while (nleds > 0)
		led_classdev_unregister(&leds[--nleds].cdev);
	/* unregistering turns each lamp off through set_brightness */
	cancel_delayed_work_sync(&notify_work);
	kfree(leds);
	leds = NULL;
}

static int __init portleds_init(void)
{
	char *copy;
	int i, rc;

	if (!ports || !*ports) {
		pr_err("portleds: ports not set\n");
		return -EINVAL;
	}
	leds = kcalloc(MAX_LEDS, sizeof(*leds), GFP_KERNEL);
	copy = kstrdup(ports, GFP_KERNEL);
	nleds = 0;
	rc = leds && copy ? parse(copy) : -ENOMEM;
	kfree(copy);
	if (rc) {
		kfree(leds);
		leds = NULL;
		nleds = 0;
		return rc;
	}
	for (i = 0; i < nleds; i++) {
		struct led_classdev *c = &leds[i].cdev;

		leds[i].mode = leds[i].speed ?: LINKACT;	/* what the lamps do from power-on */
		c->name = leds[i].name;
		c->max_brightness = 1;
		c->brightness_set = set_brightness;
		c->hw_control_trigger = "netdev";
		c->hw_control_is_supported = hw_is_supported;
		c->hw_control_set = hw_set;
		c->hw_control_get = hw_get;
		c->hw_control_get_device = hw_device;
		c->default_trigger = "netdev";
		rc = led_classdev_register(NULL, c);
		if (rc) {
			pr_err("portleds: register %s failed: %d\n", leds[i].name, rc);
			nleds = i;
			unregister_all();
			return rc;
		}
	}
	pr_info("portleds: %d lamps\n", nleds);
	return 0;
}

static void __exit portleds_exit(void)
{
	unregister_all();
}

module_init(portleds_init);
module_exit(portleds_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("front port link/activity lamps (LED class with netdev hardware control; switchd drives the chips)");
