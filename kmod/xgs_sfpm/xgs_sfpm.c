// SPDX-License-Identifier: GPL-2.0
/* sfpm: native ethtool -m for PortF1/F2 from a cache fed by npud, replacing the vendor path (heap
 * overflow for offset != 0, no A2/DDM). */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/netdevice.h>
#include <linux/ethtool.h>
#include <linux/proc_fs.h>
#include <linux/rtnetlink.h>
#include <linux/slab.h>
#include <linux/mutex.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include "../npu/npu_core.h"

static char *ports = "PortF1,PortF2";
module_param(ports, charp, 0444);
MODULE_PARM_DESC(ports, "comma-separated netdev names of the SFP cages");

#define NPORT 2
#define BLOB 513
struct sfpm_port {
	char name[IFNAMSIZ];
	struct net_device *dev;			/* installed on (RTNL) */
	const struct ethtool_ops *orig;
	struct ethtool_ops ops;
	bool have;				/* user space fed a blob */
	u8 blob[BLOB];
	unsigned long feeds;
	struct proc_dir_entry *pde;
};
static struct sfpm_port sp[NPORT];
static int nports;
static DEFINE_MUTEX(cache_lock);
static struct proc_dir_entry *dir;

static struct sfpm_port *by_dev(struct net_device *dev)
{
	for (int i = 0; i < nports; i++)
		if (sp[i].dev == dev)
			return &sp[i];
	return NULL;
}

/* SFF-8472 (A0+A2, 512) when the module says it has diagnostics and A2 is cached. */
static void cache_info(const struct sfpm_port *p, struct ethtool_modinfo *mi)
{
	const u8 *a0 = p->blob + 1;

	if ((p->blob[0] & 2) && (a0[92] & 0x40) && a0[94]) {
		mi->type = ETH_MODULE_SFF_8472;
		mi->eeprom_len = ETH_MODULE_SFF_8472_LEN;
	} else {
		mi->type = ETH_MODULE_SFF_8079;
		mi->eeprom_len = ETH_MODULE_SFF_8079_LEN;
	}
}

static int sfpm_get_module_info(struct net_device *dev, struct ethtool_modinfo *mi)
{
	struct sfpm_port *p = by_dev(dev);
	int rc = 0;

	if (!p)
		return -EOPNOTSUPP;
	mutex_lock(&cache_lock);
	if (p->have) {
		if (!(p->blob[0] & 1))
			rc = -ENODEV;		/* empty cage */
		else
			cache_info(p, mi);
		mutex_unlock(&cache_lock);
		return rc;
	}
	mutex_unlock(&cache_lock);
	if (!p->orig || !p->orig->get_module_info)
		return -EOPNOTSUPP;
	rc = p->orig->get_module_info(dev, mi);
	if (!rc && mi->eeprom_len > ETH_MODULE_SFF_8079_LEN) {
		/* vendor reply holds 256 bytes only */
		mi->type = ETH_MODULE_SFF_8079;
		mi->eeprom_len = ETH_MODULE_SFF_8079_LEN;
	}
	return rc;
}

static int sfpm_get_module_eeprom(struct net_device *dev, struct ethtool_eeprom *ee, u8 *data)
{
	struct sfpm_port *p = by_dev(dev);
	struct ethtool_modinfo mi = {};
	struct ethtool_eeprom e0;
	u8 *bounce;
	int rc;

	if (!p)
		return -EOPNOTSUPP;
	mutex_lock(&cache_lock);
	if (p->have) {
		rc = 0;
		if (!(p->blob[0] & 1))
			rc = -ENODEV;
		else {
			cache_info(p, &mi);
			if (ee->offset >= mi.eeprom_len || ee->len > mi.eeprom_len - ee->offset)
				rc = -EINVAL;
			else
				memcpy(data, p->blob + 1 + ee->offset, ee->len);
		}
		mutex_unlock(&cache_lock);
		return rc;
	}
	mutex_unlock(&cache_lock);
	if (!p->orig || !p->orig->get_module_eeprom)
		return -EOPNOTSUPP;
	if (ee->offset >= ETH_MODULE_SFF_8079_LEN || ee->len > ETH_MODULE_SFF_8079_LEN - ee->offset)
		return -EINVAL;
	/* safe wrapper around the vendor op: always offset 0, 256 bytes, bounce buffer */
	bounce = kzalloc(ETH_MODULE_SFF_8079_LEN, GFP_KERNEL);
	if (!bounce)
		return -ENOMEM;
	e0 = *ee;
	e0.offset = 0;
	e0.len = ETH_MODULE_SFF_8079_LEN;
	rc = p->orig->get_module_eeprom(dev, &e0, bounce);
	if (!rc)
		memcpy(data, bounce + ee->offset, ee->len);
	kfree(bounce);
	return rc;
}

static void install(struct sfpm_port *p, struct net_device *dev)
{
	ASSERT_RTNL();
	if (p->dev || !dev->ethtool_ops)
		return;
	p->orig = dev->ethtool_ops;
	p->ops = *dev->ethtool_ops;
	p->ops.get_module_info = sfpm_get_module_info;
	p->ops.get_module_eeprom = sfpm_get_module_eeprom;
	p->ops.get_module_eeprom_by_page = NULL;	/* force the (now safe) fallback path */
	p->dev = dev;
	dev->ethtool_ops = &p->ops;
#ifdef XGS_VERBOSE
	netdev_info(dev, "sfpm: module EEPROM served from the NPU SFP service cache\n");
#else
	pr_info("sfpm: %s ready\n", dev->name);
#endif
}

static void uninstall(struct sfpm_port *p)
{
	ASSERT_RTNL();
	if (!p->dev)
		return;
	if (p->dev->ethtool_ops == &p->ops)
		p->dev->ethtool_ops = p->orig;
	p->dev = NULL;
	p->orig = NULL;
}

static int sfpm_netdev_event(struct notifier_block *nb, unsigned long ev, void *ptr)
{
	struct net_device *dev = netdev_notifier_info_to_dev(ptr);

	for (int i = 0; i < nports; i++) {
		struct sfpm_port *p = &sp[i];

		if (ev == NETDEV_REGISTER && !p->dev && !strcmp(dev->name, p->name))
			install(p, dev);
		else if ((ev == NETDEV_UNREGISTER && p->dev == dev) ||
			 (ev == NETDEV_CHANGENAME && p->dev == dev && strcmp(dev->name, p->name)))
			uninstall(p);
		else if (ev == NETDEV_CHANGENAME && !p->dev && !strcmp(dev->name, p->name))
			install(p, dev);
	}
	return NOTIFY_DONE;
}
static struct notifier_block sfpm_nb = { .notifier_call = sfpm_netdev_event };

static ssize_t sfpm_write(struct file *f, const char __user *buf, size_t len, loff_t *pos)
{
	struct sfpm_port *p = pde_data(file_inode(f));
	u8 *tmp;

	if (*pos != 0 || len != BLOB)
		return -EINVAL;
	tmp = memdup_user(buf, BLOB);
	if (IS_ERR(tmp))
		return PTR_ERR(tmp);
	if (tmp[0] & ~3) {
		kfree(tmp);
		return -EINVAL;
	}
	mutex_lock(&cache_lock);
	memcpy(p->blob, tmp, BLOB);
	p->have = true;
	p->feeds++;
	mutex_unlock(&cache_lock);
	kfree(tmp);
	*pos += len;
	return len;
}

static ssize_t sfpm_read(struct file *f, char __user *buf, size_t len, loff_t *pos)
{
	struct sfpm_port *p = pde_data(file_inode(f));
	char t[96];
	int n;

	mutex_lock(&cache_lock);
	n = scnprintf(t, sizeof(t), "fed=%d present=%d a2=%d installed=%d feeds=%lu\n",
		      p->have, p->have && (p->blob[0] & 1), p->have && !!(p->blob[0] & 2),
		      READ_ONCE(p->dev) != NULL, p->feeds);
	mutex_unlock(&cache_lock);
	return simple_read_from_buffer(buf, len, pos, t, n);
}

static const struct proc_ops sfpm_fops = {
	.proc_read = sfpm_read,
	.proc_write = sfpm_write,
	.proc_lseek = default_llseek,
};

static int __init sfpm_init(void)
{
	char *list, *s, *tok;
	struct net_device *dev;
	int rc;

	list = kstrdup(ports, GFP_KERNEL);
	if (!list)
		return -ENOMEM;
	s = list;
	while ((tok = strsep(&s, ",")) && nports < NPORT) {
		if (!*tok || strlen(tok) >= IFNAMSIZ)
			continue;
		strscpy(sp[nports].name, tok, IFNAMSIZ);
		nports++;
	}
	kfree(list);
	dir = proc_mkdir("sfp", npu_proc_dir);
	if (!dir)
		return -ENOMEM;
	for (int i = 0; i < nports; i++)
		sp[i].pde = proc_create_data(sp[i].name, 0600, dir, &sfpm_fops, &sp[i]);
	rc = register_netdevice_notifier(&sfpm_nb);	/* replays REGISTER for existing devices */
	if (rc) {
		proc_remove(dir);
		return rc;
	}
	rtnl_lock();
	for (int i = 0; i < nports; i++) {
		dev = __dev_get_by_name(&init_net, sp[i].name);
		if (dev)
			install(&sp[i], dev);
	}
	rtnl_unlock();
	return 0;
}

static void __exit sfpm_exit(void)
{
	unregister_netdevice_notifier(&sfpm_nb);
	rtnl_lock();
	for (int i = 0; i < nports; i++)
		uninstall(&sp[i]);
	rtnl_unlock();
	proc_remove(dir);
}

module_init(sfpm_init);
module_exit(sfpm_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("XGS136 SFP cages: native ethtool -m from the NPU SFP service");
