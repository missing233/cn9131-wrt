// SPDX-License-Identifier: GPL-2.0
/* Private network namespace of the NPU side devices, held by npu.ko. On unload the devices move
 * back to init_net first: namespace teardown would delete pport_l254 (it has rtnl_link_ops). */
#include <linux/module.h>
#include <linux/proc_fs.h>
#include <linux/file.h>
#include <linux/mutex.h>
#include <linux/netdevice.h>
#include <linux/rtnetlink.h>
#include <linux/proc_ns.h>
#include <net/net_namespace.h>
#include "npu_core.h"
#include "npu_netns.h"

static struct net *npu_net;
static DEFINE_MUTEX(netns_lock);
static struct proc_dir_entry *netns_pde;

struct net *npu_netns(void)
{
	return READ_ONCE(npu_net);
}

static long netns_ioctl(struct file *f, unsigned int cmd, unsigned long arg)
{
	struct net *net;
	int ret;

	switch (cmd) {
	case NPU_NETNS_SET:
		if (!capable(CAP_NET_ADMIN))
			return -EPERM;
		net = get_net_ns_by_fd((int)arg);
		if (IS_ERR(net))
			return PTR_ERR(net);
		if (net == &init_net) {
			put_net(net);
			return -EINVAL;
		}
		mutex_lock(&netns_lock);
		if (npu_net) {
			mutex_unlock(&netns_lock);
			put_net(net);
			return -EBUSY;
		}
		WRITE_ONCE(npu_net, net);
		mutex_unlock(&netns_lock);
#ifdef XGS_VERBOSE
		pr_info("npu: netns: private namespace held\n");
#else
		pr_info("npu: ns init done\n");
#endif
		return 0;
	case NPU_NETNS_GET:
		mutex_lock(&netns_lock);
		net = npu_net;
		if (!net) {
			mutex_unlock(&netns_lock);
			return -ENOENT;
		}
		ret = open_related_ns(&net->ns, get_net_ns);
		mutex_unlock(&netns_lock);
		return ret;
	}
	return -ENOTTY;
}

static const struct proc_ops netns_pops = {
	.proc_ioctl = netns_ioctl,
	.proc_lseek = no_llseek,
};

int npu_netns_init(void)
{
	netns_pde = proc_create("netns", 0600, npu_proc_dir, &netns_pops);
	return netns_pde ? 0 : -ENOMEM;
}

/* Move every device of the private namespace back to init_net, then drop the namespace. */
void npu_netns_exit(void)
{
	struct net_device *dev, *tmp;
	struct net *net;

	proc_remove(netns_pde);
	netns_pde = NULL;
	mutex_lock(&netns_lock);
	net = npu_net;
	WRITE_ONCE(npu_net, NULL);
	mutex_unlock(&netns_lock);
	if (!net)
		return;
	rtnl_lock();
	for_each_netdev_safe(net, dev, tmp) {
		int err;

		if (dev->flags & IFF_LOOPBACK)
			continue;
		err = __dev_change_net_namespace(dev, &init_net, NULL, 0);
#ifdef XGS_VERBOSE
		if (err)
			pr_err("npu: netns: %s stays in the private namespace: %pe\n", dev->name, ERR_PTR(err));
		else
			pr_info("npu: netns: %s returned to the default namespace\n", dev->name);
#else
		if (err)
			pr_err("npu: shutdown failed (%d)\n", err);
#endif
	}
	rtnl_unlock();
	put_net(net);
}
