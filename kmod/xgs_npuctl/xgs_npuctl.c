// SPDX-License-Identifier: GPL-2.0
/* npuctl: x86 end of the NPU control channel (/proc/npu/ctl over AGNIC custom messages on
 * mv-pcimux0). The vendor custom slot is single and has no deregister call. */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/proc_fs.h>
#include <linux/netdevice.h>
#include <linux/mutex.h>
#include <linux/sched.h>
#include <linux/wait.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/string.h>
#include "../npu/npu_core.h"

/* MUSDK routes a host custom message by (CDT_CUSTOM, id) to the LF whose id is the guest_id:
 * must equal the USFP NMP guest id (nmp_guest.id). */
#define XGS_NPUCTL_ID        2       /* usfp 22.0.2.546 guest_id (nmp_guest.id = 2) */
#define XGS_NPUCTL_CODE      0x3a    /* = XGS_RPC_CODE in src/offload/src/ctl.c */
#define XGS_NPUCTL_MAXMSG    1008    /* fits one inband custom message buffer */
#define XGS_NPUCTL_TIMEOUT_MS 20000

/* vendor ABI (mv_gnic_custom_mgmt.h) */
struct agnic_inband_mng_msg_params {
	u8   msg_code;
	void *msg;
	u16  msg_len;
	u32  timeout;   /* msec */
	u64  cookie;    /* != 0 to request a response; -1 is reserved (notification) */
	void *resp_msg;
	u16  resp_msg_len;
};
extern int agnic_register_custom(struct net_device *netdev, u8 id, void *arg,
		void (*recv_custom_msg_cb)(void *arg, u8 code, u64 cookie, void *msg, u16 len));
extern int agnic_send_custom_msg(struct net_device *netdev,
		struct agnic_inband_mng_msg_params *msg);

static char *chan_ifname = "mv-pcimux0";
module_param_named(ifname, chan_ifname, charp, 0444);
MODULE_PARM_DESC(ifname, "giu netdev carrying the AGNIC custom channel");
static int chan_id = XGS_NPUCTL_ID;
module_param_named(id, chan_id, int, 0444);
MODULE_PARM_DESC(id, "custom client id = USFP NMP guest id");
static int chan_code = XGS_NPUCTL_CODE;
module_param_named(code, chan_code, int, 0444);
MODULE_PARM_DESC(code, "custom message code (must match the NPU receiver)");

static struct net_device *g_ndev;
static DEFINE_MUTEX(g_lock);          /* one request in flight (single ring) */

/* one pending transaction; the channel serialises */
static DECLARE_WAIT_QUEUE_HEAD(g_wq);
static u64   g_cookie;                 /* cookie of the in-flight request, 0 idle */
static bool  g_done;
static char  g_resp[XGS_NPUCTL_MAXMSG];
static u16   g_resp_len;

/* Vendor delivers the response (or an async notification) here. */
static void xgs_npuctl_recv(void *arg, u8 code, u64 cookie, void *msg, u16 len)
{
	(void)arg;
	if (cookie == (u64)-1) {           /* notification (e.g. keep-alive down) */
		npu_vinfo("npuctl: notification code=%u len=%u\n", code, len);
		return;
	}
	if (cookie != g_cookie || g_cookie == 0) {
		pr_warn("npuctl: stray response cookie=%llu (want %llu)\n",
			(unsigned long long)cookie, (unsigned long long)g_cookie);
		return;
	}
	/* The ring delivers whole descriptors (56/64-byte granules), not the byte count;
	 * the reply is NUL-terminated. */
	g_resp_len = len > XGS_NPUCTL_MAXMSG ? XGS_NPUCTL_MAXMSG : len;
	if (msg)
		g_resp_len = strnlen(msg, g_resp_len);
	if (msg && g_resp_len)
		memcpy(g_resp, msg, g_resp_len);
	smp_wmb();
	g_done = true;
	wake_up_interruptible(&g_wq);
}

/* Send one request batch, wait for the response. Caller holds g_lock. */
static int xgs_npuctl_xfer(const char *req, u16 reqlen, char *resp, u16 *resplen)
{
	struct agnic_inband_mng_msg_params p;
	static u64 seq;                    /* monotonically distinct, never 0/-1 */
	long ret;
	int rc;

	if (!g_ndev)
		return -ENODEV;
	if (reqlen == 0 || reqlen >= XGS_NPUCTL_MAXMSG)
		return -EINVAL;
	/* send the terminating NUL too: it marks the end of the batch */

	do { seq++; } while (seq == 0 || seq == (u64)-1);
	g_cookie = seq;
	g_done = false;
	g_resp_len = 0;

	memset(&p, 0, sizeof(p));
	p.msg_code     = (u8)chan_code;
	p.msg          = (void *)req;
	p.msg_len      = reqlen + 1;    /* + terminating NUL (framing) */
	p.timeout      = XGS_NPUCTL_TIMEOUT_MS;
	p.cookie       = g_cookie;
	p.resp_msg     = g_resp;
	p.resp_msg_len = XGS_NPUCTL_MAXMSG;

	rc = agnic_send_custom_msg(g_ndev, &p);
	if (rc) {
		g_cookie = 0;
		return rc;              /* ring full / link down: hard error, no degrade */
	}

	ret = wait_event_interruptible_timeout(g_wq, g_done,
			msecs_to_jiffies(XGS_NPUCTL_TIMEOUT_MS));
	g_cookie = 0;
	if (ret < 0)
		return -EINTR;
	if (ret == 0)
		return -ETIMEDOUT;      /* no receiver / NPU wedged: hard error */

	smp_rmb();
	*resplen = g_resp_len;
	memcpy(resp, g_resp, g_resp_len);
	return 0;
}

/* /proc/npu/ctl: write a request batch; the first read performs the transfer and
 * returns the response, the next read returns EOF. */
struct xgs_npuctl_file {
	char req[XGS_NPUCTL_MAXMSG];
	u16  reqlen;
	char resp[XGS_NPUCTL_MAXMSG];
	u16  resplen;
	bool done;
	int  err;
};

static int xgs_npuctl_open(struct inode *ino, struct file *f)
{
	struct xgs_npuctl_file *s = kzalloc(sizeof(*s), GFP_KERNEL);
	(void)ino;
	if (!s)
		return -ENOMEM;
	f->private_data = s;
	return 0;
}

static ssize_t xgs_npuctl_write(struct file *f, const char __user *ub,
				size_t len, loff_t *off)
{
	struct xgs_npuctl_file *s = f->private_data;
	(void)off;
	if (s->reqlen + len >= XGS_NPUCTL_MAXMSG)   /* keep room for the NUL */
		return -EMSGSIZE;
	if (copy_from_user(s->req + s->reqlen, ub, len))
		return -EFAULT;
	s->reqlen += len;
	return len;
}

static ssize_t xgs_npuctl_read(struct file *f, char __user *ub,
			       size_t len, loff_t *off)
{
	struct xgs_npuctl_file *s = f->private_data;
	size_t n;

	if (!s->done) {
		if (s->reqlen == 0)
			return -EINVAL;
		if (mutex_lock_interruptible(&g_lock))
			return -EINTR;
		s->err = xgs_npuctl_xfer(s->req, s->reqlen, s->resp, &s->resplen);
		mutex_unlock(&g_lock);
		s->done = true;
		if (s->err)
			return s->err;
	}
	if (*off >= s->resplen)
		return 0;
	n = min(len, (size_t)(s->resplen - *off));
	if (copy_to_user(ub, s->resp + *off, n))
		return -EFAULT;
	*off += n;
	return n;
}

static int xgs_npuctl_release(struct inode *ino, struct file *f)
{
	(void)ino;
	kfree(f->private_data);
	return 0;
}

static const struct proc_ops xgs_npuctl_pops = {
	.proc_open    = xgs_npuctl_open,
	.proc_read    = xgs_npuctl_read,
	.proc_write   = xgs_npuctl_write,
	.proc_release = xgs_npuctl_release,
	.proc_lseek   = no_llseek,
};

static int __init xgs_npuctl_init(void)
{
	int rc;

	/* the giu netdev lives in the private NPU namespace once sysinit has moved it */
	g_ndev = dev_get_by_name(npu_netns() ?: &init_net, chan_ifname);
	if (!g_ndev) {
		pr_err("npuctl: netdev %s not found\n", chan_ifname);
		return -ENODEV;
	}
	rc = agnic_register_custom(g_ndev, (u8)chan_id, NULL, xgs_npuctl_recv);
	if (rc) {
		pr_err("npuctl: agnic_register_custom failed %d\n", rc);
		dev_put(g_ndev);
		g_ndev = NULL;
		return rc;
	}
	if (!proc_create("ctl", 0600, npu_proc_dir, &xgs_npuctl_pops)) {
		dev_put(g_ndev);
		g_ndev = NULL;
		return -ENOMEM;
	}
	npu_vinfo("npuctl: ready on %s (custom id=%#x code=%#x)\n",
		chan_ifname, chan_id, chan_code);
	return 0;
}

static void __exit xgs_npuctl_exit(void)
{
	remove_proc_entry("ctl", npu_proc_dir);
	/* No deregister_custom in the vendor API: do not unload while the channel is in use. */
	if (g_ndev) {
		dev_put(g_ndev);
		g_ndev = NULL;
	}
}

module_init(xgs_npuctl_init);
module_exit(xgs_npuctl_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("NPU control channel over AGNIC custom in-band messages");
MODULE_AUTHOR("XGS136 project");
