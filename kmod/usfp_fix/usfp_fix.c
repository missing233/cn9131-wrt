// SPDX-License-Identifier: GPL-2.0
/*
 * Load-time code fixes for the vendor usfp_rh module (NPU), applied while it is COMING:
 *  - conn_tcp_max_retrans(): the duplicate-ACK counter saturates at 255 instead of handing the
 *    connection back to x86 after 10;
 *  - ipsec_fpop_replay_update(): without a shared replay window, hand the SA to x86 at once
 *    instead of refusing packets for its first 2 s.
 * Only known vendor instructions are replaced, then read back.
 */
#include <linux/kallsyms.h>
#include <linux/module.h>
#include <linux/string.h>

#define FIX_MOD "usfp_rh"
#define FIX_SYM FIX_MOD ":conn_tcp_max_retrans"
#define FIX_OFF 0x94
#define FLIP_SYM FIX_MOD ":ipsec_fpop_replay_update"
#define FLIP_OFF 0x140
#define FLIP_OLD 0x540004c9	/* b.ls +0x98: SA no older than 2 s, refuse the packet */
#define FLIP_NEW 0xd503201f	/* nop */

/* A release build reports a failure in one line; -DXGS_VERBOSE keeps the detail. */
#ifdef XGS_VERBOSE
#define fix_err(err, fmt, ...)	pr_err(fmt, ##__VA_ARGS__)
#define fix_info(fmt, ...)	pr_info(fmt, ##__VA_ARGS__)
#else
#define fix_err(err, fmt, ...)	pr_err("npu: usfp_fix failed to start (%d)\n", err)
#define fix_info(fmt, ...)	no_printk(fmt, ##__VA_ARGS__)
#endif

static const u32 fix_old[2] = {
	0x7100243f,	/* cmp w1, #9 */
	0x54fffda8,	/* b.hi +0x4c: return 1 (reclaim) */
};
static const u32 fix_new[2] = {
	0x7103f83f,	/* cmp w1, #0xfe */
	0x54000048,	/* b.hi +8: return 0, no increment */
};

static int fix_state;
module_param(fix_state, int, 0444);
MODULE_PARM_DESC(fix_state, "0 usfp_rh not loaded, 1 applied, -1 unknown build, -2 write failed");

static int (*patch_nosync)(void *addr, u32 insn);

static int usfp_fix_notify(struct notifier_block *nb, unsigned long state, void *data)
{
	struct module *mod = data;
	u32 *p, *f;
	int i;

	if (state != MODULE_STATE_COMING || strcmp(mod->name, FIX_MOD))
		return NOTIFY_DONE;
	p = (u32 *)kallsyms_lookup_name(FIX_SYM);
	f = (u32 *)kallsyms_lookup_name(FLIP_SYM);
	if (!p || p[FIX_OFF / 4] != fix_old[0] || p[FIX_OFF / 4 + 1] != fix_old[1] ||
	    !f || f[FLIP_OFF / 4] != FLIP_OLD) {
		fix_state = -1;
		fix_err(-ENOEXEC, "usfp_fix: unknown usfp_rh build, fixes not applied\n");
		return NOTIFY_DONE;
	}
	p += FIX_OFF / 4;
	f += FLIP_OFF / 4;
	for (i = 0; i < 2; i++)
		if (patch_nosync(p + i, fix_new[i]) || p[i] != fix_new[i])
			goto failed;
	if (patch_nosync(f, FLIP_NEW) || *f != FLIP_NEW)
		goto failed;
	fix_state = 1;
	fix_info("usfp_fix: usfp_rh fixes applied\n");
	return NOTIFY_DONE;
failed:
	fix_state = -2;
	fix_err(-EIO, "usfp_fix: usfp_rh fix write failed\n");
	return NOTIFY_DONE;
}

static struct notifier_block usfp_fix_nb = {
	.notifier_call = usfp_fix_notify,
};

static int __init usfp_fix_init(void)
{
	/* not exported in 4.14; the kernel is the vendor build, so look it up */
	patch_nosync = (void *)kallsyms_lookup_name("aarch64_insn_patch_text_nosync");
	if (!patch_nosync)
		return -ENOENT;
	return register_module_notifier(&usfp_fix_nb);
}

static void __exit usfp_fix_exit(void)
{
	unregister_module_notifier(&usfp_fix_nb);
}

module_init(usfp_fix_init);
module_exit(usfp_fix_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Load-time code fix for usfp_rh");
