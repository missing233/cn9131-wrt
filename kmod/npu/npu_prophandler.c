// SPDX-License-Identifier: GPL-2.0
/*
 * Load-time code fix for the vendor prophandler module: lookup_or_add_netdev_kobj() and
 * release_netdev_kobj() match entries of the pointer-hashed device table by name, so same-named
 * devices of two network namespaces share an entry and a reference is put twice. Both sites are
 * patched to compare the device pointers. The bytes are written while the module is COMING, before
 * its init registers the netdevice notifier, only over the expected vendor instructions.
 */
#include <linux/module.h>
#include <linux/notifier.h>
#include <linux/string.h>
#include "npu_core.h"

#define FIX_MOD "prophandler"

/* mov (entry),%rdi; mov dev,%rsi; call strcmp; test %eax,%eax; jne next */
static const struct fix_site {
	const char *sym;
	unsigned int call;	/* offset of the call from the function start */
	u8 args[6];		/* the two moves before it */
} fix_sites[] = {
	{ FIX_MOD ":lookup_or_add_netdev_kobj", 0x65, { 0x48, 0x8b, 0x38, 0x48, 0x89, 0xde } },
	{ FIX_MOD ":release_netdev_kobj", 0x5a, { 0x48, 0x8b, 0x3b, 0x48, 0x89, 0xee } },
};
static const u8 fix_tail[] = { 0x85, 0xc0, 0x75 };
/* over the call and the test: cmp %rsi,%rdi; nopl 0x0(%rax) */
static const u8 fix_new[] = { 0x48, 0x39, 0xf7, 0x0f, 0x1f, 0x40, 0x00 };

static int fix_state;
module_param_named(prophandler_fix, fix_state, int, 0444);
MODULE_PARM_DESC(prophandler_fix,
		 "0 prophandler not loaded, 1 applied, -1 unknown build, -2 write failed, -3 loaded before npu");

static void *(*poke_copy)(void *addr, const void *opcode, size_t len);

static int fix_fail(int state, int err, const char *what)
{
	fix_state = state;
	pr_err("npu: prophandler fix failed to start (%d)\n", err);
	npu_verr("npu: prophandler fix: %s\n", what);
	return err;
}

static bool fix_site_vendor(const u8 *call, const struct fix_site *s)
{
	return !memcmp(call - sizeof(s->args), s->args, sizeof(s->args)) && call[0] == 0xe8 &&
	       (unsigned long)call + 5 + *(const s32 *)(call + 1) == (unsigned long)strcmp &&
	       !memcmp(call + 5, fix_tail, sizeof(fix_tail));
}

static int prophandler_fix(struct notifier_block *nb, unsigned long state, void *data)
{
	struct module *mod = data;
	u8 *call[ARRAY_SIZE(fix_sites)];
	unsigned int i;

	if (state != MODULE_STATE_COMING || strcmp(mod->name, FIX_MOD))
		return NOTIFY_DONE;
	for (i = 0; i < ARRAY_SIZE(fix_sites); i++) {
		unsigned long fn = npu_ksym(fix_sites[i].sym);

		call[i] = (u8 *)fn + fix_sites[i].call;
		if (!fn || !fix_site_vendor(call[i], &fix_sites[i])) {
			fix_fail(-1, -ENOEXEC, "unknown build, left alone");
			return NOTIFY_DONE;
		}
	}
	for (i = 0; i < ARRAY_SIZE(fix_sites); i++)
		poke_copy(call[i], fix_new, sizeof(fix_new));
	for (i = 0; i < ARRAY_SIZE(fix_sites); i++)
		if (memcmp(call[i], fix_new, sizeof(fix_new)))
			/* one site by pointer and one by name is worse than either: refuse the module */
			return notifier_from_errno(fix_fail(-2, -EIO, "readback failed"));
	fix_state = 1;
	npu_vinfo("npu: prophandler fix applied\n");
	return NOTIFY_DONE;
}

static struct notifier_block prophandler_fix_nb = {
	.notifier_call = prophandler_fix,
};

void npu_prophandler_init(void)
{
	poke_copy = (void *)npu_ksym("text_poke_copy");
	if (!poke_copy) {
		fix_fail(-2, -ENOENT, "text_poke_copy not found");
		return;
	}
	register_module_notifier(&prophandler_fix_nb);
	/* its notifier is live and its table may hold shared entries: not rewritten in place */
	if (!fix_state && npu_ksym(fix_sites[0].sym))
		fix_fail(-3, -EBUSY, "loaded before npu");
}

void npu_prophandler_exit(void)
{
	if (poke_copy)
		unregister_module_notifier(&prophandler_fix_nb);
}
