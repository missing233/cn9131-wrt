// SPDX-License-Identifier: GPL-2.0
/* Drive the closed vendor policy state (sp2fp offload_mode, sfos_hooks newevent) by calling their
 * sysctl handlers with a private ctl_table. The symbols are not exported: addresses come from
 * kallsyms. */
#include <linux/module.h>
#include <linux/kprobes.h>
#include <linux/sysctl.h>
#include <linux/mutex.h>
#include <linux/string.h>
#include "npu_core.h"

static proc_handler *offload_handler, *newevent_handler;
static u16 (*state_num_fn)(void);	/* sfos_hooks get_global_state_num */
static int *fp_offload_mode;
static struct module *mod_sp2fp, *mod_sfos_hooks;
static DEFINE_MUTEX(sfos_lock);
static bool sfos_ready;

static unsigned long (*ksym)(const char *name);
static struct module *(*mod_address)(unsigned long addr);
static struct module *(*mod_find)(const char *name);

/* kallsyms_lookup_name is not exported since 5.7; a kprobe registration yields its address */
static int resolve_ksym(void)
{
	struct kprobe kp = { .symbol_name = "kallsyms_lookup_name" };
	int err;

	if (ksym)
		return 0;
	err = register_kprobe(&kp);
	if (err)
		return err;
	ksym = (void *)kp.addr;
	unregister_kprobe(&kp);
	mod_address = (void *)ksym("__module_address");
	mod_find = (void *)ksym("find_module");
	return mod_address && mod_find ? 0 : -ENOENT;
}

/* address of a kernel or module ("module:symbol") symbol, exported or not; 0 when absent */
unsigned long npu_ksym(const char *name)
{
	return resolve_ksym() ? 0 : ksym(name);
}

/* address of a static function of a module ("module:symbol") */
void *npu_text_sym(const char *name)
{
	struct kprobe kp = { .symbol_name = name };
	void *addr;

	if (register_kprobe(&kp))
		return NULL;
	addr = kp.addr;
	unregister_kprobe(&kp);
	return addr;
}

struct module *npu_sfos_hold_module(void *addr)
{
	struct module *m;

	preempt_disable();
	m = mod_address((unsigned long)addr);
	if (m && !try_module_get(m))
		m = NULL;
	preempt_enable();
	return m;
}

/* a loaded module with references (tc actions and classifiers hold theirs while they exist) */
int npu_sfos_module_used(const char *name)
{
	struct module *m;
	int used;

	preempt_disable();
	m = mod_find ? mod_find(name) : NULL;
	used = m && module_refcount(m) > 0;
	preempt_enable();
	return used;
}

int npu_sfos_init(char *why, size_t len)
{
	int err = 0;

	mutex_lock(&sfos_lock);
	if (sfos_ready)
		goto out;
	err = resolve_ksym();
	if (err) {
		snprintf(why, len, "kallsyms unavailable (%d)", err);
		goto out;
	}
	offload_handler = npu_text_sym("sp2fp:offload_mode_handler");
	/* qualified: npu.ko has a static of the same name, found first once npu.ko is newer than sp2fp */
	fp_offload_mode = (int *)ksym("sp2fp:fp_offload_mode");
	newevent_handler = npu_text_sym("sfos_hooks:newevent_handler");
	state_num_fn = npu_text_sym("sfos_hooks:get_global_state_num");
	if (!offload_handler || !fp_offload_mode || !newevent_handler || !state_num_fn) {
		snprintf(why, len, "sp2fp/sfos_hooks handlers not found (sp2fp %s, fp_offload_mode %s, sfos_hooks %s)",
			 offload_handler ? "ok" : "missing", fp_offload_mode ? "ok" : "missing", newevent_handler ? "ok" : "missing");
		err = -ENOENT;
		goto out;
	}
	mod_sp2fp = npu_sfos_hold_module(offload_handler);
	mod_sfos_hooks = npu_sfos_hold_module(newevent_handler);
	if (!mod_sp2fp || !mod_sfos_hooks) {
		if (mod_sp2fp)
			module_put(mod_sp2fp);
		if (mod_sfos_hooks)
			module_put(mod_sfos_hooks);
		mod_sp2fp = mod_sfos_hooks = NULL;
		snprintf(why, len, "cannot hold sp2fp/sfos_hooks");
		err = -EBUSY;
		goto out;
	}
	sfos_ready = true;
	npu_vinfo("npu: sfos: offload_mode and newevent driven in kernel\n");
out:
	mutex_unlock(&sfos_lock);
	return err;
}

void npu_sfos_exit(void)
{
	mutex_lock(&sfos_lock);
	if (sfos_ready) {
		module_put(mod_sp2fp);
		module_put(mod_sfos_hooks);
		mod_sp2fp = mod_sfos_hooks = NULL;
		WRITE_ONCE(state_num_fn, NULL);
		sfos_ready = false;
	}
	mutex_unlock(&sfos_lock);
}

/* the sysctl write, with the vendor handler on a private table (kernel buffers since 5.8) */
static int call_write(proc_handler *h, void *data, const char *text)
{
	struct ctl_table t = { .procname = "npu", .data = data, .maxlen = sizeof(int), .mode = 0644, .proc_handler = h };
	char buf[8];
	size_t n;
	loff_t pos = 0;

	n = strscpy(buf, text, sizeof(buf));
	return h(&t, 1, buf, &n, &pos);
}

static int call_read(proc_handler *h, void *data, char *buf, size_t size)
{
	struct ctl_table t = { .procname = "npu", .data = data, .maxlen = sizeof(int), .mode = 0644, .proc_handler = h };
	size_t n = size - 1;
	loff_t pos = 0;
	int err;

	err = h(&t, 0, buf, &n, &pos);
	if (err)
		return err;
	buf[n] = 0;
	return 0;
}

/* usfp_firewall (loaded after npu.ko): its IPsec crypto offload gate follows the switch
 * (usfp_firewall 0103). Absent module = nothing to gate. */
static void ipsec_gate(bool on)
{
	void (*gate)(bool) = (void (*)(bool))__symbol_get("usfp_ipsec_offload_gate");

	if (!gate)
		return;
	gate(on);
	__symbol_put("usfp_ipsec_offload_gate");
	if (on)
		npu_l3dev_ipsec_gate_opened();
}

int npu_sfos_offload_mode_set(bool on)
{
	int err;

	mutex_lock(&sfos_lock);
	if (!sfos_ready) {
		mutex_unlock(&sfos_lock);
		return -ENOENT;
	}
	err = call_write(offload_handler, fp_offload_mode, on ? "1\n" : "0\n");
	if (!err)
		ipsec_gate(on);
	mutex_unlock(&sfos_lock);
	return err;
}

/* NPU restart: the NPU side starts from its own default and the change-only paths would send
 * nothing. Set the x86 value and have usfp push the whole config word (usfp_fw_cfg_resync). */
int npu_sfos_offload_resync(bool on)
{
	int (*resync)(bool) = (int (*)(bool))__symbol_get("usfp_fw_cfg_resync");
	int err;

	mutex_lock(&sfos_lock);
	if (!sfos_ready) {
		mutex_unlock(&sfos_lock);
		if (resync)
			__symbol_put("usfp_fw_cfg_resync");
		return -ENOENT;
	}
	err = call_write(offload_handler, fp_offload_mode, on ? "1\n" : "0\n");
	if (!err && resync)
		err = resync(on);
	if (!err)
		ipsec_gate(on);
	mutex_unlock(&sfos_lock);
	if (resync)
		__symbol_put("usfp_fw_cfg_resync");
	return err;
}

int npu_sfos_offload_mode_get(void)
{
	int v;

	mutex_lock(&sfos_lock);
	if (!sfos_ready) {
		mutex_unlock(&sfos_lock);
		return -ENOENT;
	}
	v = READ_ONCE(*fp_offload_mode);
	mutex_unlock(&sfos_lock);
	return v;
}

int npu_sfos_newevent(void)
{
	int dummy = 0, err;

	mutex_lock(&sfos_lock);
	if (!sfos_ready) {
		mutex_unlock(&sfos_lock);
		return -ENOENT;
	}
	npu_dscpkeep_invalidate();
	npu_ttlkeep_invalidate();
	/* the handler only checks that table->data is set; the revision lives in sfos_hooks */
	err = call_write(newevent_handler, &dummy, "1\n");
	mutex_unlock(&sfos_lock);
	return err;
}

/* current policy state number, 0 before sfos is resolved (sfos_hooks is held while resolved) */
u16 npu_sfos_state_num(void)
{
	u16 (*fn)(void) = READ_ONCE(state_num_fn);

	return fn ? fn() : 0;
}

int npu_sfos_revision(void)
{
	char buf[32];
	int dummy = 0, err, v;

	mutex_lock(&sfos_lock);
	if (!sfos_ready) {
		mutex_unlock(&sfos_lock);
		return -ENOENT;
	}
	err = call_read(newevent_handler, &dummy, buf, sizeof(buf));
	mutex_unlock(&sfos_lock);
	if (err)
		return err;
	if (kstrtoint(strim(buf), 10, &v))
		return -EIO;
	return v;
}
