/* SPDX-License-Identifier: GPL-2.0 */
/* Compile an unchanged module source into npu.ko as a subsystem: parameters get the "<name>_"
 * prefix, module_init/exit become core callbacks, __init/__exit are emptied (a subsystem can
 * restart), MODULE_DESCRIPTION/VERSION become subsys= modinfo entries. */
#ifndef NPU_SUB
#error "define NPU_SUB <subsystem name> before including npu_sub.h"
#endif
#ifdef NPU_SUB_H
#error "npu_sub.h: one subsystem per translation unit"
#endif
#define NPU_SUB_H

#include <linux/init.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include "npu_core.h"

#define NPU_SUB_NAME NPU_STR(NPU_SUB)

/* 1. parameter prefix */
#undef MODULE_PARAM_PREFIX
#define MODULE_PARAM_PREFIX NPU_SUB_NAME "_"
#undef __MODULE_PARM_TYPE
#define __MODULE_PARM_TYPE(name, _type) \
	__MODULE_INFO(parmtype, name##type, MODULE_PARAM_PREFIX #name ":" _type)
#undef MODULE_PARM_DESC
#define MODULE_PARM_DESC(_parm, desc) \
	__MODULE_INFO(parm, _parm, MODULE_PARAM_PREFIX #_parm ":" desc)

/* 2. entry points (the trailing _Static_assert swallows the semicolon of module_init(x);) */
#undef module_init
#define module_init(fn) \
	static int npu_sub_init_fn(void) { return fn(); } _Static_assert(1, "module_init")
#undef module_exit
#define module_exit(fn) \
	static void npu_sub_exit_fn(void) { fn(); } _Static_assert(1, "module_exit")

/* 3. entry functions stay resident */
#undef __init
#define __init
#undef __exit
#define __exit
#undef __initdata
#define __initdata
#undef __initconst
#define __initconst
#undef __exitdata
#define __exitdata

/* 4. modinfo */
#undef MODULE_LICENSE
#define MODULE_LICENSE(l) _Static_assert(1, l)
#undef MODULE_AUTHOR
#define MODULE_AUTHOR(a) _Static_assert(1, a)
#undef MODULE_DESCRIPTION
#define MODULE_DESCRIPTION(d) __MODULE_INFO(subsys, description, NPU_SUB_NAME ": " d)
#undef MODULE_VERSION
#define MODULE_VERSION(v) __MODULE_INFO(subsys_version, version, NPU_SUB_NAME " " v)

/* registration at the end of sub_<name>.c; optional fields: see struct npu_subsys (npu_core.h) */
#define NPU_SUBSYS_DEFINE(...)						\
	const struct npu_subsys NPU_CAT(npu_subsys_, NPU_SUB) = {	\
		.name = NPU_SUB_NAME,					\
		.init = npu_sub_init_fn,				\
		.exit = npu_sub_exit_fn,				\
		## __VA_ARGS__						\
	}
