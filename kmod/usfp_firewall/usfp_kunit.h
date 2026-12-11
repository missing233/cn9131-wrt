/* SPDX-License-Identifier: GPL-2.0 */
/* Stand-in for the vendor test header: no KUnit mocking in this build. */
#ifndef _USFP_KUNIT_H_
#define _USFP_KUNIT_H_
#define __mockable_fn
#define __mockable_wrapper static inline
#endif
