/* SPDX-License-Identifier: GPL-2.0 */
/* Does an ipset add/del message change set membership?
 * An add without NLM_F_EXCL of an existing member returns 0, so a single-element message is tested
 * before the call; a failed call changed nothing. A batch (IPSET_ATTR_ADT) or a range always counts. */
#ifndef XGS_RULEEV_IPSET_H
#define XGS_RULEEV_IPSET_H

/* attributes in IPSET_ATTR_DATA that make one message cover several elements */
static inline int ruleev_ipset_range_attr(unsigned short type)
{
	return type == IPSET_ATTR_IP_TO || type == IPSET_ATTR_CIDR || type == IPSET_ATTR_PORT_TO ||
	       type == IPSET_ATTR_CIDR2 || type == IPSET_ATTR_IP2_TO;
}

/* data/adt: the IPSET_ATTR_DATA and IPSET_ATTR_ADT attributes of the message, or NULL */
static inline int ruleev_ipset_single(const struct nlattr *data, const struct nlattr *adt)
{
	const struct nlattr *a;
	int rem;

	if (adt || !data)
		return 0;
	a = (const struct nlattr *)((const char *)data + NLA_HDRLEN);
	rem = data->nla_len - NLA_HDRLEN;
	while (rem >= (int)sizeof(*a) && a->nla_len >= sizeof(*a) && a->nla_len <= rem) {
		if (ruleev_ipset_range_attr(a->nla_type & NLA_TYPE_MASK))
			return 0;
		rem -= NLA_ALIGN(a->nla_len);
		a = (const struct nlattr *)((const char *)a + NLA_ALIGN(a->nla_len));
	}
	return 1;
}

/* may_change: from the test before the call (1 when unknown) */
static inline int ruleev_ipset_changed(int single, int may_change, int ret)
{
	return !single || (may_change && !ret);
}

#endif
