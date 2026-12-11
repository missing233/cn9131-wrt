/* SPDX-License-Identifier: GPL-2.0 */
/*
 * nf_tables commits as ruleev sees them.
 *
 * A commit is classed by its transactions:
 *   A  tables, chains, rules, flowtables, and the elements of anonymous sets and verdict maps:
 *      what a rule does may have changed; the rule set is walked again (sliding delay).
 *   B  elements of named sets: the rules are the same, members changed; the revision advances
 *      after a fixed delay, at most once per minimum interval (as ipset).
 *   C  named sets and objects created or deleted, empty commits: nothing to follow.
 */
#ifndef XGS_RULEEV_NFT_H
#define XGS_RULEEV_NFT_H

enum { RULEEV_C, RULEEV_B, RULEEV_A };

/* NFT_MSG_* (uapi nf_tables.h; checked in xgs_ruleev.c) */
enum {
	RULEEV_NEWTABLE = 0, RULEEV_DELTABLE = 2, RULEEV_NEWCHAIN = 3, RULEEV_DELCHAIN = 5,
	RULEEV_NEWRULE = 6, RULEEV_DELRULE = 8, RULEEV_NEWSET = 9, RULEEV_DELSET = 11,
	RULEEV_NEWSETELEM = 12, RULEEV_DELSETELEM = 14, RULEEV_NEWOBJ = 18, RULEEV_DELOBJ = 20,
	RULEEV_NEWFLOWTABLE = 22, RULEEV_DELFLOWTABLE = 24, RULEEV_DESTROYTABLE = 26,
	RULEEV_DESTROYCHAIN = 27, RULEEV_DESTROYRULE = 28, RULEEV_DESTROYSET = 29,
	RULEEV_DESTROYSETELEM = 30, RULEEV_DESTROYOBJ = 31, RULEEV_DESTROYFLOWTABLE = 32,
};

/* one transaction; set_ctl: the element's set is anonymous or a verdict map */
static inline int ruleev_trans_class(int msg, int set_ctl)
{
	switch (msg) {
	case RULEEV_NEWTABLE: case RULEEV_DELTABLE: case RULEEV_DESTROYTABLE:
	case RULEEV_NEWCHAIN: case RULEEV_DELCHAIN: case RULEEV_DESTROYCHAIN:
	case RULEEV_NEWRULE: case RULEEV_DELRULE: case RULEEV_DESTROYRULE:
	case RULEEV_NEWFLOWTABLE: case RULEEV_DELFLOWTABLE: case RULEEV_DESTROYFLOWTABLE:
		return RULEEV_A;
	case RULEEV_NEWSETELEM: case RULEEV_DELSETELEM: case RULEEV_DESTROYSETELEM:
		return set_ctl ? RULEEV_A : RULEEV_B;
	}
	return RULEEV_C;
}

/* a commit is the highest class of its transactions; an empty one is C */
static inline int ruleev_commit_merge(int cls, int msg, int set_ctl)
{
	int c = ruleev_trans_class(msg, set_ctl);

	return c > cls ? c : cls;
}

/*
 * After a walk: advance the revision? a: A commits since the last walk. More than one means a
 * connection may have been judged under an intermediate rule set, which no walk saw. One is
 * judged by the in-scope fingerprint; before the first walk there is nothing to compare with.
 * A failed or blind walk, or another source asking (need), always advances.
 */
static inline int ruleev_nft_bump(unsigned int a, int walked, int blind, int primed,
				  unsigned long long old, unsigned long long now, int need)
{
	if (need || !walked || blind || a > 1)
		return 1;
	if (!primed)
		return a > 0;
	return old != now;
}

/*
 * Delay of a B (or ipset) advance queued at now, in jiffies: the base delay, pushed out so two
 * advances are at least min apart. last: when the previous one ran; ever: there was one.
 */
static inline unsigned long ruleev_set_delay(unsigned long now, unsigned long delay, unsigned long min,
					     unsigned long last, int ever)
{
	unsigned long next = last + min;

	if (ever && (long)(now + delay - next) < 0)
		return next - now;
	return delay;
}

#endif
