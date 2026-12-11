/* SPDX-License-Identifier: GPL-2.0 */
/* Per-connection devices and byte accounting. */
#ifndef XGS_DEVSTATS_REC_H
#define XGS_DEVSTATS_REC_H

/* ifindex of the L3 input and output device per conntrack direction, 0 = not seen yet */
struct ds_rec {
	int in[2];
	int out[2];
};

/* Remember the devices of a forwarded packet; 1 when the record changed. */
static inline int ds_rec_note(struct ds_rec *r, unsigned int dir, int in, int out)
{
	if (r->in[dir] == in && r->out[dir] == out)
		return 0;
	r->in[dir] = in;
	r->out[dir] = out;
	return 1;
}

/* Devices of a direction; a direction never forwarded by the CPU (one-way UDP) is the mirror of
 * the other one. 0 when neither was seen. */
static inline int ds_rec_get(const struct ds_rec *r, unsigned int dir, int *in, int *out)
{
	if (r->in[dir]) {
		*in = r->in[dir];
		*out = r->out[dir];
		return 1;
	}
	if (r->in[!dir]) {
		*in = r->out[!dir];
		*out = r->in[!dir];
		return 1;
	}
	return 0;
}

/* Devices with an NPU LIF already get NPU counters from sp2fp (a bond sums its ports); LIF 127
 * marks bridges, PPP and tunnels. */
static inline int ds_hw_counted(int bond, int fp_capable, int lif)
{
	return bond || (fp_capable && lif >= 0 && lif < 127);
}

/* NPU connection bytes are IP lengths. The software path counts the same on receive at every
 * layer; on transmit an Ethernet-type device counts its link header too. */
static inline unsigned long long ds_bytes(int tx, int ether, unsigned long long pkts, unsigned long long bytes)
{
	return tx && ether ? bytes + pkts * 14 : bytes;
}

#endif
