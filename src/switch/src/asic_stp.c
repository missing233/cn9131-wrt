#include "asic_cmd.h"
int asic_stp_cut_valid(unsigned port, unsigned peers)
{
	return port>=1 && port<=10 && peers && !(peers&~2046u) && !(peers&(1u<<port));
}
/* bits of port q's register 6 that cut pair (port, peers) withdraws */
static unsigned pair_bits(unsigned port, unsigned peers, unsigned q)
{
	return q==port ? peers : (peers>>q&1) ? 1u<<port : 0;
}
/* Each write only withdraws forwarding. Partial failure is safe to retry. Pairs of one bridge
 * share map registers, so each register is read and written once per batch. */
int asic_stp_cut_batch(const asic_hw *hw, unsigned n, const unsigned *port, const unsigned *peers, int *changed, char err[160])
{
	unsigned map[11]={0}, learn=0;
	int v;
	for(unsigned i=0;i<n;i++) {
		if(!asic_stp_cut_valid(port[i],peers[i])) return -1;
		changed[i]=0;
		learn|=1u<<port[i];
		for(unsigned q=1;q<=10;q++) map[q]|=pair_bits(port[i],peers[i],q);
	}
	for(unsigned q=1;q<=10;q++) if(map[q]) {
		if(hw->read(hw->ud,q,6,&v,err)) return -1;
		if(!(v&(int)map[q])) continue;
		if(hw->write(hw->ud,q,6,v&~(int)map[q],err)) return -1;
		for(unsigned i=0;i<n;i++) if(v&(int)pair_bits(port[i],peers[i],q)) changed[i]++;
	}
	for(unsigned q=1;q<=10;q++) if(learn>>q&1) {
		if(hw->read(hw->ud,q,11,&v,err)) return -1;
		if(!(v&0x7ff)) continue;
		if(hw->write(hw->ud,q,11,v&0xf800,err)) return -1;
		for(unsigned i=0;i<n;i++) if(port[i]==q) changed[i]++;
	}
	/* Always retry the flush, including after a prior partial failure. */
	for(unsigned q=1;q<=10;q++) if((learn>>q&1) && hw->atu_flush_port(hw->ud,q,0,err)) return -1;
	return 0;
}
