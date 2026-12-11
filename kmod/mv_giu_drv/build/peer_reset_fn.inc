bool agnic_peer_reset(struct agnic_adapter *adapter, u16 idx, u16 ring_size)
{
	u32 st = readl(&adapter->nic_cfg_base->status);

	if (likely(idx < ring_size && (st & AGNIC_CFG_STATUS_HOST_MGMT_READY)))
		return false;
	pr_err_once("mv_giu_drv: npu reset detected (ring index %u, cfg status 0x%08x), ring processing stopped\n",
		    idx, st);
	return true;
}
