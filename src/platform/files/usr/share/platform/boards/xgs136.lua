-- XGS136 board table, the only source of its port/hardware mapping. Read and validated by
-- board.lua; format in README.txt. Pure data: one returned table, loaded in an empty environment.
-- DPDK ports (NPU MUSDK order): Port9=1 Port12=2 Port10=3 Port11=4, ASIC uplink 0. Port1..8 ->
-- 88E6193X p1..p8, F1 -> p9, F2 -> p10; ASIC p0 = CPU port.
return {
 model='xgs136',
 description='Sophos XGS 136 (CN9131 NPU + 88E6193X)',
 -- OpenWrt model names written to /tmp/sysinfo by boardctl sysinfo
 board_name='sophos,xgs136',
 model_name='Sophos XGS 136',
 -- identification: the NPU board number when readable, else DMI. DMI product/board name is "XGS" on
 -- every model and cannot tell them apart.
 match={
  partno={'^AMDA0201%-000[1-4]$'},
  -- DMI: BIOS version "5.17 (Z136-004)"; board serial = prefix + board number
  -- ("NEAAMDA0201-0003..."). These identify the board before the NPU is up.
  dmi={{sys_vendor='^Sophos',bios_version='Z136'},{sys_vendor='^Sophos',board_serial='AMDA0201%-000[1-4]'}},
 },
 name_prefix='Port',      -- the vendor xgs_port_mapping.sh names ports Port<label>
 -- Front ports in display order. kind asic/npu; asic = 88E6193X port; dpdk = NPU DPDK port; lif =
 -- vendor lifport; led phy = vendor xgs-sff-event phy number; poe label = xgs-poe port label; panel
 -- = SVG coordinates of the rear view; panel.com = the COM jack and its serial device.
 panel={width=1620,height=230,com={x=279,y=70,width=68,height=56,tty='ttyS0'},shapes={
  {tag='rect',a={x=4,y=6,width=1612,height=212,rx=10,fill='#f4f5f7',stroke='#c9ced6',['stroke-width']=2}},
  {tag='text',a={x=26,y=40,['font-size']=20,['font-weight']='bold',fill='#5a5f66'},text='XGS 136'},
  {tag='circle',a={cx=112,cy=146,r=22,fill='#d8dbe0',stroke='#9aa0a8',['stroke-width']=2}},{tag='circle',a={cx=112,cy=146,r=9,fill='#7d838b'}},
  {tag='text',a={x=112,y=110,['text-anchor']='middle',['font-size']=13,fill='#555'},text='DC IN 1'},
  {tag='circle',a={cx=204,cy=146,r=22,fill='#d8dbe0',stroke='#9aa0a8',['stroke-width']=2}},{tag='circle',a={cx=204,cy=146,r=9,fill='#7d838b'}},
  {tag='text',a={x=204,y=110,['text-anchor']='middle',['font-size']=13,fill='#555'},text='DC IN 2'},
  {tag='rect',a={x=266,y=58,width=94,height=136,rx=3,fill='#e3e5e9',stroke='#aab0b8'}},
  {tag='rect',a={x=279,y=70,width=68,height=56,rx=3,fill='#3a3d42'}},
  {tag='rect',a={x=281,y=140,width=64,height=26,rx=2,fill='#3d6fb6'}},
  {tag='text',a={x=313,y=52,['text-anchor']='middle',['font-size']=13,fill='#555'},text='COM'},
  {tag='text',a={x=313,y=210,['text-anchor']='middle',['font-size']=13,fill='#555'},text='USB'},
  {tag='circle',a={cx=892,cy=156,r=4,fill='#333'}},
  {tag='text',a={x=892,y=182,['text-anchor']='middle',['font-size']=12,fill='#555'},text='RESET'},
  {tag='rect',a={x=1170,y=26,width=384,height=172,rx=6,fill='#eef0f3',stroke='#aab0b8',['stroke-width']=2}},
  {tag='circle',a={cx=1194,cy=112,r=13,fill='#d8dbe0',stroke='#9aa0a8'}},{tag='circle',a={cx=1530,cy=112,r=13,fill='#d8dbe0',stroke='#9aa0a8'}},
  {tag='rect',a={x=540,y=40,width=294,height=146,fill='#e3e5e9',stroke='#aab0b8'}},
  {tag='rect',a={x=938,y=40,width=78,height=146,fill='#e3e5e9',stroke='#aab0b8'}},
  {tag='rect',a={x=1040,y=40,width=78,height=146,fill='#e3e5e9',stroke='#aab0b8'}},
  {tag='text',a={x=1030,y=116,['text-anchor']='middle',['font-size']=10,fill='#666',transform='rotate(-90 1030 116)'},text='2.5GE'},
 }},
 ports={
  {name='Port1', kind='asic',asic=1, lif=0, media='rj45',max_mbps=1000,panel={x=546,y=46,top=true,label='1'},led={phy=0,chip='88e6193x',default=0xe3}},
  {name='Port2', kind='asic',asic=2, lif=1, media='rj45',max_mbps=1000,panel={x=546,y=124,top=false,label='2'},led={phy=1,chip='88e6193x',default=0xe3}},
  {name='Port3', kind='asic',asic=3, lif=2, media='rj45',max_mbps=1000,panel={x=618,y=46,top=true,label='3'},led={phy=2,chip='88e6193x',default=0xe3}},
  {name='Port4', kind='asic',asic=4, lif=3, media='rj45',max_mbps=1000,panel={x=618,y=124,top=false,label='4'},led={phy=3,chip='88e6193x',default=0xe3}},
  {name='Port5', kind='asic',asic=5, lif=4, media='rj45',max_mbps=1000,panel={x=690,y=46,top=true,label='5'},led={phy=4,chip='88e6193x',default=0xe3}},
  {name='Port6', kind='asic',asic=6, lif=5, media='rj45',max_mbps=1000,panel={x=690,y=124,top=false,label='6'},led={phy=5,chip='88e6193x',default=0xe3}},
  {name='Port7', kind='asic',asic=7, lif=6, media='rj45',max_mbps=1000,panel={x=762,y=46,top=true,label='7'},led={phy=6,chip='88e6193x',default=0xe3}},
  {name='Port8', kind='asic',asic=8, lif=7, media='rj45',max_mbps=1000,panel={x=762,y=124,top=false,label='8'},led={phy=7,chip='88e6193x',default=0xe3}},
  {name='PortF1',kind='asic',asic=9, lif=9, media='sfp', max_mbps=2500,sfp={serdes={'auto','1000base-x','sgmii','2500base-x'},an={'auto','on','off'},duplex={'full'}},panel={x=454,y=46,top=true,label='F1'},led={phy=9,chip='88e6193x',default=0xe1}},
  {name='PortF2',kind='asic',asic=10,lif=8, media='sfp', max_mbps=2500,sfp={serdes={'auto','1000base-x','sgmii','2500base-x'},an={'auto','on','off'},duplex={'full'}},panel={x=454,y=124,top=false,label='F2'},led={phy=8,chip='88e6193x',default=0xe1}},
  {name='Port9', kind='npu', dpdk=1, lif=10,media='rj45',max_mbps=1000,panel={x=944,y=46,top=true,label='9'},led={phy=10,chip='aqr412c',mdio=0}},
  {name='Port10',kind='npu', dpdk=3, lif=12,media='rj45',max_mbps=1000,panel={x=944,y=124,top=false,label='10'},led={phy=12,chip='aqr412c',mdio=1}},
  {name='Port11',kind='npu', dpdk=4, lif=13,media='rj45',max_mbps=2500,panel={x=1046,y=46,top=true,label='11/PoE1'},poe={label='11'},led={phy=13,chip='aqr412c',mdio=2}},
  {name='Port12',kind='npu', dpdk=2, lif=11,media='rj45',max_mbps=2500,panel={x=1046,y=124,top=false,label='12/PoE2'},poe={label='12'},led={phy=11,chip='aqr412c',mdio=3}},
 },
 -- Switch chip. The drivers (asic.so, switchd VTU encoding) support only 88E6193X with ports 0..10;
 -- other chips run in software.
 asic={chip='88E6193X',mdio='mdio22:0:2',cpu_port=0,ports=10,uplink_dpdk=0},
 npu={chip='CN9131'},
 -- status lamp (red/green): MCU 0x40 on the x86 SMBus (0xf2 green / 0xf3 red), LED names registered
 -- by npu.ko leds
 status_led={green='xgs:green:status',red='xgs:red:status'},
 -- RSS / parser fix bit mask: bit n = DPDK port n; max follows from the DPDK ports (31 = DPDK 0-4).
 -- default = boot default (overlay hardware rss.mask).
 rss={default_mask=31},
 -- factory default: br-lan holds only the lan port; no default WAN; other front ports unassigned
 -- (closed).
 defaults={lan='Port9'},
 -- Sensors/fan: optional overrides. The x86 fan controller, its channels and the CPU sensor are
 -- found at run time (sensors.discover); units ship with NCT6779D or NCT6797D.
 --   temps   x86 temperatures shown, by discovered id (cpu = CPU sensor chosen by label; others =
 --           the chip label in lower case). Unlisted channels (floating or unused inputs) are hidden.
 --   fans    the controlled fan: label, min_pwm 32 (24 is the lowest reliable start, plus margin),
 --           max_temp for curve points.
 --   npu     CN9131 thermal zones (max taken); trips 85/95 C passive, 100 C critical.
 --   phy     optional, read on page view only: label 1 = 88E6193X internal PHY, 10/11/12 = NPU 2.5G PHYs. The vendor read leaves the PHY page register (reg 22) at 6, so smi_port lets hwsensors restore it.
 sensors={
  temps={
   {id='cpu',label='CPU'},
   {id='systin',label='System (SYSTIN)'},
   {id='cputin',label='Board (CPUTIN)'},
   {id='auxtin1',label='Board (AUXTIN1)'},
  },
  fans={
   {id='system',label='System fan',min_pwm=32,max_temp=95},
  },
  npu={label='NPU',zones={'ap-thermal-ic','ap-thermal-cpu0','ap-thermal-cpu1','ap-thermal-cpu2','ap-thermal-cpu3',
   'f2400078.thermal','f4400078.thermal'}},
  phy={
   {id='switch',label='1',smi_port=1,title='Switch (88E6193X)'},
  },
 },
}
