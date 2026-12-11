-- XGS138 board table, the only source of its port/hardware mapping. Read and validated by
-- board.lua; format in README.txt. Pure data: one returned table, loaded in an empty environment.
-- DPDK ports (NPU MUSDK order): ASIC uplink 0, F2=1, F1=2, Port5=3, Port6=4. Port1..4 -> 88E6193X
-- p1..p4; p5..p10 are not brought out. ASIC p0 = CPU port.
return {
 model='xgs138',
 description='Sophos XGS 138 (CN9131 NPU + 88E6193X)',
 board_name='sophos,xgs138',
 model_name='Sophos XGS 138',
 -- DMI: BIOS version "5.17 (Z138-002)"; board serial = "NEA" + board number.
 match={
  partno={'^AMDA0224%-0001$'},
  dmi={{sys_vendor='^Sophos',bios_version='Z138'},{sys_vendor='^Sophos',board_serial='AMDA0224%-0001'}},
 },
 name_prefix='Port',
 -- panel: rear view after the Sophos XGS 118/128/138 operating instructions (same chassis as XGS136)
 panel={width=1620,height=230,com={x=355,y=70,width=68,height=56,tty='ttyS0'},shapes={
  {tag='rect',a={x=4,y=6,width=1612,height=212,rx=10,fill='#f4f5f7',stroke='#c9ced6',['stroke-width']=2}},
  {tag='text',a={x=26,y=40,['font-size']=20,['font-weight']='bold',fill='#5a5f66'},text='XGS 138'},
  {tag='circle',a={cx=118,cy=150,r=13,fill='#eef0f3',stroke='#c9ced6'}},{tag='circle',a={cx=118,cy=150,r=6,fill='#9aa0a8'}},
  {tag='circle',a={cx=198,cy=146,r=22,fill='#d8dbe0',stroke='#9aa0a8',['stroke-width']=2}},{tag='circle',a={cx=198,cy=146,r=9,fill='#7d838b'}},
  {tag='text',a={x=198,y=110,['text-anchor']='middle',['font-size']=13,fill='#555'},text='DC IN 1'},
  {tag='circle',a={cx=280,cy=146,r=22,fill='#d8dbe0',stroke='#9aa0a8',['stroke-width']=2}},{tag='circle',a={cx=280,cy=146,r=9,fill='#7d838b'}},
  {tag='text',a={x=280,y=110,['text-anchor']='middle',['font-size']=13,fill='#555'},text='DC IN 2'},
  {tag='rect',a={x=342,y=58,width=94,height=136,rx=3,fill='#e3e5e9',stroke='#aab0b8'}},
  {tag='rect',a={x=355,y=70,width=68,height=56,rx=3,fill='#3a3d42'}},
  {tag='rect',a={x=357,y=140,width=64,height=26,rx=2,fill='#3d6fb6'}},
  {tag='text',a={x=389,y=52,['text-anchor']='middle',['font-size']=13,fill='#555'},text='COM'},
  {tag='text',a={x=389,y=210,['text-anchor']='middle',['font-size']=13,fill='#555'},text='USB'},
  {tag='text',a={x=581,y=112,['text-anchor']='middle',['font-size']=10,fill='#666'},text='SFP+'},
  {tag='line',a={x1=526,y1=108,x2=562,y2=108,stroke='#aab0b8'}},{tag='line',a={x1=600,y1=108,x2=635,y2=108,stroke='#aab0b8'}},
  {tag='rect',a={x=732,y=40,width=78,height=146,fill='#e3e5e9',stroke='#aab0b8'}},
  {tag='rect',a={x=862,y=40,width=78,height=146,fill='#e3e5e9',stroke='#aab0b8'}},
  {tag='circle',a={cx=1006,cy=156,r=4,fill='#333'}},
  {tag='text',a={x=1006,y=182,['text-anchor']='middle',['font-size']=12,fill='#555'},text='RESET'},
  {tag='rect',a={x=1070,y=40,width=78,height=146,fill='#e3e5e9',stroke='#aab0b8'}},
  {tag='text',a={x=1060,y=116,['text-anchor']='middle',['font-size']=10,fill='#666',transform='rotate(-90 1060 116)'},text='2.5GE'},
  {tag='rect',a={x=1176,y=26,width=390,height=172,rx=6,fill='#eef0f3',stroke='#aab0b8',['stroke-width']=2}},
  {tag='circle',a={cx=1200,cy=112,r=13,fill='#d8dbe0',stroke='#9aa0a8'}},{tag='circle',a={cx=1542,cy=112,r=13,fill='#d8dbe0',stroke='#9aa0a8'}},
 }},
 ports={
  {name='Port1', kind='asic',asic=1,lif=0,media='rj45',max_mbps=1000,panel={x=738,y=46,top=true,label='1'},led={phy=0,chip='88e6193x',default=0xe3}},
  {name='Port2', kind='asic',asic=2,lif=1,media='rj45',max_mbps=1000,panel={x=738,y=124,top=false,label='2'},led={phy=1,chip='88e6193x',default=0xe3}},
  {name='Port3', kind='asic',asic=3,lif=2,media='rj45',max_mbps=1000,panel={x=868,y=46,top=true,label='3'},led={phy=2,chip='88e6193x',default=0xe3}},
  {name='Port4', kind='asic',asic=4,lif=3,media='rj45',max_mbps=1000,panel={x=868,y=124,top=false,label='4'},led={phy=3,chip='88e6193x',default=0xe3}},
  {name='Port5', kind='npu', dpdk=3,lif=4,media='rj45',max_mbps=2500,panel={x=1076,y=46,top=true,label='5/PoE1'},poe={label='5'},led={phy=6,chip='aqr412c',mdio=2}},
  {name='Port6', kind='npu', dpdk=4,lif=5,media='rj45',max_mbps=2500,panel={x=1076,y=124,top=false,label='6/PoE2'},poe={label='6'},led={phy=7,chip='aqr412c',mdio=3}},
  -- F1/F2: the speed lamp is two NPU GPIO lines (agent.so), the link lamp xgs-sff-event's; phy = vendor phy number.
  {name='PortF1',kind='npu', dpdk=2,lif=6,media='sfp+',max_mbps=10000,sfp={speeds={10000,2500,1000},an={'auto','on','off'},duplex={'full'}},panel={x=479,y=124,solo=true,label='F1'},led={phy=5,chip='npu-gpio'}},
  {name='PortF2',kind='npu', dpdk=1,lif=7,media='sfp+',max_mbps=10000,sfp={speeds={10000,2500,1000},an={'auto','on','off'},duplex={'full'}},panel={x=616,y=124,solo=true,label='F2'},led={phy=4,chip='npu-gpio'}},
 },
 -- the chip has 11 ports; the board uses p1..p4
 asic={chip='88E6193X',mdio='mdio22:0:2',cpu_port=0,ports=10,uplink_dpdk=0},
 npu={chip='CN9131'},
 status_led={green='xgs:green:status',red='xgs:red:status'},
 rss={default_mask=31},
 defaults={lan='Port5'},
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
