Board definitions (/usr/share/platform/boards)
==============================================
Each <model>.lua returns one data table, loaded in an empty environment.
npud and switchd load the board in C; Lua tools use platform/board.lua and boot
scripts use boardctl env. xgs136.lua and
xgs138.lua describe the measured hardware; one image carries every table and
the board is identified at boot.

Fields
 model        Lower-case file name without .lua; 'unknown' is reserved.
 description  Human-readable description.
 board_name   Optional OpenWrt ID for /tmp/sysinfo/board_name, e.g. sophos,xgs136.
 model_name   Optional display name for /tmp/sysinfo/model and LuCI.
 match        Prefer NPU assembly partno; use DMI only if partno is unavailable.
              partno: array of Lua patterns, e.g. '^AMDA0201%-000[1-4]$'.
              dmi: array of tables whose fields must all match Lua patterns.
              Keys: sys_vendor, product_name, product_version, board_name,
              board_vendor, bios_version, board_serial. The parser can read
              /sys/firmware/dmi/tables/DMI without individual DMI sysfs files.
              XGS product_name/board_name alone cannot distinguish models.
 name_prefix  Front-panel interface prefix, normally 'Port'.
 ports        Front-panel ports in display order, with these fields:
   name       Interface name such as Port1 or PortF1.
   kind       'asic' for a switch port, 'npu' for a direct NPU port.
   asic       Switch/DSA port number; required only for kind='asic'. Chip
              ports not listed by any board port are not brought out:
              switchd keeps them disabled and out of every VLAN.
   dpdk       NPU adapter/RSS port index, not the CP port number; for kind='npu'.
   lif        Optional vendor LIF port number.
   media      Optional rj45, sfp or sfp+. An sfp/sfp+ port is an SFP cage: on a
              switch port npud also drives the chip SERDES, on an NPU
              port it reports the module only.
   max_mbps   Optional nominal rate.
   sfp        SFP cage settings the WebUI offers and npud accepts (switchd <port>):
              serdes = sfp_serdes values (switch cages: chip C_MODE), speeds =
              sfp_speed values in Mbit/s (NPU cages: host-side speed through the
              vendor path), an = sfp_an values, duplex = {'full'} (SERDES only).
              'auto' is always allowed; absent lists mean the option is not offered.
   poe        Optional {label='11'}, using the NPU PoE port label.
              poectl accepts only labels declared by the board.
   led        Optional LED PHY/chip description. PHY IDs must be unique;
              88e6193x LEDs belong to ASIC ports, aqr412c requires mdio,
              npu-gpio is an NPU SFP cage (speed lamp on the NPU pin.speed GPIO
              lines, driven by agent.so as switchd says; phy = vendor phy number).
              Ports whose lamps no driver handles have no led entry.
 asic         Required if any port has kind='asic': chip, mdio, cpu_port,
              ports (largest switch port number), uplink_dpdk.
 npu          Descriptive chip name, e.g. {chip='CN9131'}.
 rss          {default_mask=N}, bit n selects DPDK port n. The upper bound is
              derived from all board DPDK ports; XGS136 and XGS138 use 31.
              npud uses default_mask when npu.rss.mask is not set.
 defaults     {lan='PortN', wan='PortN'}: factory port roles, read at first boot
              for the detected board (board.lua defaults(), boardctl defaults).
              LAN defaults to the first front-panel port. WAN is absent unless
              specified; other unassigned ports are down. XGS136 uses Port9,
              XGS138 Port5.
 panel        Optional {width,height,labels={{x,y,text},...}} for the WebUI.
              Each port may have panel={x,y,label}; layout is board data.
              top=false draws a jack of the lower row; for SFP cages top
              marks the upper cage of a stacked pair and solo=true a single
              cage (label above, light pipes below).
 status_led   {green=,red=} LED class names of the status lamp, registered by
              npu.ko leds: xgs:green:status and xgs:red:status on every model.

Validation rejects duplicate names, duplicate switch/DPDK ports, conflicts
with uplink_dpdk, invalid CPU/front-panel port numbers and invalid names.
The C ASIC driver supports 88E6193X with CPU port 0 and ports=10; the board
may use any subset of switch ports 1..10. Other chips keep NPU port support
but use software bridging. The NPU adapter/RSS port limit is 4.

Adding a new model
 1. Record xgs-platform output on the actual machine:
    npu0.assembly.partno -> match.partno
    npu0.deviceN, deviceN.mdio, present -> ASIC type and MDIO address
    npu0.phyN.label, type, ratecap -> port name, media, max_mbps
    npu0.ethN.port -> ASIC or direct NPU attachment
    npu0.ethN.lifport -> lif
    npu0.bpN.port0/port1 -> CPU port and NPU uplink
 2. Record system/baseboard/BIOS DMI and choose identifying fields. Do not
    infer compatibility from the model number alone.
 3. Compare interface names and MACs from ip -d link with xgs-platform.
 4. Confirm the NPU DPDK mapping from USFP logs and per-port observations.
    XGS136 measured mapping: 0=switch uplink, 1..4=Port9/12/10/11.
    XGS138 measured mapping: 0=switch uplink, 1..4=PortF2/F1/5/6.
    Do not derive DPDK indices from CP indices.
 5. Confirm switch ID, MDIO address, port count and CPU port. Extend the chip
    driver before enabling hardware L2 on a different chip or layout.
 6. Set rss.default_mask only for ports whose RSS/parser behavior was checked.

Bring-up
 1. Write the board file, then boardctl validate /usr/share/platform/boards/<model>.lua.
 2. Check boardctl detect: the model is only read from the board (NPU part
    number, then DMI); there is no configuration override.
 3. Check kind/asic/dpdk with boardctl show before enabling npud and switchd.
    RSS and SFP belong to npud; L2 and LEDs belong to switchd. Their command-line
    tools are clients, not separate services.
 4. The image carries every board table; at first boot the network defaults
    come from the detected board (boardctl defaults). switchd and npu defaults
    come from their packages; their board JSON is generated from these tables.
