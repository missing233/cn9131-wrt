/* 88E6193X register access through libsbsp xgs_mdio: /dev/mvmdio-uio, one kernel mdiobus
 * frame per read()/write(), so every bus user is serialised by the kernel's mdio_lock.
 * The library takes /mvmdio-uio-genRdWr itself around each whole indirect access (command
 * poll, command, completion poll, data); nothing here touches the bus semaphore. Lock order: SDK table semaphores outside, genRdWr inside. */
typedef unsigned short u16;
typedef unsigned long size_t;
extern int snprintf(char *, size_t, const char *, ...);
extern void *xgs_mdio_open(unsigned int) __attribute__((weak));
extern int xgs_mdio_read_switch(void *, unsigned char, unsigned char, unsigned char, u16 *) __attribute__((weak));
extern int xgs_mdio_write_switch(void *, unsigned char, unsigned char, unsigned char, u16) __attribute__((weak));

#define SW_BUS  0   /* cp0 mdio@12a200 */
#define SW_ADDR 2   /* multi-chip addressing */

static void *mdio;

int smi_open(char *why, int n)
{
	if (!mdio) mdio = xgs_mdio_open(SW_BUS);
	if (!mdio) { snprintf(why, (size_t)n, "MDIO open failed"); return -1; }
	return 0;
}
int smi_read(int dev, int reg, u16 *v) { return xgs_mdio_read_switch(mdio, SW_ADDR, (unsigned char)dev, (unsigned char)reg, v); }
int smi_write(int dev, int reg, u16 v) { return xgs_mdio_write_switch(mdio, SW_ADDR, (unsigned char)dev, (unsigned char)reg, v); }
