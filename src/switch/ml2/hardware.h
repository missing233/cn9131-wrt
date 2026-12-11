#ifndef ML2_HARDWARE_H
#define ML2_HARDWARE_H
#include <stdint.h>
#include <stddef.h>
#include "ml2proto.h"
/* ABI layout from the SFOS 22 BSP xgs_poe.h. The vendor library is not distributed. */
typedef struct { uint8_t status; uint32_t allocated,budget,consumed,guard; uint8_t type; } ml2_poe_module;
typedef struct { uint8_t enabled,good,detection,det_valid,classification,class_valid,priority; uint32_t limit,power,current,voltage; uint8_t type; } ml2_poe_port;
typedef struct {
 const char *root; void *lib;
 char identity[256];
 int (*asic_cmd)(int,char **,char *,int);
 long (*asic_led)(long);
 int (*agent)(void *,const uint8_t *,char *,size_t);void *agent_ud;
 void *(*poe_open)(void);void (*poe_close)(void *);
 int (*poe_modules)(void *,const uint16_t **,int *);
 int (*poe_module)(void *,uint16_t,ml2_poe_module *);
 int (*poe_ports)(void *,const char ***,int *);
 int (*poe_info)(void *,const char *,ml2_poe_port *);
 int (*poe_mode)(void *,const char *,int *);
 int (*poe_control)(void *,const char *,int);
 void *(*plt_open)(int);void (*plt_close)(void *);
 const char *(*plt_get)(void *,const char *);
 int (*phy_find)(void *,const char *,int *);
 int (*phy_temp)(void *,int,int *,int *);
 void *(*mdio_open)(unsigned);void (*mdio_close)(void *);
 int (*mdio_read)(void *,uint8_t,uint8_t,uint8_t,uint16_t *);
 int (*mdio_write)(void *,uint8_t,uint8_t,uint8_t,uint16_t);
 int (*asic_info)(unsigned,unsigned,char *,int);
} ml2_hardware;
int ml2_hardware_open(ml2_hardware *,void *asic);
int ml2_hardware_run(void *,const ml2_msg *,char *,size_t);
/* Testable page save/read/restore transaction. Caller holds the PHY semaphore. */
int ml2_phy_temperature(ml2_hardware *,void *,unsigned,int *,uint16_t *,uint16_t *);
#endif
