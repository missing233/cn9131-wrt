#ifndef SWITCHD_SWITCH_INFO_H
#define SWITCHD_SWITCH_INFO_H
#include "sv.h"
sv *swi_vector(double v);
sv *swi_atu(const char *text);
sv *swi_ports(const char *text);
sv *swi_mib(const char *text);
#endif
