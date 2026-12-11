/* Ingress TCAM guard entries (asic_tcam.c). */
#ifndef XGS_ASIC_TCAM_H
#define XGS_ASIC_TCAM_H
#define ASIC_TCAM_BANK 96       /* entries per set; two banks, indexes 0..191 */
/* argv after "tcam"; 0 with the answer in msg, -1 with the reason in msg */
int asic_tcam_cmd(int argc, char **argv, char *msg, int n);
/* TCAM mode the plan keeps in port register 13 bits 1:0 (1 on guarded ports while held) */
int asic_tcam_mode(int port);
#endif
