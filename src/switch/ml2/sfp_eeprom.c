#include "sfp_eeprom.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static unsigned hexbyte(const char *p) {
    unsigned v = 0;
    for (unsigned i = 0; i < 2; i++) {
        char c = p[i];
        v = (v << 4) | (unsigned)(c <= '9' ? c - '0' : (c | 32) - 'a' + 10);
    }
    return v;
}
int ml2_sfp_eeprom(int (*exchange)(void *, const char *, char **), void *ud,
                  const char *cage, unsigned char bytes[512], unsigned *generation) {
    if (strcmp(cage, "F1") && strcmp(cage, "F2"))
        return -EINVAL;
    char cmd[64], *reply;
    int rc = 0;
    for (unsigned i = 0; !rc && i < 4; i++) {
        snprintf(cmd, sizeof cmd, "sfp eeprom %s a%u %u 128\n", cage, i < 2 ? 0 : 2, (i % 2) * 128);
        reply = NULL;
        rc = exchange(ud, cmd, &reply);
        /* the SFP service answers ERR -9 while the cage is empty or the EEPROM is not read yet */
        if (!rc && !strncmp(reply, "ERR -9 ", 7)) rc = ML2_SFP_NO_MODULE;
        else if (!rc) {
            unsigned gen;
            char hex[258], end;
            if (sscanf(reply, "OK %u %257s %c", &gen, hex, &end) != 2 ||
                strlen(hex) != 256 || strspn(hex, "0123456789abcdefABCDEF") != 256)
                rc = -EPROTO;
            else if (i && gen != *generation) rc = -ESTALE;
            else {
                *generation = gen;
                for (unsigned j = 0; j < 128; j++) bytes[i * 128 + j] = hexbyte(hex + j * 2);
            }
        }
        free(reply);
    }
    return rc;
}
