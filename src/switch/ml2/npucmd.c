#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "client.h"
#include "rssctl.h"
#include "sfp_eeprom.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
static int number(const char *s, unsigned max, unsigned *v) {
    if (!s || !*s || strspn(s, "0123456789") != strlen(s))
        return -1;
    char *end;
    errno = 0;
    unsigned long n = strtoul(s, &end, 10);
    if (errno || *end || n > max)
        return -1;
    *v = (unsigned)n;
    return 0;
}
static int eeprom_exchange(void *ud, const char *request, char **reply) {
    return ml2_client_text(ud, request, strlen(request), reply);
}
static int sfp_eeprom(ml2_client *c, const char *cage) {
    unsigned char bytes[512];
    unsigned gen = 0;
    int rc = ml2_sfp_eeprom(eeprom_exchange, c, cage, bytes, &gen);
    if (rc) return rc;
    for (unsigned i = 0; i < 4; i++) {
        printf("OK %u ", gen);
        for (unsigned j = 0; j < 128; j++) printf("%02x", bytes[i * 128 + j]);
        putchar('\n');
    }
    return ferror(stdout) ? -EIO : 0;
}
/* the SFP service answered ERR: its line is already printed */
#define SFP_REFUSED 2
static int sfp_cage(const char *s) { return s && (!strcmp(s, "F1") || !strcmp(s, "F2")); }
static int sfp_hex(const char *s, unsigned char d[96], unsigned *len) {
    size_t n = strlen(s);
    if (!n || n % 2 || n > 192 || strspn(s, "0123456789abcdefABCDEF") != n)
        return -1;
    for (size_t i = 0; i < n / 2; i++)
        d[i] = (unsigned char)strtoul((char[3]){s[2 * i], s[2 * i + 1], 0}, NULL, 16);
    *len = (unsigned)(n / 2);
    return 0;
}
static int sfp_line(ml2_client *c, const char *req) {
    char *text = NULL;
    int rc = ml2_client_text(c, req, strlen(req), &text);
    if (!rc && fputs(text, stdout) == EOF) rc = -EIO;
    else if (!rc && strncmp(text, "OK ", 3)) rc = SFP_REFUSED;
    free(text);
    return rc;
}
/* SFF-8472 password (A2 123-126) as 8 hex digits, 123 first; sent as the decimal %u of schema 168 */
static int sfp_password(const char *s, char out[11]) {
    if (strlen(s) != 8 || strspn(s, "0123456789abcdefABCDEF") != 8)
        return -1;
    snprintf(out, 11, "%lu", strtoul(s, NULL, 16));
    return 0;
}
/* The service writes at most 32 bytes per command and recomputes CC_BASE/CC_EXT each time. */
static int sfp_write(ml2_client *c, const char *cage, unsigned off, const unsigned char *d, unsigned len,
                     const char *pw) {
    int rc = 0;
    for (unsigned at = 0; !rc && at < len; at += 32) {
        unsigned l = len - at < 32 ? len - at : 32;
        char req[128];
        int k = snprintf(req, sizeof req, "sfp write %s %u %u ", cage, off + at, l);
        for (unsigned i = 0; i < 32; i++) k += snprintf(req + k, sizeof req - (size_t)k, "%02x", i < l ? d[at + i] : 0);
        snprintf(req + k, sizeof req - (size_t)k, "%s%s\n", pw ? " " : "", pw ? pw : "");
        rc = sfp_line(c, req);
    }
    return rc;
}
#ifdef XGS_U1_DIAGNOSTIC
static int diag_request(int count, char **args, char *out, size_t n) {
    unsigned instance, entry, half;
    if (count == 2 && !strcmp(args[0], "gate-block") && !number(args[1], 1, &instance))
        return snprintf(out, n, "mgmt-block %u\n", instance) > 0 ? 0 : -1;
    if (count == 4 && (!strcmp(args[0], "rss-word") || !strcmp(args[0], "prs-word")) &&
        !number(args[1], 1, &instance) && !number(args[2], 255, &entry) &&
        !number(args[3], args[0][0] == 'r' ? 25 : 19, &half))
        return snprintf(out, n, "call xgs%s_diag_word %u\n", args[0][0] == 'r' ? "rss" : "prs",
                        (instance << 13) | (entry << 5) | half) > 0 ? 0 : -1;
    return -1;
}
#endif
int ml2_pppoe_sid(const char *pid);
int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "bootstrap")) {
        int rc = ml2_bootstrap();
        if (rc) fprintf(stderr, "npucmd: bootstrap failed: %d\n", rc);
        return rc ? 1 : 0;
    }
    if (argc == 3 && !strcmp(argv[1], "pppoe-sid"))
        return ml2_pppoe_sid(argv[2]);
    const char *peer = getenv("XGS_ML2_PEER"), *key = "/var/run/npucmd-key",
               *seq = NULL;
    int at = 1;
    while (at < argc && !strncmp(argv[at], "--", 2)) {
        if (at + 1 >= argc)
            goto usage;
        if (!strcmp(argv[at], "--peer"))
            peer = argv[at + 1];
        else if (!strcmp(argv[at], "--key"))
            key = argv[at + 1];
        else if (!strcmp(argv[at], "--seq"))
            seq = argv[at + 1];
        else
            goto usage;
        at += 2;
    }
    if (at >= argc)
        goto usage;
    const char *cmd = argv[at++];
    int count = argc - at;
    unsigned a = 0, b = 0;
    ml2_msg q = {0}, r;
    unsigned kind = 0;
    int rss = !strcmp(cmd, "rss") || !strcmp(cmd, "prs");
    int eeprom = !strcmp(cmd, "sfp-eeprom") && count == 1 &&
                 (!strcmp(argv[at], "F1") || !strcmp(argv[at], "F2"));
    unsigned char sfpd[96];
    unsigned sfpn = 0;
    char pwbuf[11], *pw = NULL;
    int reread = !strcmp(cmd, "sfp-reread") && count == 1 && sfp_cage(argv[at]);
    int write = !strcmp(cmd, "sfp-write") && (count == 3 || count == 4) && sfp_cage(argv[at]) &&
                !number(argv[at + 1], 95, &a) && !sfp_hex(argv[at + 2], sfpd, &sfpn) && a + sfpn <= 96 &&
                (count == 3 || !sfp_password(argv[at + 3], pw = pwbuf));
    int restore = !strcmp(cmd, "sfp-restore") && (count == 2 || count == 3) && sfp_cage(argv[at]) &&
                  (count == 2 || !sfp_password(argv[at + 2], pw = pwbuf));
    if (restore) {
        /* an EEPROM image the user saved (ethtool -m PORT raw on): bytes 0-95 go back */
        unsigned char file[513];
        FILE *f = fopen(argv[at + 1], "rb");
        size_t got = f ? fread(file, 1, sizeof file, f) : 0;
        if (f) fclose(f);
        if (got != 256 && got != 512) {
            fprintf(stderr, "npucmd: %s is not a 256 or 512 byte EEPROM image\n", argv[at + 1]);
            return 2;
        }
        memcpy(sfpd, file, 96);
        sfpn = 96;
    }
    int sfpcmd = reread || write || restore;
    int identity = !strcmp(cmd, "identity") && !count;
    int steer_dump = !strcmp(cmd, "steer-dump") && !count;
    int diag = 0;
    char diagnostic[128];
#ifdef XGS_U1_DIAGNOSTIC
    if (!strcmp(cmd, "u1-diag")) {
        if (diag_request(count, argv + at, diagnostic, sizeof diagnostic)) goto usage;
        diag = 1;
    }
#endif
    if (diag) {
        /* Diagnostic builds expose only fixed gate and read-only table operations. */
    } else if (rss && ((count == 1 && (!strcmp(argv[at], "status") || !strcmp(argv[at], "restore"))) ||
                (count == 2 && !strcmp(argv[at], "apply") && !number(argv[at + 1], 31, &a) && a))) {
        /* Fixed typed agent calls below; no wire command strings. */
    } else if (eeprom || sfpcmd) {
        /* EEPROM reads and writes use the fixed SFP library and typed commands. */
    } else if (identity || steer_dump) {
        /* The fixed hello schema returns the USFP process identity; steer-dump is a fixed
         * read-only library call. */
    } else if (!strcmp(cmd, "hello") && !count)
        q.op = ML2_HELLO;
    else if (!strcmp(cmd, "agent-ready") && !count)
        q.op = ML2_AGENT_READY;
    else if (!strcmp(cmd, "stp-cut") && count == 2 && !number(argv[at], 10, &a) &&
             !number(argv[at + 1], 2046, &b)) {
        q.op = ML2_STP_CUT;
        ml2_put16(q.args, a);
        ml2_put16(q.args + 2, b);
    } else if (!strcmp(cmd, "poe-status") && !count)
        kind = ML2_POE_STATUS;
    else if (!strcmp(cmd, "poe-set") && count == 2 && !number(argv[at], 99, &a) &&
             (!strcmp(argv[at + 1], "ON") || !strcmp(argv[at + 1], "OFF"))) {
        kind = ML2_POE_SET;
        b = !strcmp(argv[at + 1], "OFF");
    } else if (!strcmp(cmd, "sensors") && count <= 1 && (!count || !number(argv[at], 1, &a)))
        kind = ML2_SENSORS;
    else if (!strcmp(cmd, "probe") && !count)
        kind = ML2_PROBE;
    else if (!strcmp(cmd, "version") && !count)
        kind = ML2_VERSION_READ;
    else if (!strcmp(cmd, "ports") && !count)
        kind = ML2_PORTS;
    else if (!strcmp(cmd, "mib") && count == 1 && !number(argv[at], 10, &a))
        kind = ML2_MIB;
    else if (!strcmp(cmd, "atu") && count == 1 && !number(argv[at], 4094, &a))
        kind = ML2_ATU;
    else
        goto usage;
    if (kind) {
        q.op = ML2_WORK;
        ml2_put16(q.args, kind);
        ml2_put16(q.args + 2, a);
        ml2_put16(q.args + 4, b);
    }
    q.type = ML2_REQ;
    if (!rss && !identity && !steer_dump && !eeprom && !sfpcmd && !diag && ml2_validate(&q))
        goto usage;
    ml2_client c;
    if (q.op == ML2_STP_CUT)
        ml2_client_init_stp(&c);
    else
        ml2_client_init(&c, 0);
    c.peer = peer;
    c.key_path = key;
    if (seq) c.seq_path = seq;
    int rc;
    if (diag) {
        char *text = NULL;
        rc = ml2_client_text(&c, diagnostic, strlen(diagnostic), &text);
        if (!rc && fputs(text, stdout) == EOF) rc = -EIO;
        free(text);
    } else if (eeprom) {
        rc = sfp_eeprom(&c, argv[at]);
    } else if (reread) {
        char req[32];
        snprintf(req, sizeof req, "sfp reread %s\n", argv[at]);
        rc = sfp_line(&c, req);
    } else if (sfpcmd) {
        rc = sfp_write(&c, argv[at], write ? a : 0, sfpd, sfpn, pw);
    } else if (identity) {
        char *text = NULL;
        rc = ml2_client_text(&c, "hello 1\n", 8, &text);
        if (!rc && fputs(text, stdout) == EOF)
            rc = -EIO;
        free(text);
    } else if (steer_dump) {
        long bytes = 0;
        rc = ml2_client_steer_dump(&c, &bytes);
        if (!rc) printf("OK bytes=%ld file=/tmp/steer-dump.bin\n", bytes);
    } else if (rss) {
        char text[128];
        rc = ml2_client_rss(&c, !strcmp(cmd, "prs"), argv[at], a, text, sizeof text);
        if (!rc && fputs(text, stdout) == EOF)
            rc = -EIO;
    } else if (kind) {
        char *text = NULL;
        rc = ml2_client_job(&c, &q, &text);
        if (!rc && fwrite(text, 1, strlen(text), stdout) != strlen(text))
            rc = -EIO;
        free(text);
    } else {
        rc = ml2_client_call(&c, &q, &r, 90);
        if (!rc) {
            if (q.op == ML2_STP_CUT)
                printf("CUT %u/%u:%u\n", a, b, ml2_get32(r.args));
            else
                printf("OK value=%u\n", ml2_get32(r.args));
        }
    }
    if (rc == ML2_SFP_NO_MODULE && (eeprom || sfpcmd))
        fprintf(stderr, "npucmd: no module present in %s (or EEPROM not read yet)\n", argv[at]);
    else if (rc && rc != SFP_REFUSED)
        fprintf(stderr, "npucmd: operation failed (%d)\n", rc);
    ml2_client_close(&c);
    return rc ? 1 : 0;
usage:
    fprintf(stderr, "usage: npucmd bootstrap | pppoe-sid PPPD-PID |\n"
                    "       npucmd [--peer MAC --key FILE --seq PREFIX] "
                    "hello|identity|agent-ready|stp-cut "
                    "PORT MASK|poe-status|poe-set LABEL ON/OFF|sensors "
                    "[0/1]|probe|version|ports|mib PORT|atu VID|sfp-eeprom F1/F2|rss|prs "
                    "status|restore|apply MASK|steer-dump\n"
                    "       npucmd sfp-reread F1/F2 | sfp-write F1/F2 OFFSET HEX [PASSWORD] | "
                    "sfp-restore F1/F2 FILE [PASSWORD]\n"
                    "       PASSWORD: 8 hex digits for the SFF-8472 password entry (A2 bytes 123-126)\n");
#ifdef XGS_U1_DIAGNOSTIC
    fprintf(stderr, "diagnostic: u1-diag gate-block 0/1 | "
                    "rss-word/prs-word INSTANCE ENTRY HALFWORD\n");
#endif
    return 2;
}
