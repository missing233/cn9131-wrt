#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "hardware.h"
#include "ml2proto.h"
#include "typed.h"
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <semaphore.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
_Static_assert(sizeof(ml2_poe_module) == 24 && offsetof(ml2_poe_module, budget) == 8,
               "BSP module ABI");
_Static_assert(sizeof(ml2_poe_port) == 28 && offsetof(ml2_poe_port, limit) == 8, "BSP port ABI");
typedef struct {
    char *p;
    size_t cap, len;
    int err;
} output;
static void add(output *o, const char *fmt, ...) {
    if (o->err)
        return;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(o->p + o->len, o->cap - o->len, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= o->cap - o->len) {
        o->err = -EOVERFLOW;
        return;
    }
    o->len += (size_t)n;
}
static int read_text(ml2_hardware *h, const char *p, char *out, size_t n) {
    char path[512];
    if (snprintf(path, sizeof path, "%s%s", h->root ? h->root : "", p) >= (int)sizeof path)
        return -EINVAL;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return -errno;
    size_t used = 0;
    int rc = 0;
    if (!n) {
        close(fd);
        return -EINVAL;
    }
    for (;;) {
        char extra;
        void *dst = used < n - 1 ? (void *)(out + used) : &extra;
        size_t left = used < n - 1 ? n - 1 - used : 1;
        ssize_t k = read(fd, dst, left);
        if (k < 0 && errno == EINTR)
            continue;
        if (k < 0) {
            rc = -errno;
            break;
        }
        if (!k)
            break;
        if (used == n - 1) {
            rc = -EOVERFLOW;
            break;
        }
        used += (size_t)k;
    }
    close(fd);
    out[used] = 0;
    return rc;
}
static const char *detection(unsigned x) {
    static const char *v[] = {"Unknown", "Short",     "High cpd",    "Low RSIG",
                              "Good",    "High RSIG", "Open Circuit"};
    return x < 7 ? v[x] : "Error";
}
static const char *classification(unsigned x) {
    static const char *v[] = {"Unknown", "Class 1", "Class 2", "Class 3",
                              "Class 4", "Error",   "Class 0", "Over-current"};
    return x < 8 ? v[x] : "Error";
}
static int poe(ml2_hardware *h, unsigned kind, unsigned label, unsigned state, output *o) {
    if (!h->poe_open || !h->poe_close || !h->poe_ports)
        return -ENOSYS;
    void *p = h->poe_open();
    if (!p)
        return -ENODEV;
    const char **labels = NULL;
    int count = 0, rc = -EIO;
    if (h->poe_ports(p, &labels, &count) || count < 1 || count > 32)
        goto done;
    if (kind == ML2_POE_SET) {
        char key[8];
        snprintf(key, sizeof key, "%u", label);
        int found = 0;
        for (int i = 0; i < count; i++)
            if (labels[i] && !strcmp(labels[i], key))
                found = 1;
        if (!found || state > 1) {
            rc = -EINVAL;
            goto done;
        }
        if (!h->poe_control) {
            rc = -ENOSYS;
            goto done;
        }
        rc = h->poe_control(p, key, (int)state) ? -EIO : 0; /* BSP ON=0, OFF=1 */
        if (!rc)
            add(o, "OK\n");
        goto done;
    }
    if (!h->poe_modules || !h->poe_module || !h->poe_info || !h->poe_mode) {
        rc = -ENOSYS;
        goto done;
    }
    const uint16_t *ids = NULL;
    int modules = 0;
    if (h->poe_modules(p, &ids, &modules) || modules < 1 || modules > 16)
        goto done;
    add(o, "Module ID|Module Status|PoE Ports List|Max. Budget(W)|\n");
    for (int i = 0; i < modules; i++) {
        ml2_poe_module m = {0};
        if (h->poe_module(p, ids[i], &m))
            goto done;
        add(o, "%u %s", ids[i], m.status == 0x32 || m.status == 0x33 ? "Good" : "Fault");
        for (int k = 0; k < count; k++)
            add(o, " %s", labels[k]);
        add(o, " %u\n", m.budget);
    }
    add(o, "Port Label|Power Enabled|Power "
           "Good|Detection(Valid?)|Classification(Valid?)|Priority|Power "
           "Limit(W)|Power(W)|Voltage(V)|Current(mA)|\n");
    for (int i = 0; i < count; i++) {
        ml2_poe_port s = {0};
        int mode = 0;
        char limit[32];
        if (h->poe_info(p, labels[i], &s))
            goto done;
        if (s.type) {
            if (h->poe_mode(p, labels[i], &mode))
                goto done;
            snprintf(limit, sizeof limit, "%s", mode == 'T' ? "AT" : "AF");
        } else
            snprintf(limit, sizeof limit, "%u", s.limit);
        add(o, "%s %s %s %s(%u) %s(%u) %s %s", labels[i], s.enabled ? "Yes" : "No",
            s.good ? "Yes" : "No", detection(s.detection), s.det_valid,
            classification(s.classification), s.class_valid,
            s.priority == 0   ? "HIGH"
            : s.priority == 1 ? "MEDIUM"
            : s.priority == 2 ? "LOW"
                              : "Error",
            limit);
        if (s.enabled)
            add(o, " %u %.1f %.0f", s.power, s.voltage * 0.005835, s.current * 0.12207);
        add(o, "\n");
    }
    rc = o->err;
done:
    h->poe_close(p);
    return rc;
}
static int smi_wait(ml2_hardware *h, void *m) {
    for (int i = 0; i < 200; i++) {
        uint16_t v;
        if (h->mdio_read(m, 2, 28, 24, &v))
            return -EIO;
        if (!(v & 0x8000))
            return 0;
        usleep(100);
    }
    return -ETIMEDOUT;
}
static int phy_read(ml2_hardware *h, void *m, unsigned p, unsigned r, uint16_t *v) {
    if (smi_wait(h, m) || h->mdio_write(m, 2, 28, 24, (uint16_t)(0x9800 | (p << 5) | r)) ||
        smi_wait(h, m) || h->mdio_read(m, 2, 28, 25, v))
        return -EIO;
    return 0;
}
static int phy_write(ml2_hardware *h, void *m, unsigned p, unsigned r, uint16_t v) {
    if (smi_wait(h, m) || h->mdio_write(m, 2, 28, 25, v) ||
        h->mdio_write(m, 2, 28, 24, (uint16_t)(0x9400 | (p << 5) | r)) || smi_wait(h, m))
        return -EIO;
    return 0;
}
int ml2_phy_temperature(ml2_hardware *h, void *m, unsigned p, int *temp, uint16_t *before,
                        uint16_t *after) {
    if (p < 1 || p > 8)
        return -EINVAL;
    /* -ENODATA: no reading, page untouched or restored; -EIO: page restore not verified */
    if (phy_read(h, m, p, 22, before))
        return -ENODATA;
    int rc = phy_write(h, m, p, 22, 6);
    uint16_t v = 0;
    if (!rc)
        rc = phy_read(h, m, p, 28, &v);
    /* Also restore after a failed page write: its completion is uncertain. */
    int restore = phy_write(h, m, p, 22, *before);
    if (phy_read(h, m, p, 22, after) || restore || *after != *before)
        return -EIO;
    if (rc)
        return -ENODATA;
    *temp = ((int)(v & 255) - 75) * 1000;
    return 0;
}
/* whole-string decimal below 100, else -1 (platform labels and port numbers) */
static int small(const char *s) {
    int v = 0;
    if (!s || !*s || strspn(s, "0123456789") != strlen(s) || strlen(s) > 2)
        return -1;
    for (; *s; s++)
        v = v * 10 + (*s - '0');
    return v;
}
static int sensors(ml2_hardware *h, unsigned with_phy, output *o) {
    char p[128], type[80], temp[64];
    for (int i = 0; i < 128; i++) {
        snprintf(p, sizeof p, "/sys/class/thermal/thermal_zone%d/type", i);
        if (read_text(h, p, type, sizeof type))
            continue;
        type[strcspn(type, "\r\n")] = 0;
        const char *zones[] = {"ap-thermal-ic",   "ap-thermal-cpu0", "ap-thermal-cpu1",
                               "ap-thermal-cpu2", "ap-thermal-cpu3", "f2400078.thermal",
                               "f4400078.thermal"};
        int known = 0;
        for (unsigned z = 0; z < sizeof zones / sizeof *zones; z++)
            if (!strcmp(type, zones[z]))
                known = 1;
        if (!known)
            continue;
        snprintf(p, sizeof p, "/sys/class/thermal/thermal_zone%d/temp", i);
        if (!read_text(h, p, temp, sizeof temp)) {
            char *end;
            errno = 0;
            long n = strtol(temp, &end, 10);
            if (!errno && end != temp && !end[strspn(end, " \t\r\n")] && n >= -40000 && n <= 150000)
                add(o, "Z %s %ld\n", type, n);
        }
    }
    if (!with_phy)
        return o->err;
    /* PHYs from the platform table: 88E6193X internal PHYs (phy=MVL6193 on switch port "1:<p>") read
     * here, one "S <p>" line each; NPU port PHYs (AQR412) through the vendor library, "P <label>" in
     * label order. */
    if (!h->plt_open || !h->plt_close || !h->plt_get)
        return o->err;
    void *pdb = h->plt_open(O_RDONLY);
    if (!pdb)
        return o->err;
    unsigned asic[32], nasic = 0, aqr[32], naqr = 0;
    for (int i = 0; i < 32; i++) {
        char key[48];
        snprintf(key, sizeof key, "npu0.phy%d.phy", i);
        const char *chip = h->plt_get(pdb, key);
        snprintf(key, sizeof key, "npu0.phy%d.label", i);
        const char *label = h->plt_get(pdb, key);
        if (!chip || !label)
            continue;
        int n = small(label);
        if (!strcmp(chip, "AQR412") && n >= 0)
            aqr[naqr++] = (unsigned)n;
        snprintf(key, sizeof key, "npu0.phy%d.eth", i);
        const char *eth = h->plt_get(pdb, key);
        if (strcmp(chip, "MVL6193") || !eth)
            continue;
        snprintf(key, sizeof key, "npu0.eth%s.port", eth);
        const char *at = h->plt_get(pdb, key);
        n = at && !strncmp(at, "1:", 2) ? small(at + 2) : -1;
        if (n >= 1 && n <= 8)   /* the chip's copper PHYs are on ports 1..8 */
            asic[nasic++] = (unsigned)n;
    }
    for (unsigned i = 1; i < naqr; i++)
        for (unsigned k = i; k && aqr[k - 1] > aqr[k]; k--) {
            unsigned t = aqr[k];
            aqr[k] = aqr[k - 1];
            aqr[k - 1] = t;
        }
    /* The sensor is powered with its PHY: a powered-down PHY reads 0 (-75 C). The PHY semaphore is
     * held per PHY, as in the vendor library. */
    if (nasic && h->mdio_open && h->mdio_close && h->mdio_read && h->mdio_write) {
        void *m = h->mdio_open(0);
        sem_t *lock = sem_open("/mvmdio-uio-phy", 0);
        for (unsigned i = 0; m && lock != SEM_FAILED && i < nasic; i++) {
            unsigned port = asic[i];
            int locked = 0;
            for (int attempt = 0; attempt < 100; attempt++) {
                if (!sem_trywait(lock)) {
                    locked = 1;
                    break;
                }
                if (errno != EAGAIN && errno != EINTR)
                    break;
                usleep(20000);
            }
            if (!locked) {
                add(o, "G %u unavailable error\n", port);
                break;
            }
            uint16_t before = 0, after = 0;
            int t = 0, rc = ml2_phy_temperature(h, m, port, &t, &before, &after);
            sem_post(lock);
            if (rc)
                add(o, "S %u error\n", port);
            else if (t == -75000)
                add(o, "S %u off\n", port);
            else
                add(o, "S %u %d\n", port, t);
            add(o, "G %u %u %s%u\n", port, before, rc == -EIO ? "error-" : "", after);
        }
        if (m)
            h->mdio_close(m);
        if (lock != SEM_FAILED)
            sem_close(lock);
    }
    for (unsigned i = 0; h->phy_find && h->phy_temp && i < naqr; i++) {
        char l[8];
        int phy, t1, t2;
        snprintf(l, sizeof l, "%u", aqr[i]);
        if (!h->phy_find(pdb, l, &phy) && !h->phy_temp(pdb, phy, &t1, &t2))
            add(o, "P %u phy%d temperatures %d %d\n", aqr[i], phy, t1, t2);
    }
    h->plt_close(pdb);
    return o->err;
}
static int probe(ml2_hardware *h, output *o) {
    char p[512], comm[64], boot[128], up[64];
    snprintf(p, sizeof p, "%s/proc", h->root ? h->root : "");
    DIR *d = opendir(p);
    if (!d)
        return -errno;
    add(o, "XGSW_P=");
    struct dirent *e;
    while ((e = readdir(d))) {
        if (strspn(e->d_name, "0123456789") != strlen(e->d_name) || !*e->d_name)
            continue;
        snprintf(p, sizeof p, "/proc/%.20s/comm", e->d_name);
        if (!read_text(h, p, comm, sizeof comm) && !strcmp(comm, "usfp\n"))
            add(o, "%s ", e->d_name);
    }
    closedir(d);
    if (read_text(h, "/proc/sys/kernel/random/boot_id", boot, sizeof boot) ||
        read_text(h, "/proc/uptime", up, sizeof up))
        return -EIO;
    boot[strcspn(boot, "\r\n")] = 0;
    up[strcspn(up, " \r\n")] = 0;
    add(o, "\nXGSW_B=%s\nXGSW_U=%s\nXGSW_END\n", boot, up);
    return o->err;
}
/* Fixed schema -> local C library call. No shell or tool invocation. The one
 * worker owns staged plans and output snapshots, so result chunks cannot mix. */
static int typed(ml2_hardware *h, const uint8_t args[ML2_ARGS], char *text, size_t n) {
    char command[ML2_TEXT_MAX];
    int target, multi;
    int rc = ml2_text_decode(args, command, sizeof command, &target, &multi);
    if (rc)
        return rc;
    if (target == ML2_AGENT)
        return h->agent ? h->agent(h->agent_ud, args, text, n) : -ENOTCONN;
    unsigned id = ml2_get16(args);
    if (id == 200) {
        if (snprintf(text, n, "%s\n", h->identity) >= (int)n)
            return -EOVERFLOW;
        return 0;
    }
    if (id == 202) {
        if (!h->asic_led)
            return -ENOSYS;
        snprintf(text, n, "OK %ld\n", h->asic_led((long)((uint64_t)args[2] | (uint64_t)args[3] << 8 |
                                             (uint64_t)ml2_get16(args + 4) << 16 |
                                             (uint64_t)args[6] << 32)));
        return 0;
    }
    if (!h->asic_cmd || strncmp(command, "asic ", 5))
        return -ENOSYS;
    char *av[64], *save;
    int ac = 0;
    for (char *p = strtok_r(command + 5, " ", &save); p; p = strtok_r(NULL, " ", &save)) {
        if (ac == 64)
            return -E2BIG;
        av[ac++] = p;
    }
    char line[1024];
    int got = h->asic_cmd(ac, av, line, sizeof line);
    if (got <= 0 || got >= (int)sizeof line || line[got - 1] != '\n')
        return -EPROTO;
    output o = {.p = text, .cap = n};
    add(&o, "%s", line);
    if (multi && !strncmp(line, "OK ", 3)) {
        char *end;
        long count = strtol(line + 3, &end, 10);
        if (count < 0 || count > 8192 || strcmp(end, "\n"))
            return -EPROTO;
        for (int i = 0; i < count; i++) {
            char index[24];
            snprintf(index, sizeof index, "%d", i);
            char *get[] = {"line", index};
            got = h->asic_cmd(2, get, line, sizeof line);
            if (got <= 0 || got >= (int)sizeof line || strncmp(line, "OK ", 3) ||
                line[got - 1] != '\n')
                return -EPROTO;
            add(&o, "%s", line);
            if (o.err)
                return o.err;
        }
    }
    return o.err;
}
int ml2_hardware_run(void *ud, const ml2_msg *q, char *text, size_t n) {
    ml2_hardware *h = ud;
    output o = {.p = text, .cap = n};
    if (!n)
        return -EINVAL;
    text[0] = 0;
    if (q->op == ML2_TYPED)
        return typed(h, q->args, text, n);
    if (q->op == ML2_TYPED_MULTI) {
        /* Entries run in order on this one worker, one answer line each; the first
         * entry that fails at the library boundary fails the whole job, as its own job would. */
        unsigned count = ml2_get16(q->args);
        size_t at = 2, len = 0;
        for (unsigned i = 0; i < count; i++) {
            uint8_t one[ML2_ARGS] = {0};
            int size = ml2_typed_entry(q->args + at, ML2_ARGS - at,NULL,NULL);
            if (size < 0)
                return size;
            memcpy(one, q->args + at, (size_t)size);
            at += (size_t)size;
            int rc = typed(h, one, text + len, n - len);
            if (rc)
                return rc;
            len += strlen(text + len);
        }
        return 0;
    }
    unsigned kind = ml2_get16(q->args), a = ml2_get16(q->args + 2), b = ml2_get16(q->args + 4);
    switch (kind) {
    case ML2_POE_STATUS:
    case ML2_POE_SET:
        return poe(h, kind, a, b, &o);
    case ML2_SENSORS:
        return sensors(h, a, &o);
    case ML2_PROBE:
        return probe(h, &o);
    case ML2_VERSION_READ:
        return read_text(h, "/etc/sfversion", text, n);
    case ML2_PORTS:
    case ML2_MIB:
    case ML2_ATU:
        return h->asic_info ? h->asic_info(kind, a, text, (int)n) : -ENOSYS;
    default:
        return -EOPNOTSUPP;
    }
}
int ml2_hardware_open(ml2_hardware *h, void *asic) {
    memset(h, 0, sizeof *h);
    h->lib = dlopen("libsbsp.so.1", RTLD_NOW | RTLD_LOCAL);
    if (asic) {
        *(void **)(&h->asic_info) = dlsym(asic, "xgsasic_ml2_info");
        *(void **)(&h->asic_cmd) = dlsym(asic, "xgsasic_cmd");
        *(void **)(&h->asic_led) = dlsym(asic, "xgsasic_led");
    }
    if (!h->lib)
        return -ENODEV;
#define BIND(field, name) *(void **)(&h->field) = dlsym(h->lib, name)
    BIND(poe_open, "xgs_poe_open");
    BIND(poe_close, "xgs_poe_close");
    BIND(poe_modules, "xgs_poe_module_get_modules");
    BIND(poe_module, "xgs_poe_module_get_info");
    BIND(poe_ports, "xgs_poe_get_all_ports");
    BIND(poe_info, "xgs_poe_port_get_info");
    BIND(poe_mode, "xgs_poe_port_get_power_mode");
    BIND(poe_control, "xgs_poe_port_control");
    BIND(plt_open, "xgs_plt_open");
    BIND(plt_close, "xgs_plt_close");
    BIND(plt_get, "xgs_plt_get");
    BIND(phy_find, "xgs_plt_find_phy_from_label");
    BIND(phy_temp, "xgs_tmp_read_phy");
    BIND(mdio_open, "xgs_mdio_open");
    BIND(mdio_close, "xgs_mdio_close");
    BIND(mdio_read, "xgs_mdio_read_switch");
    BIND(mdio_write, "xgs_mdio_write_switch");
#undef BIND
    return 0;
}
