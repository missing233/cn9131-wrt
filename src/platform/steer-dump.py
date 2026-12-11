#!/usr/bin/env python3
"""Decode a PP2 classifier snapshot written by xgssteer_dump (npucmd steer-dump on the x86,
file /tmp/steer-dump.bin on the NPU): lookup-decode table (both ways), flow table
and C2 TCAM of both PP2 instances, with the chain each IPv4 lookup id points at and how it
compares with the layouts steer.c knows.

  steer-dump.py DUMP            decode one snapshot
  steer-dump.py DUMP1 DUMP2     decode DUMP2 and list every register word that differs from DUMP1

Bit layout: mv_pp2x_hw_type.h / pp2_hw_type.h of the SDK (flow entry words, lookup entry,
C2 TCAM word 4 = port bitmap << 8 | lookup type)."""
import struct, sys

MAGIC = 0x31445358
FLOWS = [8, 9, 10, 11, 16, 17, 18, 19, 24, 25]        # IPv4 lookup ids steer.c relocates
KERNEL_FLOWS = list(range(8, 30))                       # MVPP2_PRS_FL_START .. LAST-1
STEER_LU = 61
LKP_EN = 1 << 25
ENGINES = {0: "none", 1: "C2", 2: "C3A", 3: "C3B", 4: "C4", 6: "C3HA", 7: "C3HB"}   # pp2_hw_type.h enum
TRAIL_MAGIC = (63 << 9) | (STEER_LU << 3)                # steer.c bookkeeping entry after LAST (18-bit word 1)
LKP_TYPES = {0: "hash", 1: "vlan-pri", 2: "dscp-pri", 3: "default", 4: "musdk-hash", 5: "musdk-vlan",
             6: "musdk-dscp", 7: "musdk-port-def", 8: "musdk-cls", STEER_LU: "STEER"}
MAX_CHAIN = 20                                          # MUSDK MVPP2_CLS_DEF_FLOW_LEN


def load(path):
    data = open(path, "rb").read()
    words = struct.unpack("<%dI" % (len(data) // 4), data)
    if len(words) < 6 or words[0] != MAGIC or words[1] != 2:
        sys.exit("%s: not a steer dump" % path)
    _, ninst, nlkp, nflow, nc2, c2w = words[:6]
    per = nlkp + nflow * 3 + nc2 * c2w
    if len(words) != 6 + ninst * per:
        sys.exit("%s: truncated (%d words, want %d)" % (path, len(words), 6 + ninst * per))
    inst = []
    for i in range(ninst):
        b = 6 + i * per
        lkp = words[b:b + nlkp]
        f = words[b + nlkp:b + nlkp + nflow * 3]
        flow = [f[k:k + 3] for k in range(0, len(f), 3)]
        c = words[b + nlkp + nflow * 3:b + per]
        c2 = [c[k:k + c2w] for k in range(0, len(c), c2w)]
        inst.append((lkp, flow, c2))
    return words, inst


def flow_fields(e):
    w0, w1, w2 = e
    return dict(last=w0 & 1, engine=(w0 >> 1) & 7, port=(w0 >> 4) & 0xff, port_type=(w0 >> 12) & 3,
                port_sel=(w0 >> 23) & 1, nfields=w1 & 7, lkp_type=(w1 >> 3) & 0x3f, prio=(w1 >> 9) & 0x3f,
                seq=(w1 >> 15) & 7, fields=[(w2 >> (6 * k)) & 0x3f for k in range(w1 & 7)])


def flow_str(i, e):
    if e[0] == 0 and e[1] == TRAIL_MAGIC:
        return "  [%3d] %08x %08x %08x  steer trailer: original chain at %d, %d entries" % (i, e[0], e[1], e[2], e[2] & 0x1ff, e[2] >> 16)
    f = flow_fields(e)
    return ("  [%3d] %08x %08x %08x  %-8s lkp=%-2d(%s) ports=%02x prio=%d fields=%s%s" %
            (i, e[0], e[1], e[2], ENGINES.get(f["engine"], "?"), f["lkp_type"],
             LKP_TYPES.get(f["lkp_type"], "?"), f["port"], f["prio"],
             ",".join("%d" % x for x in f["fields"]), " LAST" if f["last"] else ""))


def chain(flow, p):
    """entries from p to the first LAST bit, at most MAX_CHAIN; None when it never ends"""
    out = []
    while p < len(flow) and len(out) < MAX_CHAIN:
        out.append(p)
        if flow[p][0] & 1:
            return out
        p += 1
    return None


def classify(lid, lkp, flow):
    v = lkp[lid]
    ptr, en, rxq = (v >> 16) & 0x1ff, bool(v & LKP_EN), v & 0xff
    notes = []
    if not en:
        notes.append("lookup disabled")
    if rxq:
        notes.append("rxq=%d" % rxq)
    if v & ~((0x1ff << 16) | LKP_EN | 0xff):
        notes.append("unknown bits %08x" % (v & ~((0x1ff << 16) | LKP_EN | 0xff)))
    layout = []
    if lid in KERNEL_FLOWS:
        if ptr == (lid - 8) * 5:
            layout.append("kernel mvpp2 (id-8)*5")
        if ptr == 1 + 20 * (lid - 8):
            layout.append("musdk 1+20*(id-8)")
    head = flow_fields(flow[ptr])
    c = chain(flow, ptr)
    if head["engine"] == 1 and head["lkp_type"] == STEER_LU:
        t = flow[c[-1] + 1] if c and c[-1] + 1 < len(flow) else (0, 0, 0)
        if t[0] == 0 and t[1] == TRAIL_MAGIC and (t[2] >> 16) == len(c) - 1:
            layout.append("steer chain -> orig %d len %d" % (t[2] & 0x1ff, t[2] >> 16))
        else:
            layout.append("steer head without a valid trailer")
    elif c is None:
        notes.append("no LAST within %d entries" % MAX_CHAIN)
    else:
        defaults = sum(1 for i in c if flow_fields(flow[i])["engine"] == 1 and flow_fields(flow[i])["lkp_type"] == 3)
        if defaults != 1:
            notes.append("%d default C2 lookups in the chain (steer.c needs exactly one)" % defaults)
    return ptr, en, layout, notes


def decode(inst):
    for n, (lkp, flow, c2) in enumerate(inst):
        print("== PP2 instance %d" % n)
        print("-- lookup-decode entries (way 0 | way 1), enabled only")
        for lid in range(64):
            for way in (0, 1):
                v = lkp[lid + 64 * way]
                if v & LKP_EN or v:
                    print("  lkp %2d way %d: %08x ptr=%3d rxq=%d en=%d" % (lid, way, v, (v >> 16) & 0x1ff, v & 0xff, bool(v & LKP_EN)))
        print("-- chains of the enabled way-0 lookup ids")
        for lid in range(64):
            if not lkp[lid] & LKP_EN:
                continue
            ptr, en, layout, notes = classify(lid, lkp, flow)
            tag = "IPv4-steered" if lid in FLOWS else ("kernel" if lid in KERNEL_FLOWS else "other")
            print("  lkp %2d (%s): ptr=%d layout=[%s] %s" % (lid, tag, ptr, "; ".join(layout) or "unknown", "; ".join(notes)))
            c = chain(flow, ptr)
            if c is None:
                print("    chain without LAST within %d entries" % MAX_CHAIN)
                c = list(range(ptr, min(ptr + MAX_CHAIN, len(flow))))
            if "steer chain" in " ".join(layout) and c[-1] + 1 < len(flow):
                c = c + [c[-1] + 1]
            for i in c:
                print("  " + flow_str(i, flow[i]))
        print("-- flow table: non-zero entries outside the chains above")
        inchain = set()
        for lid in range(64):
            if lkp[lid] & LKP_EN:
                c = chain(flow, (lkp[lid] >> 16) & 0x1ff) or []
                inchain.update(c)
        free_top = 0
        for i in range(len(flow) - 1, -1, -1):
            if any(flow[i]):
                break
            free_top += 1
        for i, e in enumerate(flow):
            if any(e) and i not in inchain:
                print(flow_str(i, e))
        print("  all-zero run at the top of the flow table: %d entries (%d..511)" % (free_top, len(flow) - free_top))
        print("-- C2 TCAM: valid entries (index, words, lookup type, ports, action, attr0, hits)")
        steer_entries = 0
        for i, e in enumerate(c2):
            valid, tcam, act_data, act, attr, hit = e[0], e[1:6], e[6], e[7], e[8:12], e[12]
            if not valid:
                continue
            lt = tcam[4] & 0x3f
            steer_entries += lt == STEER_LU
            print("  [%3d] tcam=%s lkp=%d(%s) ports=%02x act_data=%08x act=%08x attr0=%08x attr2=%08x hits=%d" %
                  (i, " ".join("%08x" % t for t in tcam), lt, LKP_TYPES.get(lt, "?"), (tcam[4] >> 8) & 0xff,
                   act_data, act, attr[0], attr[2], hit))
        print("  C2 entries of lookup type %d (steer): %d" % (STEER_LU, steer_entries))


C2_FIELDS = ("valid", "tcam0", "tcam1", "tcam2", "tcam3", "tcam4", "act_data", "act",
             "attr0", "attr1", "attr2", "attr3", "hit")


def where(words, i):
    """Name of word i: header, or instance / lookup-decode / flow entry word / C2 entry field."""
    if i < 6:
        return "header %d" % i
    _, ninst, nlkp, nflow, nc2, c2w = words[:6]
    per = nlkp + nflow * 3 + nc2 * c2w
    inst, o = divmod(i - 6, per)
    if o < nlkp:
        return "inst %d lkp way %d id %d" % (inst, o // 64, o % 64)
    o -= nlkp
    if o < nflow * 3:
        return "inst %d flow %d word %d" % (inst, o // 3, o % 3)
    o -= nflow * 3
    e, f = divmod(o, c2w)
    return "inst %d C2 %d %s" % (inst, e, C2_FIELDS[f] if f < len(C2_FIELDS) else "word %d" % f)


def diff(a, b):
    print("== differing words (index: old -> new; C2 hit counters are statistics, not configuration)")
    n = cfg = 0
    for i, (x, y) in enumerate(zip(a, b)):
        if x != y:
            n += 1
            name = where(a, i)
            cfg += not name.endswith(" hit")
            print("  word %5d %-26s %08x -> %08x" % (i, "(" + name + "):", x, y))
    print("  %d words differ, %d of them configuration" % (n, cfg))


def main(argv):
    if len(argv) not in (2, 3):
        sys.exit(__doc__)
    words, inst = load(argv[-1])
    decode(inst)
    if len(argv) == 3:
        old, _ = load(argv[1])
        diff(old, words)


if __name__ == "__main__":
    main(sys.argv)
