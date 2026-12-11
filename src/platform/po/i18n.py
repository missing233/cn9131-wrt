#!/usr/bin/env python3
"""WebUI translation tool: scans the _() strings of the JS views, menus and ACLs into platform.pot,
merges them into the per-language .po files and compiles the LuCI .lmo catalogs
(platform.zh-cn.lmo, platform.ja.lmo).

Follows luci's build/i18n-scan.pl and po2lmo (not in the OpenWrt SDK):
  * scan: _('...'), _("...") (with \\ escapes), "title" of menu.d/*.json, "description" of acl.d/*.json,
    and the added lines of <repo>/package/patched/luci-*/*.patch; strings the official base/firewall
    catalogs translate are left out (equal msgids merge in readdir order)
  * lmo: the format of luci-base/src/po2lmo.c (index sorted by key, values 4-byte aligned, last 4 bytes
    the big-endian index offset), key = SuperFastHash(trim(msgctxt\\x01 + msgid)), as sfh() in cbi.js.

usage: python3 i18n.py pot|merge|lmo|check|all   (called by build-i18n.sh)
"""
import json
import os
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
RES = ROOT / 'files/www/luci-static/resources'
MENU = ROOT / 'files/usr/share/luci/menu.d'
ACL = ROOT / 'files/usr/share/rpcd/acl.d'
POT = HERE / 'templates/platform.pot'
LANGS = {'zh_Hans': 'zh-cn', 'ja': 'ja'}   # po directory -> lmo language suffix
LMO_DIR = ROOT / 'files/usr/lib/lua/luci/i18n'
TOP = ROOT.parents[1]
LUCI_PATCHES = TOP / 'package/patched'   # strings the patches add to official LuCI packages (luci-*/*.patch)
DOMAIN = 'platform'
# luci-app-pbr uses the official luci-i18n-pbr-* catalogs; only strings they (or base/firewall) leave untranslated come here
PBR = TOP / 'package/luci-app-pbr/files'
# luci-app-passthrough has no catalog of its own: its strings that the official catalogs leave untranslated come here
PASSTHROUGH = TOP / 'package/luci-app-passthrough/files'
# official luci-i18n-{base,firewall,package-manager,pbr}-{zh-cn,ja} .lmo files; needed by scan()
OFFICIAL = Path(os.environ.get('LUCI_I18N_OFFICIAL', ''))

CALL = re.compile(r"""(?<![\w$.])_\(\s*(?P<q>['"])(?P<s>(?:\\.|(?!(?P=q)).)*)(?P=q)\s*(?:,\s*(?P<cq>['"])(?P<c>(?:\\.|(?!(?P=cq)).)*)(?P=cq)\s*)?\)""", re.S)


def js_unescape(s):
    def rep(m):
        e = m.group(1)
        return {'n': '\n', 't': '\t', 'r': '\r', "'": "'", '"': '"', '\\': '\\', '/': '/'}.get(e) or (
            chr(int(e[1:], 16)) if e[0] in 'ux' else e)
    return re.sub(r'\\(u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|.)', rep, s)


def scan():
    """[(msgctxt or None, msgid, [locations])] in order of first appearance."""
    found = {}
    order = []

    def add(ctx, msgid, where):
        key = (ctx, msgid)
        if key not in found:
            found[key] = []
            order.append(key)
        if where not in found[key]:
            found[key].append(where)

    for f in sorted(RES.rglob('*.js')):
        rel = f.relative_to(ROOT / 'files').as_posix()
        text = f.read_text(encoding='utf-8')
        for m in CALL.finditer(text):
            line = text.count('\n', 0, m.start()) + 1
            add(js_unescape(m.group('c')) if m.group('c') is not None else None, js_unescape(m.group('s')), '%s:%d' % (rel, line))
    if not os.environ.get('LUCI_I18N_OFFICIAL'):
        sys.exit('i18n.py: set LUCI_I18N_OFFICIAL to the directory of the official luci-i18n-*.lmo files')
    official = [lmo_keys(OFFICIAL.glob('*.%s.lmo' % suffix)) for suffix in LANGS.values()]
    covered = lambda ctx, msgid: all(sfh(lmo_key(ctx, msgid)) in keys for keys in official)
    for f in sorted(LUCI_PATCHES.glob('luci-*/*.patch')):
        rel = f.relative_to(TOP).as_posix()
        lines = f.read_text(encoding='utf-8').splitlines()
        key = lambda m: (js_unescape(m.group('c')) if m.group('c') is not None else None, js_unescape(m.group('s')))
        old = {key(m) for line in lines if line.startswith('-') and not line.startswith('---') for m in CALL.finditer(line)}
        for n, line in enumerate(lines, 1):
            if line.startswith('+') and not line.startswith('+++'):
                for m in CALL.finditer(line):
                    if key(m) not in old and not covered(*key(m)):
                        add(*key(m), '%s:%d' % (rel, n))
    for f in sorted((PBR / 'www').rglob('*.js')) + sorted((PASSTHROUGH / 'www').rglob('*.js')):
        text = f.read_text(encoding='utf-8')
        for m in CALL.finditer(text):
            ctx = js_unescape(m.group('c')) if m.group('c') is not None else None
            msgid = js_unescape(m.group('s'))
            if not covered(ctx, msgid):
                add(ctx, msgid, '%s:%d' % (f.relative_to(TOP).as_posix(), text.count('\n', 0, m.start()) + 1))
    for d, field in ((MENU, 'title'), (ACL, 'description'), (PBR / 'usr/share/luci/menu.d', 'title'), (PBR / 'usr/share/rpcd/acl.d', 'description'),
                     (PASSTHROUGH / 'usr/share/luci/menu.d', 'title'), (PASSTHROUGH / 'usr/share/rpcd/acl.d', 'description')):
        for f in sorted(d.glob('*.json')):
            rel = f.relative_to(TOP).as_posix()
            for n, line in enumerate(f.read_text(encoding='utf-8').splitlines(), 1):
                m = re.search(r'"%s"\s*:\s*"((?:\\.|[^"\\])*)"' % field, line)
                if m and (d.is_relative_to(ROOT) or not covered(None, json.loads('"%s"' % m.group(1)))):
                    add(None, json.loads('"%s"' % m.group(1)), '%s:%d' % (rel, n))
    return [(k[0], k[1], found[k]) for k in order]


def quote(s):
    return '"' + s.replace('\\', '\\\\').replace('"', '\\"').replace('\n', '\\n').replace('\t', '\\t') + '"'


def po_write(path, entries, header):
    out = ['# XGS WebUI translations (%s).' % header['lang'], 'msgid ""', 'msgstr ""',
           quote('Content-Type: text/plain; charset=UTF-8\n'), quote('Content-Transfer-Encoding: 8bit\n'),
           quote('Language: %s\n' % header['lang']), quote('Plural-Forms: %s\n' % header['plural']), '']
    for ctx, msgid, where, msgstr in entries:
        out.append('#: ' + ' '.join(where))
        if '%' in msgid:
            out.append('#, javascript-format')
        if ctx is not None:
            out.append('msgctxt ' + quote(ctx))
        out.append('msgid ' + quote(msgid))
        out.append('msgstr ' + quote(msgstr))
        out.append('')
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text('\n'.join(out), encoding='utf-8')


def po_read(path):
    """{(ctx, msgid): msgstr}; header and comments ignored."""
    res, cur, field = {}, {}, None
    def flush():
        if 'msgid' in cur and cur['msgid'] != '':
            res[(cur.get('msgctxt'), cur['msgid'])] = cur.get('msgstr', '')
    for line in path.read_text(encoding='utf-8').splitlines():
        if line.startswith('#'):
            continue
        m = re.match(r'(msgctxt|msgid|msgstr)\s+(".*")$', line)
        if m:
            if m.group(1) == 'msgctxt' or (m.group(1) == 'msgid' and field == 'msgstr'):
                flush(); cur = {}
            field = m.group(1)
            cur[field] = json.loads(m.group(2))
            continue
        m = re.match(r'(".*")$', line)
        if m and field:
            cur[field] += json.loads(m.group(1))
    flush()
    return res


def pot():
    entries = [(c, i, w, '') for c, i, w in scan()]
    po_write(POT, entries, {'lang': 'LANG', 'plural': 'nplurals=INTEGER; plural=EXPRESSION;'})
    return entries


def merge():
    entries = scan()
    pot()
    for lang in LANGS:
        path = HERE / lang / (DOMAIN + '.po')
        old = po_read(path) if path.exists() else {}
        plural = 'nplurals=1; plural=0;'
        po_write(path, [(c, i, w, old.get((c, i), '')) for c, i, w in entries], {'lang': lang, 'plural': plural})


def sfh(data):
    """Paul Hsieh SuperFastHash as in luci-base po2lmo.c and cbi.js sfh() (tail bytes as signed char)."""
    n = len(data)
    if n == 0:
        return 0
    m = 0xffffffff
    h = n
    u16 = lambda o: data[o] | (data[o + 1] << 8)
    s8 = lambda o: data[o] - 256 if data[o] > 127 else data[o]
    off = 0
    for _ in range(n >> 2):
        h = (h + u16(off)) & m
        tmp = ((u16(off + 2) << 11) ^ h) & m
        h = (((h << 16) & m) ^ tmp) & m
        h = (h + (h >> 11)) & m
        off += 4
    rem = n & 3
    if rem == 3:
        h = (h + u16(off)) & m
        h ^= (h << 16) & m
        h ^= (s8(off + 2) << 18) & m
        h = (h + (h >> 11)) & m
    elif rem == 2:
        h = (h + u16(off)) & m
        h ^= (h << 11) & m
        h = (h + (h >> 17)) & m
    elif rem == 1:
        h = (h + s8(off)) & m
        h ^= (h << 10) & m
        h = (h + (h >> 1)) & m
    h ^= (h << 3) & m
    h = (h + (h >> 5)) & m
    h ^= (h << 4) & m
    h = (h + (h >> 17)) & m
    h ^= (h << 25) & m
    h = (h + (h >> 6)) & m
    return h


def lmo_key(ctx, msgid):
    return (((ctx.strip() + '\x01') if ctx is not None else '') + msgid.strip()).encode('utf-8')


def lmo_keys(files):
    keys = set()
    for f in files:
        b = f.read_bytes()
        for o in range(struct.unpack('>I', b[-4:])[0], len(b) - 4, 16):
            keys.add(struct.unpack('>I', b[o:o + 4])[0])
    return keys


def lmo_bytes(table):
    """table: {(ctx, msgid): msgstr}; empty translations are left out."""
    items = {}
    for (ctx, msgid), val in table.items():
        if not val:
            continue
        items[sfh(lmo_key(ctx, msgid))] = val.encode('utf-8')
    body, index = b'', []
    for key in sorted(items):
        val = items[key]
        index.append((key, sfh(val), len(body), len(val)))
        body += val + b'\0' * ((4 - len(val) % 4) % 4)
    out = body
    for e in index:
        out += struct.pack('>4I', *e)
    return out + struct.pack('>I', len(body))


def lmo():
    for lang, suffix in LANGS.items():
        table = po_read(HERE / lang / (DOMAIN + '.po'))
        LMO_DIR.mkdir(parents=True, exist_ok=True)
        (LMO_DIR / ('%s.%s.lmo' % (DOMAIN, suffix))).write_bytes(lmo_bytes(table))


def check():
    """pot matches the sources, every .po translates every msgid, a compiled .lmo matches its .po.
    Returns the list of problems."""
    problems = []
    cur = scan()
    keys = [(c, i) for c, i, _ in cur]
    if not POT.exists() or set(po_read(POT)) != set(keys):
        problems.append('platform.pot does not match the _() strings of the sources (run build-i18n.sh)')
    for lang, suffix in LANGS.items():
        path = HERE / lang / (DOMAIN + '.po')
        table = po_read(path) if path.exists() else {}
        for k in keys:
            if not table.get(k):
                problems.append('%s: missing translation: %r' % (lang, k[1]))
        for k in table:
            if k not in set(keys):
                problems.append('%s: stale entry: %r' % (lang, k[1]))
        f = LMO_DIR / ('%s.%s.lmo' % (DOMAIN, suffix))
        if f.exists() and f.read_bytes() != lmo_bytes(table):
            problems.append('%s does not match %s (run build-i18n.sh)' % (f.name, path.name))
    return problems


if __name__ == '__main__':
    cmd = sys.argv[1] if len(sys.argv) > 1 else 'all'
    if cmd in ('pot',):
        pot()
    elif cmd == 'merge':
        merge()
    elif cmd == 'lmo':
        lmo()
    elif cmd == 'all':
        merge(); lmo()
    elif cmd == 'check':
        p = check()
        print('\n'.join(p) if p else 'ok')
        sys.exit(1 if p else 0)
    else:
        sys.exit(__doc__)
