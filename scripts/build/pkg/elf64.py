"""Minimal ELF64 little-endian reader: sections, symbols, RELA relocations (no third-party modules)."""
import struct


class Elf:
    def __init__(self, path):
        with open(path, 'rb') as source:
            self.b = b = source.read()
        if b[:4] != b'\x7fELF' or b[4] != 2:
            raise ValueError(path + ': not ELF64')
        phoff, shoff = struct.unpack_from('<QQ', b, 0x20)
        phentsize, phnum = struct.unpack_from('<HH', b, 0x36)
        self.ph = [struct.unpack_from('<IIQQQQQQ', b, phoff + i * phentsize) for i in range(phnum)]
        shentsize, shnum, shstrndx = struct.unpack_from('<HHH', b, 0x3a)
        self.type, = struct.unpack_from('<H', b, 0x10)
        sh = [struct.unpack_from('<IIQQQQIIQQ', b, shoff + i * shentsize) for i in range(shnum)] if shoff and shnum else []
        self.sec = []
        names = sh[shstrndx] if sh else None
        for s in sh:
            n = b[names[4] + s[0]:b.index(b'\0', names[4] + s[0])].decode()
            self.sec.append(dict(name=n, type=s[1], flags=s[2], addr=s[3], off=s[4], size=s[5], link=s[6], info=s[7], entsize=s[9]))
        self.syms = []
        for s in self.sec:
            if s['type'] in (2, 11):  # SYMTAB, DYNSYM
                strs = self.sec[s['link']]
                for i in range(s['size'] // 24):
                    st_name, info, other, shndx, value, size = struct.unpack_from('<IBBHQQ', b, s['off'] + i * 24)
                    nm = b[strs['off'] + st_name:b.index(b'\0', strs['off'] + st_name)].decode(errors='replace')
                    self.syms.append(dict(name=nm, shndx=shndx, value=value, size=size, tab=self.sec.index(s)))

    def data(self, idx, off, n):
        s = self.sec[idx]
        return self.b[s['off'] + off:s['off'] + off + n]

    def relas(self):
        """yield (target section index, r_offset, symbol dict or None, type, addend)"""
        for s in self.sec:
            if s['type'] != 4:
                continue
            symtab = [x for x in self.syms if x['tab'] == s['link']]
            for i in range(s['size'] // 24):
                off, info, add = struct.unpack_from('<QQq', self.b, s['off'] + i * 24)
                si = info >> 32
                yield s['info'], off, (symtab[si] if si < len(symtab) else None), info & 0xffffffff, add

    def cstr_at_vaddr(self, va):
        for s in self.sec:
            if s['addr'] <= va < s['addr'] + s['size'] and s['type'] != 8:
                o = s['off'] + va - s['addr']
                return self.b[o:self.b.index(b'\0', o)].decode(errors='replace')
        return None

    def bytes_at_vaddr(self, va, n):
        for s in self.sec:
            if s['addr'] <= va < s['addr'] + s['size'] and s['type'] != 8:
                o = s['off'] + va - s['addr']
                return self.b[o:o + n]
        return None


class Dso:
    """Shared object through its program headers only (OpenWrt sstrip removes section headers)."""
    def __init__(self, path):
        self.e = Elf(path)
        self.b = self.e.b
        self.load = [(p[3], p[2], p[5]) for p in self.e.ph if p[0] == 1]   # vaddr, offset, filesz
        dyn = [p for p in self.e.ph if p[0] == 2][0]
        tags = {}
        for i in range(dyn[5] // 16):
            t, v = struct.unpack_from('<qQ', self.b, dyn[2] + i * 16)
            if t == 0:
                break
            tags[t] = v
        self.rela = []
        if 7 in tags:   # DT_RELA, DT_RELASZ
            o = self.off(tags[7])
            for i in range(tags[8] // 24):
                self.rela.append(struct.unpack_from('<QQq', self.b, o + i * 24))

    def off(self, va):
        for v, o, n in self.load:
            if v <= va < v + n:
                return o + va - v
        return None

    def read(self, va, n):
        o = self.off(va)
        return None if o is None else self.b[o:o + n]

    def cstr(self, va):
        o = self.off(va)
        return None if o is None else self.b[o:self.b.index(b'\0', o)].decode(errors='replace')
