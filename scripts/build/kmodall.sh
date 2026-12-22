#!/bin/bash
# kmodall.sh: full kmod feed for the XGS13x kernel: every kmod-* of the OpenWrt 24.10.8 x86/64 kmods feed
# that builds against the vendor 6.6.116 kernel without changing vmlinux or a vendor module.
#   bash kmodall.sh analyze        candidates: $W/analysis.json, $W/opts-want.txt (pkg/kmodall-analyze.py)
#   bash kmodall.sh base           experiment tree $W/xtree (full copy of the 1.0.5 kernel tree): vmlinux + all modules
#                                  of the base configuration, snapshot $W/base.snap
#   bash kmodall.sh exp <opts> <name>  that option set on top of the base config: build, snapshot, attribute every changed
#                                  object of vmlinux or a base module (pkg/kmodall-diff.py) -> $W/log/exp-<name>.txt
#   bash kmodall.sh prepare        module tree $W/ktree-m: kbuild.sh prepare with CONFIG_OPTS + pkg/kmodall-opts.txt (the
#                                  accepted set: the last identical round of opts-round)
#   bash kmodall.sh build          every module the feed ships, make M=<dir> in a hardlinked copy (kbuild.sh build_std rules)
#   bash kmodall.sh feed           spec, ipks, Packages(.gz), usign signature -> $W/out
#   bash kmodall.sh verify         vermagic, struct module size, symbol resolution, 1.0.5 feed equality
#
# Env: W work directory (default ./kmodall); src/ a copy of scripts/build; TREE this source tree;
#   KREL the 1.0.5 build (ktree-k, kb/ktree-m, kb/out, kb/out-opkg); SDK, BASETREE, VENDOR_MODS, USIGN, J.
set -euo pipefail
W=${W:-$PWD/kmodall}
KREL=${KREL:-$W/rel105}
SDK=${SDK:-$W/sdk}
BASETREE=${BASETREE:-$W/basetree}   # 1.0.5 image module tree before the image build replacements
IMGTREE=$W/imgtree   # BASETREE with the replacements applied
VENDOR_MODS=${VENDOR_MODS:-$W/vendor-modules}
J=${J:-6}
S=$W/src
TREE=${TREE:-$(cd "$(dirname "$0")/../.." && pwd)}
X=$W/xtree
. "$W/env.sh"   # host tool flags, fixed KBUILD_BUILD_*
progress() { echo "$(date +%T) $*" >> "$W/log/progress"; }

imgtree() {
  # BASETREE holds absolute links: replace them, never write through
  rm -rf "${W:?}/imgtree"; cp -a "$BASETREE" "$IMGTREE"
  ( cd "$KREL/kb/out-vendor" && find . -name '*.ko' ) | while read -r f; do cp --remove-destination "$KREL/kb/out-vendor/$f" "$IMGTREE/$f"; done
  cp --remove-destination "$KREL/out-kernel/nf_conntrack-rel105.ko" "$IMGTREE/net/netfilter/nf_conntrack.ko"
  cp --remove-destination "$KREL/out-kernel/esp4_offload-rel105.ko" "$IMGTREE/net/ipv4/esp4_offload.ko"
}

snap() { ( cd "$1" && { sha256sum vmlinux; find . -name '*.o' -o -name '*.ko' | grep -v '\.mod\.o$' | sort | xargs -r sha256sum; } ) > "$2"; }

analyze() {
  python3 "$S/pkg/kmodall-analyze.py" "$W" "$X" "$BASETREE" "$KREL/kb/out" "$KREL/kb/out-opkg" "$SDK" "$W/config.base"
}

base() {
  [ -d "$X" ] || cp -a "$KREL/ktree-k" "$X"
  cd "$X"; cp .config "$W/config.base"
  progress "base start"
  nice -n 19 make -j"$J" vmlinux modules > "$W/log/base-build.log" 2>&1
  snap . "$W/base.snap"
  progress "base done $(sha256sum vmlinux | cut -c1-16)"
}

# option set of a round: opts-want + dependencies found so far, minus kmodall-excluded.txt and
# CONFIG_OPTS disables, plus kmodall-off.txt as "n"
opts_round() {
  python3 "$S/pkg/kmodall-opts.py" "$X" "$S/pkg/kmodall-excluded.txt" "$S/kbuild.sh" "$S/pkg/kmodall-off.txt" \
    "$W/opts-want.txt" "$W"/deps-r*.txt
}
# deps <round>: unresolved dependencies of that round -> deps-<round>.txt
deps() {
  python3 "$S/pkg/kmodall-deps.py" "$X" "$W/config.$1" "$W/opts-$1.txt" "$S/pkg/kmodall-excluded.txt" > "$W/deps-$1.txt" 2> "$W/log/deps-$1.err"
}

exp() {
  local opts=$1 name=$2
  cd "$X"
  cp "$W/config.base" .config
  scripts/config $(awk '{print ($2=="m" ? "-m" : $2=="n" ? "-d" : "-e"), $1}' "$opts")
  make olddefconfig > "$W/log/exp-$name.olddef" 2>&1
  cp .config "$W/config.$name"
  progress "exp $name start"
  nice -n 19 make -k -j"$J" vmlinux modules > "$W/log/exp-$name.build" 2>&1 || true
  snap . "$W/$name.snap"
  python3 "$S/pkg/kmodall-diff.py" "$X" "$W/base.snap" "$W/$name.snap" "$W/config.base" "$W/config.$name" "$opts" \
    > "$W/log/exp-$name.txt"
  progress "exp $name done: $(grep VERDICT "$W/log/exp-$name.txt")"
}

# Module tree for the feed: kbuild.sh prepare with CONFIG_OPTS plus the accepted option set; its
# .config delta must equal the accepted experiment delta.
kbuild_env() {
  mkdir -p "$W/kb"; ln -sfn "$KREL/kb/tools" "$W/kb/tools"
  export KB=$W/kb KTREE=$W/ktree-m KPATCHDIR=$TREE/patches/kernel VENDOR_MODS J
  export SRC_TGZ=$KREL/kb/dl/sfos-oss-22.0.2/linux-6.6.116-sfos.tar.gz
  source <(sed '/^case "\${1:-all}" in$/,$d' "$S/kbuild.sh")
  CONFIG_OPTS="$CONFIG_OPTS $(awk '{print ($2=="m" ? "-m" : $2=="n" ? "-d" : "-e"), $1}' "$S/pkg/kmodall-opts.txt")"
}
cfgdelta() { diff <(grep '^CONFIG_' "$1" | sort) <(grep '^CONFIG_' "$2" | sort) | grep '^[<>]' || true; }
prepare_m() {
  ( kbuild_env; prepare )
  cfgdelta "$KREL/kb/ktree-m/.config" "$W/ktree-m/.config" > "$W/delta-ktree-m.txt"
  cfgdelta "$W/config.base" "$W/config.final" > "$W/delta-xtree.txt"
  cmp "$W/delta-ktree-m.txt" "$W/delta-xtree.txt" && progress "prepare: module tree delta equals the experiment delta ($(wc -l < "$W/delta-xtree.txt") lines)"
}

# Modules to build: intree modules of analysis.json set =m, and the 1.0.5 opkg set for comparison.
build_list() {
  python3 - "$W/analysis.json" "$W/ktree-m/.config" "$S/kbuild.sh" <<'EOF'
import json, re, sys
a = json.load(open(sys.argv[1]))['pkgs']
cfg = dict(re.findall(r'^CONFIG_(\w+)=(\S+)$', open(sys.argv[2]).read(), re.M))
std = re.search(r'^STD_OPKG="(.*?)"', open(sys.argv[3]).read(), re.M | re.S).group(1).split()
out = {m.rsplit('/', 1)[1]: m.rsplit('/', 1)[0] for m in std}
for r in a.values():
    for m, v in r['mods'].items():
        if v[0] == 'intree' and cfg.get(v[2]) == 'm':
            out.setdefault(m, v[1])
for m, d in sorted(out.items()):
    print(d, m)
EOF
}

# build_all: make M=<dir> per directory in a hardlinked copy, two passes (the second with the
# exports of the first, no modpost warnings allowed).
build_all() {
  kbuild_env
  local t=$W/std-tree log=$W/log/build-all d m pass syms
  build_list > "$W/build-list.txt"
  rm -rf "${W:?}/std-tree"; cp -al "$W/ktree-m" "$t"
  awk '{print $1}' "$W/build-list.txt" | sort -u > "$W/build-dirs.txt"
  while read -r d; do
    find "$t/$d" \( -name '*.o' -o -name '*.ko' -o -name '.*.cmd' -o -name '*.mod' -o -name '*.mod.c' -o -name modules.order \
      -o -name Module.symvers \) -delete
  done < "$W/build-dirs.txt"
  awk '{print $2}' "$W/build-list.txt" | sed 's/-/_/g' > "$W/want.txt"
  syms=$t/kmodall.symvers; : > "$syms"
  for pass in 1 2; do
    : > "$log-$pass.log"
    while read -r d; do
      if [ $pass = 1 ]; then
        nice -n 19 make -C "$t" -j"$J" M="$d" KCFLAGS="$(pmap "$t")" KBUILD_MODPOST_WARN=1 modules >> "$log-1.log" 2>&1 || echo "FAILED $d" >> "$log-1.log"
      else
        # undefined symbols from built-in-only OpenWrt modules: dropped below
        nice -n 19 make -C "$t" -j"$J" M="$d" KCFLAGS="$(pmap "$t")" KBUILD_EXTRA_SYMBOLS="$syms" KBUILD_MODPOST_WARN=1 modules >> "$log-2.log" 2>&1 || echo "FAILED $d" >> "$log-2.log"
      fi
    done < "$W/build-dirs.txt"
    if [ $pass = 1 ]; then
      while read -r d; do [ -f "$t/$d/Module.symvers" ] && cat "$t/$d/Module.symvers"; done < "$W/build-dirs.txt" |
        awk -F'\t' 'NR==FNR{w[$0]; next} {n=$3; sub(/.*\//,"",n); gsub(/-/,"_",n)} (n in w) && !seen[$2]++' "$W/want.txt" - > "$syms.new"
      mv "$syms.new" "$syms"
    fi
    progress "build pass $pass done: $(grep -c '^FAILED' "$log-$pass.log" || true) dirs failed"
  done
  rm -rf "${W:?}/ko"; mkdir -p "$W/ko"; : > "$W/ko-missing.txt"
  while read -r d m; do
    if [ -f "$t/$d/$m.ko" ]; then strip --strip-debug -o "$W/ko/$m.ko" "$t/$d/$m.ko"; else echo "$d/$m" >> "$W/ko-missing.txt"; fi
  done < "$W/build-list.txt"
  # nat46, nft_fullcone and nft_portset as in build_std
  echo "$NAT46_SHA  $KREL/dl/nat46-2022.09.19~4c5beee2.tar.zst" | sha256sum -c --quiet -
  rm -rf "${W:?}/nat46"; mkdir "$W/nat46"; tar --zstd -xf "$KREL/dl/nat46-2022.09.19~4c5beee2.tar.zst" -C "$W/nat46" --strip-components=1
  make -C "$t" M="$W/nat46/nat46/modules" KCFLAGS="$(pmap "$W/nat46/nat46/modules")" EXTRA_CFLAGS='-DNAT46_VERSION=\"4c5beee236841724219598fabb1edc93d4f08ce5\"' modules > "$log-nat46.log" 2>&1
  strip --strip-debug -o "$W/ko/nat46.ko" "$W/nat46/nat46/modules/nat46.ko"
  FULLCONE_TGZ=$KREL/dl/nft-fullcone-07d93b6.tar.gz FULLCONE_SRC=$W/fullcone OSS_SRC=$TREE/kmod LOGD=$W/log KTREE=$t build_fullcone "$W/ko" "$syms"
  PORTSET_SRC=$W/portset OSS_SRC=$TREE/kmod LOGD=$W/log KTREE=$t build_portset "$W/ko" "$syms"
  ! grep -E "^WARNING:" "$log-2.log" | grep -v '\] undefined!$' || { echo "build_all: modpost warnings"; exit 1; }
  ! grep -q '^FAILED' "$log-2.log" || { echo "build_all: pass 2 failed"; exit 1; }
  # drop modules whose symbols or depends= cannot be satisfied, until none is left
  : > "$W/ko-dropped.txt"; imgtree
  while ! python3 "$S/pkg/kmodall-verify.py" "$W/ko" "$KREL/ktree-k/System.map" "$IMGTREE" "$KREL/kb/out" "$W/ko-fail.txt" > /dev/null; do
    cat "$W/ko-fail.txt" >> "$W/ko-dropped.txt"
    while read -r m _; do rm -f "${W:?}/ko/$m"; done < "$W/ko-fail.txt"
  done
  (cd "$W/ko" && sha256sum *.ko > SHA256SUMS)
  progress "build done: $(ls "$W/ko"/*.ko | wc -l) modules, $(wc -l < "$W/ko-missing.txt") missing, $(wc -l < "$W/ko-dropped.txt") dropped"
}

# feed: spec, ipks, index, usign signature with a one-time key (secret key deleted after signing).
feed() {
  local o=$W/out U=${USIGN:?usign binary, e.g. <ImageBuilder>/staging_dir/host/bin/usign} kv
  awk '/^Package: kmod-/{print $2}' "$W/idx/kmods.Packages" > "$W/seeds-all.txt"
  KMODS_SEEDS=$W/seeds-all.txt python3 "$S/pkg/kmods-spec.py" "$W" "$IMGTREE" "$SDK" \
    "$KREL/kb/out" "$W/ko" > "$W/kmodall.spec"
  export KMODS_IMAGE_MODULES=$IMGTREE   # image modules satisfy depends= without a package
  python3 "$S/pkg/mkkmods.py" check "$W/kmodall.spec" "$W/ko"
  rm -rf "${W:?}/out"; python3 "$S/pkg/mkkmods.py" feed "$W/kmodall.spec" "$W/ko" "$KREL/kb/out/config-6.6.116-xgs.txt" "$o"
  kv=$(python3 "$S/pkg/mkkmods.py" kernel-version "$KREL/kb/out/config-6.6.116-xgs.txt")
  rm -rf "${W:?}/key"; mkdir -m 700 "$W/key"
  "$U" -G -s "$W/key/sec" -p "$W/key/pub" -c "xgs13x kmods $kv"
  "$U" -S -m "$o/Packages" -s "$W/key/sec"; rm -f "$W/key/sec"
  cp "$W/key/pub" "$o/$("$U" -F -p "$W/key/pub")"
  "$U" -V -m "$o/Packages" -p "$W/key/pub" -q && progress "feed: Packages signed and verified"
  cp "$W/kmodall.spec" "$o/"
  progress "feed: $(grep -c '^Package: ' "$o/Packages") packages, $(du -sh "$o" | cut -f1)"
}

verify() {
  python3 "$S/pkg/kmodall-verify.py" "$W/ko" "$KREL/ktree-k/System.map" "$IMGTREE" "$KREL/kb/out" > "$W/log/verify.txt" || true
  tail -2 "$W/log/verify.txt"
  # rebuilt 1.0.5 modules and packages against the 1.0.5 files
  ( cd "$W/ko" && for f in "$KREL"/kb/out-opkg/*.ko; do cmp -s "$f" "$(basename "$f")" || echo "differs: $(basename "$f")"; done ) > "$W/log/verify-105ko.txt"
  echo "1.0.5 modules rebuilt: $(ls "$KREL"/kb/out-opkg/*.ko | wc -l), differing: $(wc -l < "$W/log/verify-105ko.txt")"
  ( cd "$KREL/img/kmods-6.6.116" && for f in *.ipk; do if [ ! -f "$W/out/$f" ]; then echo "missing: $f"; elif ! cmp -s "$f" "$W/out/$f"; then echo "differs: $f"; fi; done ) > "$W/log/verify-105ipk.txt"
  echo "1.0.5 feed packages: $(ls "$KREL"/img/kmods-6.6.116/*.ipk | wc -l), missing or differing here: $(wc -l < "$W/log/verify-105ipk.txt")"
}

case "${1:-}" in
  analyze) analyze ;;
  base) base ;;
  opts-round) opts_round ;;
  deps) deps "$2" ;;
  exp) exp "$2" "$3" ;;
  prepare) prepare_m ;;
  build-list) kbuild_env; build_list ;;
  build) build_all ;;
  feed) feed ;;
  verify) verify ;;
  *) sed -n '2,17p' "$0"; exit 1 ;;
esac
