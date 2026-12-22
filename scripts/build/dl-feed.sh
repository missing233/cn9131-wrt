#!/bin/sh
# dl-feed.sh <set> <package>...: download official OpenWrt 24.10.8 x86_64 packages and the dependencies missing
# from the ImageBuilder cache into $W/dl/<set>/, from the first of base, packages, luci that has them.
# Indexes verified with usign, ipks with the index SHA256sum. Env: W (default .), IB (default $W/ib),
# NODEPS (dependencies shipped by this tree, not fetched). Sets used by the image build:
#   sh dl-feed.sh acpid acpid
#   sh dl-feed.sh luci-i18n luci-i18n-base-zh-cn luci-i18n-base-ja luci-i18n-firewall-zh-cn luci-i18n-firewall-ja \
#     luci-i18n-package-manager-zh-cn luci-i18n-package-manager-ja
#   sh dl-feed.sh ttyd ttyd luci-app-ttyd luci-i18n-ttyd-zh-cn luci-i18n-ttyd-ja
#   NODEPS=libnftnl11 sh dl-feed.sh upnp-nft miniupnpd-nftables luci-app-upnp luci-i18n-upnp-zh-cn luci-i18n-upnp-ja
#   NODEPS='luci-app-pbr pbr' sh dl-feed.sh pbr luci-i18n-pbr-zh-cn luci-i18n-pbr-ja
#   sh dl-feed.sh wireguard wireguard-tools luci-proto-wireguard
#   sh dl-feed.sh mwan3 mwan3 luci-app-mwan3 luci-i18n-mwan3-zh-cn luci-i18n-mwan3-ja   (MWAN3=1)
#   sh dl-ipsec.sh   (IPSEC=1)
set -eu
[ $# -ge 2 ] || { echo "usage: dl-feed.sh <set> <package>..." >&2; exit 2; }
W=${W:-$PWD}; IB=${IB:-$W/ib}; D=$W/dl/$1; shift
BASE=https://downloads.openwrt.org/releases/24.10.8/packages/x86_64
mkdir -p "$D"; cd "$D"
FEEDS="base packages luci"
for f in $FEEDS; do
  curl -fsSL -o "Packages.$f" "$BASE/$f/Packages"; curl -fsSL -o "Packages.$f.sig" "$BASE/$f/Packages.sig"
  "$IB/staging_dir/host/bin/usign" -V -P "$IB/keys" -m "Packages.$f" -x "Packages.$f.sig" >/dev/null || { echo "$f index signature check failed"; exit 1; }
done
field() { awk -v p="$2" -v k="$3:" '$1=="Package:"{s=($2==p)} s&&$1==k{sub(/^[^ ]+ /,""); print; exit}' "Packages.$1"; }
cached() { ls "$IB"/dl/"$1"_*.ipk "$IB"/packages/"$1"_*.ipk >/dev/null 2>&1; }
rm -f SHA256SUMS.new; seen=" "
get() {  # $1 feed $2 package
  case "$seen" in *" $2 "*) return;; esac; seen="$seen$2 "
  f=$(field "$1" "$2" Filename); h=$(field "$1" "$2" SHA256sum)
  [ -n "$f" ] && [ -n "$h" ] || { echo "$2 not in the $1 index"; exit 1; }
  if ! [ -f "$f" ] || ! echo "$h  $f" | sha256sum -c - >/dev/null 2>&1; then
    curl -fsSL -o "$f" "$BASE/$1/$f"; echo "$h  $f" | sha256sum -c - >/dev/null || { echo "$f hash mismatch"; exit 1; }
  fi
  echo "$h  $f" >> SHA256SUMS.new
  for d in $(field "$1" "$2" Depends | tr ',' '\n' | sed 's/[ (].*//;s/^ *//'); do
    [ -n "$d" ] || continue; cached "$d" && continue
    case " ${NODEPS:-} " in *" $d "*) continue;; esac
    f=$(feedof "$d"); [ -z "$f" ] || get "$f" "$d"
  done
}
feedof() { for f in $FEEDS; do [ -z "$(field "$f" "$1" Filename)" ] || { echo "$f"; return; }; done; }
for p in "$@"; do
  f=$(feedof "$p"); [ -n "$f" ] || { echo "$p is in no feed index"; exit 1; }
  get "$f" "$p"
done
mv SHA256SUMS.new SHA256SUMS
for f in $FEEDS; do rm -f "Packages.$f" "Packages.$f.sig"; done
echo "$(wc -l < SHA256SUMS) packages, SHA256SUMS written to $D"
