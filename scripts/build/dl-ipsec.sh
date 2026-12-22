#!/bin/sh
# dl-ipsec.sh: download strongSwan and luci-app-strongswan-swanctl (OpenWrt 24.10.8 x86_64) into $W/dl/ipsec/.
# Indexes verified with usign from the ImageBuilder, ipks with the index SHA256sum.
# Env: W work directory (default .), IB ImageBuilder (default $W/ib).
set -eu
W=${W:-$PWD}; IB=${IB:-$W/ib}; D=$W/dl/ipsec
BASE=https://downloads.openwrt.org/releases/24.10.8/packages/x86_64
PKGS="strongswan strongswan-charon strongswan-swanctl strongswan-mod-kernel-netlink strongswan-mod-socket-default
 strongswan-mod-openssl strongswan-mod-x509 strongswan-mod-pem strongswan-mod-pkcs1 strongswan-mod-pkcs8 strongswan-mod-pubkey
 strongswan-mod-constraints strongswan-mod-revocation strongswan-mod-kdf strongswan-mod-hmac strongswan-mod-gcm strongswan-mod-aes
 strongswan-mod-sha1 strongswan-mod-sha2 strongswan-mod-ctr strongswan-mod-ccm strongswan-mod-curve25519 strongswan-mod-chapoly
 strongswan-mod-updown strongswan-mod-vici strongswan-mod-eap-identity strongswan-mod-eap-mschapv2 strongswan-mod-random"
LUCI="luci-app-strongswan-swanctl"
mkdir -p "$D"; cd "$D"
fetch_index() {  # $1 feed
  curl -fsSL -o "Packages.$1" "$BASE/$1/Packages"; curl -fsSL -o "Packages.$1.sig" "$BASE/$1/Packages.sig"
  "$IB/staging_dir/host/bin/usign" -V -P "$IB/keys" -m "Packages.$1" -x "Packages.$1.sig" >/dev/null || { echo "$1 index signature check failed"; exit 1; }
}
get() {  # $1 feed $2 package
  f=$(awk -v p="$2" '$1=="Package:"&&$2==p{s=1} s&&$1=="Filename:"{print $2; exit}' "Packages.$1")
  h=$(awk -v p="$2" '$1=="Package:"&&$2==p{s=1} s&&$1=="SHA256sum:"{print $2; exit}' "Packages.$1")
  [ -n "$f" ] && [ -n "$h" ] || { echo "$2 not in the index"; exit 1; }
  if ! [ -f "$f" ] || ! echo "$h  $f" | sha256sum -c - >/dev/null 2>&1; then
    curl -fsSL -o "$f" "$BASE/$1/$f"; echo "$h  $f" | sha256sum -c - >/dev/null || { echo "$f hash mismatch"; exit 1; }
  fi
  echo "$h  $f" >> SHA256SUMS.new
}
fetch_index packages; fetch_index luci
rm -f SHA256SUMS.new
for p in $PKGS; do get packages "$p"; done
for p in $LUCI; do get luci "$p"; done
mv SHA256SUMS.new SHA256SUMS; rm -f Packages.packages Packages.packages.sig Packages.luci Packages.luci.sig
echo "$(wc -l < SHA256SUMS) packages, SHA256SUMS written to $D"
