#!/bin/sh
# Rebuilds the WebUI translations: scans _() into templates/platform.pot, merges it into zh_Hans/platform.po and
# ja/platform.po (existing translations kept, new entries empty), compiles files/usr/lib/lua/luci/i18n/platform.zh-cn.lmo
# and platform.ja.lmo, then checks for missing translations. Needs LUCI_I18N_OFFICIAL (see i18n.py).
# Check only, no rebuild: sh build-i18n.sh check
cd "$(dirname "$0")" || exit 1
if [ "${1:-all}" = check ]; then
 exec python3 i18n.py check
fi
python3 i18n.py all && python3 i18n.py check
