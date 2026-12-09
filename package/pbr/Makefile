# pbr for the XGS136 image: pbr 1.1.6-22 (openwrt-23.05 packages feed) with its policy engine moved
# from iptables/ipset to an nftables table of its own (inet pbr), maintained here for fw4.
# Changes against upstream pbr 1.1.6-22 are in this directory's files/.
# Copyright 2017-2024 MOSSDeF, Stan Grishin (stangri@melmac.ca).
# This is free software, licensed under AGPL-3.0-or-later.

include $(TOPDIR)/rules.mk

PKG_NAME:=pbr
PKG_VERSION:=1.1.6
PKG_RELEASE:=22+xgs5
PKG_LICENSE:=AGPL-3.0-or-later
PKG_MAINTAINER:=Stan Grishin <stangri@melmac.ca>

include $(INCLUDE_DIR)/package.mk

define Package/pbr
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Routing and Redirection
  TITLE:=Policy Based Routing Service with nftables support
  URL:=https://github.com/stangri/pbr/
  DEPENDS:=+ip-full +jshn +jsonfilter +resolveip +kmod-nft-core +kmod-nft-nat +nftables-json
  CONFLICTS:=pbr-iptables
  PKGARCH:=all
endef

define Package/pbr/description
  Policy-based routing for WAN interfaces and VPN tunnels in an nftables table of its own.
  Rules are committed in one nft transaction, connections keep the uplink their first packet
  chose, and firewall reloads and restarts leave the table alone.
endef

define Package/pbr/conffiles
/etc/config/pbr
endef

define Build/Configure
endef

define Build/Compile
endef

define Package/pbr/install
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/etc/init.d/pbr $(1)/etc/init.d/pbr
	$(SED) "s|^\(readonly PKG_VERSION\).*|\1='$(PKG_VERSION)-$(PKG_RELEASE)'|" $(1)/etc/init.d/pbr
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/etc/config/pbr $(1)/etc/config/pbr
	$(INSTALL_DIR) $(1)/etc/uci-defaults
	$(INSTALL_BIN) ./files/etc/uci-defaults/90-pbr $(1)/etc/uci-defaults/90-pbr
	$(INSTALL_DIR) $(1)/usr/share/pbr
	$(INSTALL_DATA) ./files/usr/share/pbr/pbr.user.aws $(1)/usr/share/pbr/pbr.user.aws
	$(INSTALL_DATA) ./files/usr/share/pbr/pbr.user.netflix $(1)/usr/share/pbr/pbr.user.netflix
endef

$(eval $(call BuildPackage,pbr))
