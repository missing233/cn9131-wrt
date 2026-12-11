# OpenWrt package: switchd (XGS136 switch daemon).
# usage (SDK): ln -s <repo>/package/switchd <SDK>/package/switchd && make package/switchd/compile V=s
# Sources are taken from two levels above this package directory; nothing is downloaded.
include $(TOPDIR)/rules.mk

PKG_NAME:=switchd
PKG_VERSION:=1.0.9
PKG_RELEASE:=6
PKG_LICENSE:=GPL-2.0-only
PKG_MAINTAINER:=missing233

include $(INCLUDE_DIR)/package.mk

SWITCHD_SRC:=$(CURDIR)/../../src/switchd

define Package/switchd
  SECTION:=net
  CATEGORY:=Network
  TITLE:=CN9131 Project component
  DEPENDS:=+libubox +libubus +libuci +libpthread +npucmd
endef

define Package/switchd/description
  CN9131 Project component.
endef

define Package/switchd/conffiles
/etc/config/switchd
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) $(SWITCHD_SRC)/src $(SWITCHD_SRC)/Makefile $(PKG_BUILD_DIR)/
	$(CP) $(SWITCHD_SRC)/../switch/ml2 $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(MAKE) -C $(PKG_BUILD_DIR) B=build ML2_DIR=ml2 \
		CC="$(TARGET_CC)" \
		CFLAGS="$(TARGET_CFLAGS) $(TARGET_CPPFLAGS)" \
		LDFLAGS="$(TARGET_LDFLAGS)" \
		daemon
endef

define Package/switchd/install
	$(INSTALL_DIR) $(1)/usr/sbin $(1)/etc/init.d $(1)/usr/share/platform/boards $(1)/usr/lib/npu
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/build/switchd $(1)/usr/sbin/switchd
	$(INSTALL_BIN) ./files/switchd.init $(1)/etc/init.d/switchd
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/switchd.config $(1)/etc/config/switchd
	$(INSTALL_DATA) $(SWITCHD_SRC)/boards/*.json $(1)/usr/share/platform/boards/
endef

$(eval $(call BuildPackage,switchd))
