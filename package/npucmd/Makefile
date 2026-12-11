include $(TOPDIR)/rules.mk
PKG_NAME:=npucmd
PKG_VERSION:=1.0.9
PKG_RELEASE:=3
PKG_MAINTAINER:=missing233
PKG_LICENSE:=GPL-2.0-only
ML2_SRC ?= $(CURDIR)/../../src/switch/ml2
include $(INCLUDE_DIR)/package.mk

define Package/npucmd
  SECTION:=net
  CATEGORY:=Network
  TITLE:=CN9131 Project component
endef

define Package/npucmd/description
  CN9131 Project component.
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) $(ML2_SRC)/*.c $(ML2_SRC)/*.h $(ML2_SRC)/*.def $(ML2_SRC)/Makefile $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(MAKE) -C $(PKG_BUILD_DIR) CC="$(TARGET_CC)" CFLAGS="$(TARGET_CFLAGS) $(TARGET_CPPFLAGS) -std=gnu11 -Wall -Wextra -Werror" LDFLAGS="$(TARGET_LDFLAGS)" npucmd
endef

define Package/npucmd/install
	$(INSTALL_DIR) $(1)/usr/lib/npu
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/npucmd $(1)/usr/lib/npu/
endef

$(eval $(call BuildPackage,npucmd))
