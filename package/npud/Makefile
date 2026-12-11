# OpenWrt package for npud (src/npud). In a 24.10.8 x86_64 SDK with this directory linked as package/npud:
#   make package/npud/compile NPUD_SRC=/path/to/src/npud [NPUD_SQM_TIERS="plain vlan ..."]
include $(TOPDIR)/rules.mk

PKG_NAME:=npud
PKG_VERSION:=1.0.9
PKG_RELEASE:=15
PKG_MAINTAINER:=missing233

NPUD_SRC ?= $(CURDIR)/../../src/npud
ML2_SRC ?= $(NPUD_SRC)/../switch/ml2

include $(INCLUDE_DIR)/package.mk
include $(INCLUDE_DIR)/cmake.mk

define Package/npud
  SECTION:=net
  CATEGORY:=Network
  TITLE:=CN9131 Project component
  DEPENDS:=+libubox +libubus +libuci +libblobmsg-json +libpthread +npucmd
endef

define Package/npud/description
  CN9131 Project component.
endef

define Package/npud/conffiles
/etc/config/npu
endef

CMAKE_OPTIONS += -DML2_DIR=$(PKG_BUILD_DIR)/ml2
# NPU shaping tiers on in this build, those that passed on the device (none by default), e.g.
#   make package/npud/compile NPUD_SQM_TIERS="plain vlan pppoe port0 tunnel bond"
NPUD_SQM_TIERS ?=
CMAKE_OPTIONS += -DNPUD_SQM_TIERS="$(subst $(space),;,$(strip $(NPUD_SQM_TIERS)))"

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) $(NPUD_SRC)/src $(NPUD_SRC)/CMakeLists.txt $(PKG_BUILD_DIR)/
	$(CP) $(ML2_SRC) $(PKG_BUILD_DIR)/ml2
endef

define Package/npud/install
	$(INSTALL_DIR) $(1)/usr/sbin $(1)/etc/init.d $(1)/etc/config $(1)/usr/share/npud/boards
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/npud $(1)/usr/sbin/
	$(INSTALL_BIN) ./files/npud.init $(1)/etc/init.d/npud
	$(INSTALL_CONF) ./files/npu.config $(1)/etc/config/npu
	$(INSTALL_DATA) ./files/boards/*.json $(1)/usr/share/npud/boards/
endef

$(eval $(call BuildPackage,npud))
