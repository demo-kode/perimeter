# SPDX-License-Identifier: GPL-2.0-only
include $(TOPDIR)/rules.mk

PKG_NAME:=perimeter-review
PKG_VERSION:=0.2.0
PKG_RELEASE:=8
PKG_LICENSE:=GPL-2.0-only
PKG_BUILD_DEPENDS:=golang/host
PKG_BUILD_PARALLEL:=1
# Go's runtime/cgo gcc_mipsx.S uses full-width MIPS registers.
PKG_BUILD_FLAGS:=no-mips16
GO_PKG:=perimeter-review
GO_PKG_BUILD_PKG:=perimeter-review

include $(INCLUDE_DIR)/package.mk
# Keep core-only builds usable before the standard packages feed is present.
ifneq ($(wildcard $(TOPDIR)/feeds/packages/lang/golang/golang-package.mk),)
include $(TOPDIR)/feeds/packages/lang/golang/golang-package.mk

define Package/perimeter-review
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Perimeter traffic anomaly review
  DEPENDS:=$(GO_ARCH_DEPENDS) +firewall4 +ca-bundle +coreutils-stat
  USERID:=perimeter:perimeter perisense:perisense
endef

define Package/perimeter-review/conffiles
/etc/config/perimeter
endef

define Package/perimeter-review/install
	$(call GoPackage/Package/Install/Bin,$(1))
	$(INSTALL_DIR) $(1)/etc/init.d $(1)/etc/config $(1)/usr/libexec $(1)/usr/sbin
	$(INSTALL_BIN) ./configure-local.sh $(1)/usr/sbin/perimeter-setup
	$(INSTALL_BIN) ./files/perimeter.init $(1)/etc/init.d/perimeter-review
	$(INSTALL_CONF) ./files/perimeter.config $(1)/etc/config/perimeter
	$(INSTALL_BIN) ./files/watch.sh $(1)/usr/libexec/perimeter-watch
	$(INSTALL_BIN) ./files/collect.sh $(1)/usr/libexec/perimeter-collect
	$(INSTALL_BIN) ./files/inbound.sh $(1)/usr/libexec/perimeter-inbound
	$(INSTALL_BIN) ./files/dns-watch.sh $(1)/usr/libexec/perimeter-dns
	$(INSTALL_DIR) $(1)/usr/share/luci/menu.d $(1)/usr/share/rpcd/acl.d
	$(INSTALL_DIR) $(1)/www/luci-static/resources/view
	$(INSTALL_DATA) ./files/menu.json $(1)/usr/share/luci/menu.d/perimeter-review.json
	$(INSTALL_DATA) ./files/acl.json $(1)/usr/share/rpcd/acl.d/perimeter-review.json
	$(INSTALL_DATA) ./files/inbound-acl.json $(1)/usr/share/rpcd/acl.d/perimeter-inbound.json
	$(INSTALL_DATA) ./files/perimeter.js $(1)/www/luci-static/resources/view/perimeter.js
endef

$(eval $(call BuildPackage,perimeter-review))
endif
