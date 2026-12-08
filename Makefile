TARGET := iphone:clang:latest:14.0
ARCHS := arm64 arm64e
INSTALL_TARGET_PROCESSES :=

TWEAK_NAME := AXGate
AXGate_FILES := Gate.xm
AXGate_CFLAGS := -fobjc-arc -Wno-deprecated-declarations
AXGate_LDFLAGS := -install_name @executable_path/Frameworks/AXGate.dylib
AXGate_FRAMEWORKS := Foundation UIKit Security

include $(THEOS)/makefiles/common.mk
include $(THEOS_MAKE_PATH)/tweak.mk
