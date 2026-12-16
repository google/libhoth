load("@rules_cc//cc:cc_library.bzl", "cc_library")
load("@rules_cc//cc:cc_test.bzl", "cc_test")

package(default_visibility = ["//visibility:public"])

cc_library(
    name = "libhoth_device",
    srcs = ["libhoth_device.c"],
    hdrs = ["libhoth_device.h"],
    strip_include_prefix = "/host",
    deps = [
        "//host/protocol:libhoth_status",
    ],
)

cc_library(
    name = "libhoth_ec",
    hdrs = ["libhoth_ec.h"],
    strip_include_prefix = "/host",
)

config_setting(
    name = "dbus_backend",
    define_values = {
        "dbus_backend": "true",
    },
)

# MTD, SPI, and D-Bus transports use Linux-specific interfaces (<linux/...>,
# /proc/mtd, libsystemd). Opt macOS out rather than opting Linux in so default
# builds keep them enabled even when a Linux platform constraint isn't set.
_LINUX_ONLY = select({
    "@platforms//os:macos": ["@platforms//:incompatible"],
    "//conditions:default": [],
})

cc_library(
    name = "libhoth_mtd",
    srcs = ["libhoth_mtd.c"],
    hdrs = ["libhoth_mtd.h"],
    defines = ["MTD_BACKEND"],
    strip_include_prefix = "/host",
    target_compatible_with = _LINUX_ONLY,
    deps = [
        ":libhoth_device",
        ":libhoth_ec",
        "//host/protocol:libhoth_status",
    ],
)

cc_library(
    name = "libhoth_spi",
    srcs = ["libhoth_spi.c"],
    hdrs = ["libhoth_spi.h"],
    defines = ["SPI_BACKEND"],
    strip_include_prefix = "/host",
    target_compatible_with = _LINUX_ONLY,
    deps = [
        ":libhoth_device",
        ":libhoth_ec",
        "//host/protocol:libhoth_status",
    ],
)

cc_library(
    name = "libhoth_usb",
    srcs = ["libhoth_usb.c"],
    hdrs = ["libhoth_usb.h"],
    strip_include_prefix = "/host",
    deps = [
        ":libhoth_device",
        ":libhoth_usb_device",
        "//host/protocol:libhoth_status",
        "//host/protocol:util",
        "@libusb",
    ],
)

cc_library(
    name = "libhoth_dbus",
    srcs = ["libhoth_dbus.c"],
    hdrs = ["libhoth_dbus.h"],
    defines = ["DBUS_BACKEND"],
    linkopts = ["-lsystemd"],
    strip_include_prefix = "/host",
    target_compatible_with = _LINUX_ONLY,
    deps = [
        ":libhoth_device",
        "//host/protocol:libhoth_status",
    ],
)

cc_library(
    name = "libhoth_usb_device",
    srcs = [
        "libhoth_usb_fifo.c",
        "libhoth_usb_mailbox.c",
    ],
    hdrs = ["libhoth_usb_device.h"],
    strip_include_prefix = "/host",
    deps = [
        ":libhoth_device",
        ":libhoth_ec",
        "@libusb",
    ],
)

cc_test(
    name = "libhoth_usb_fifo_test",
    srcs = ["libhoth_usb_fifo_test.cc"],
    deps = [
        ":libhoth_device",
        ":libhoth_usb",
        ":libhoth_usb_device",
        "//host/protocol:libhoth_status",
        "@googletest//:gtest",
        "@googletest//:gtest_main",
        "@libusb",
    ],
)

cc_test(
    name = "libhoth_usb_test",
    srcs = ["libhoth_usb_test.cc"],
    linkopts = [
        "-Wl,--wrap=libusb_get_device_list",
        "-Wl,--wrap=libusb_free_device_list",
        "-Wl,--wrap=libusb_get_bus_number",
        "-Wl,--wrap=libusb_get_port_numbers",
        "-Wl,--wrap=libusb_get_device_descriptor",
        "-Wl,--wrap=libusb_ref_device",
        "-Wl,--wrap=libusb_unref_device",
        "-Wl,--wrap=libusb_get_active_config_descriptor",
        "-Wl,--wrap=libusb_free_config_descriptor",
        "-Wl,--wrap=libusb_open",
        "-Wl,--wrap=libusb_claim_interface",
        "-Wl,--wrap=libusb_release_interface",
        "-Wl,--wrap=libusb_close",
        "-Wl,--wrap=libhoth_get_monotonic_ms",
        "-Wl,--wrap=usleep",
    ],
    linkstatic = True,
    target_compatible_with = _LINUX_ONLY,
    deps = [
        ":libhoth_device",
        ":libhoth_usb",
        ":libhoth_usb_device",
        "//host/protocol:libhoth_status",
        "//host/protocol:util",
        "@googletest//:gtest",
        "@googletest//:gtest_main",
        "@libusb",
    ],
)

cc_test(
    name = "libhoth_spi_test",
    srcs = ["libhoth_spi_test.cc"],
    linkopts = ["-Wl,--wrap=ioctl"],
    linkstatic = True,
    deps = [
        ":libhoth_device",
        ":libhoth_ec",
        ":libhoth_spi",
        "//host/protocol:libhoth_status",
        "@googletest//:gtest",
        "@googletest//:gtest_main",
    ],
)

filegroup(
    name = "headers",
    srcs = glob(["*.h"]),
)
