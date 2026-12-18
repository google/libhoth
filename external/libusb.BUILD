load("@rules_cc//cc:cc_library.bzl", "cc_library")

cc_library(
    name = "libusb",
    srcs = [
        "libusb/core.c",
        "libusb/descriptor.c",
        "libusb/hotplug.c",
        "libusb/io.c",
        "libusb/libusbi.h",
        "libusb/os/events_posix.c",
        "libusb/os/events_posix.h",
        "libusb/os/threads_posix.c",
        "libusb/os/threads_posix.h",
        "libusb/strerror.c",
        "libusb/sync.c",
        "libusb/version.h",
        "libusb/version_nano.h",
    ] + select({
        "@platforms//os:macos": [
            "libusb/os/darwin_usb.c",
            "libusb/os/darwin_usb.h",
        ],
        "//conditions:default": [
            "libusb/os/linux_netlink.c",
            "libusb/os/linux_usbfs.c",
            "libusb/os/linux_usbfs.h",
        ],
    }),
    hdrs = [
        "config.h",
        "libusb/libusb.h",
    ],
    copts = [
        "-isystem",
        "external/{}/libusb".format(repo_name()),
        "-isystem",
        "external/{}".format(repo_name()),
    ],
    # libusb's private headers are C-only and not self-contained, so they cannot
    # be parsed standalone as C++.
    features = ["-parse_headers"],
    includes = [
        "libusb",
    ],
    linkopts = select({
        "@platforms//os:macos": [
            "-lobjc",
            "-framework",
            "IOKit",
            "-framework",
            "CoreFoundation",
            "-framework",
            "Security",
        ],
        "//conditions:default": [
            "-lpthread",
        ],
    }),
    visibility = ["//visibility:public"],
)
