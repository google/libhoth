load("@rules_cc//cc:cc_library.bzl", "cc_library")

cc_library(
    name = "test_util",
    srcs = ["test_util.cc"],
    hdrs = ["test_util.h"],
    visibility = ["//visibility:public"],
    deps = [
        "//host/protocol:host_cmd",
        "//host/protocol/test:libhoth_device_mock",
        "//host/transports:libhoth_device",
        "//tools/common:htool_cmd",
        "//tools/htool:host_commands",
        "//tools/htool:htool_header",
        "//tools/htool:htool_security_v2",
        "//tools/htool:htool_security_version",
        "@googletest//:gtest",
    ],
)
