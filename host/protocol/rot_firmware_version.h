// Copyright 2025 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#ifndef _LIBHOTH_PROTOCOL_ROT_FIRMWARE_VERSION_H_
#define _LIBHOTH_PROTOCOL_ROT_FIRMWARE_VERSION_H_

#include <assert.h>
#include <stdint.h>

#include "protocol/host_cmd.h"
#include "protocol/status.h"
#include "transports/libhoth_device.h"

#ifdef __cplusplus
extern "C" {
#endif

#define HOTH_CMD_GET_VERSION 0x0002

// Board-specific command offset by HOTH_CMD_BOARD_SPECIFIC_BASE (0x3E02).
// Returns version metadata from the currently-running RW firmware image header.
#define HOTH_PRV_CMD_HOTH_GET_APP_VERSION 0x0002

// Legacy firmware value returned in `variant` when rw_product_family is
// unspecified.
#define HOTH_APP_VERSION_VARIANT_UNSPECIFIED 0x1337

struct hoth_response_get_version {
  // Null-terminated RO version string
  char version_string_ro[32];

  // Null-terminated RW version string
  char version_string_rw[32];

  char reserved[32];

  // One of ec_image
  uint32_t current_image;
} __hoth_align4;

struct hoth_response_get_app_version {
  // RW product family (rw_product_family_ ^ SIGNED_HEADER_PADDING), or
  // HOTH_APP_VERSION_VARIANT_UNSPECIFIED (0x1337) on legacy firmware.
  uint32_t variant;
  uint32_t epoch;
  uint32_t major;
  uint32_t minor;
  uint64_t timestamp;
} __hoth_align4;
static_assert(sizeof(struct hoth_response_get_app_version) == 24,
              "struct hoth_response_get_app_version size must be 24 bytes");

libhoth_error libhoth_get_rot_fw_version(struct libhoth_device* dev,
                                         struct hoth_response_get_version* ver);

libhoth_error libhoth_get_app_version(
    struct libhoth_device* dev, struct hoth_response_get_app_version* ver);

#ifdef __cplusplus
}
#endif

#endif  // _LIBHOTH_PROTOCOL_ROT_FIRWARE_VERSION_H_
