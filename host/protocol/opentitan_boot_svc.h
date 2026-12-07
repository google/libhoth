// Copyright 2026 Google LLC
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

#ifndef _LIBHOTH_PROTOCOL_OPENTITAN_BOOT_SVC_H_
#define _LIBHOTH_PROTOCOL_OPENTITAN_BOOT_SVC_H_

#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "protocol/host_cmd.h"
#include "protocol/status.h"
#include "transports/libhoth_device.h"

#ifdef __cplusplus
extern "C" {
#endif

// Returns the OpenTitan boot services message currently in retention RAM.
// The request is empty.
#define HOTH_OPENTITAN_GET_BOOT_SVC_MSG 0x3303

// Boot services messages are exchanged with ROM_EXT through a fixed 256-byte
// slot in retention RAM. It holds one message at a time: a request written
// before a reset, or ROM_EXT's response written after it.
#define OPENTITAN_BOOT_SVC_MSG_SIZE 256
#define OPENTITAN_BOOT_SVC_HEADER_SIZE 44
#define OPENTITAN_BOOT_SVC_DATA_WORDS \
  ((OPENTITAN_BOOT_SVC_MSG_SIZE - OPENTITAN_BOOT_SVC_HEADER_SIZE) / 4)

// "BSVC": the slot holds a boot services message.
#define OPENTITAN_BOOT_SVC_IDENTIFIER 0x43565342

// Message types used to raise the minimum BL0 security version (MAUV floor).
#define OPENTITAN_BOOT_SVC_TYPE_MIN_BL0_SEC_VER_REQ 0x4345534d
#define OPENTITAN_BOOT_SVC_TYPE_MIN_BL0_SEC_VER_RES 0x4d534543

// ROM_EXT status codes found in boot services responses.
#define OPENTITAN_ROM_ERROR_OK 0x739
#define OPENTITAN_ROM_ERROR_BOOT_SVC_BAD_SEC_VER 0x03424303

struct opentitan_boot_svc_header {
  // SHA-256 over `identifier` up to `length` bytes into the message.
  uint32_t digest[8];
  uint32_t identifier;
  uint32_t type;
  // Size of the header and the payload, in bytes.
  uint32_t length;
};
static_assert(offsetof(struct opentitan_boot_svc_header, digest) == 0, "");
static_assert(offsetof(struct opentitan_boot_svc_header, identifier) == 32, "");
static_assert(offsetof(struct opentitan_boot_svc_header, type) == 36, "");
static_assert(offsetof(struct opentitan_boot_svc_header, length) == 40, "");
static_assert(sizeof(struct opentitan_boot_svc_header) ==
                  OPENTITAN_BOOT_SVC_HEADER_SIZE,
              "");

struct opentitan_boot_svc_msg {
  struct opentitan_boot_svc_header header;
  // Payload. Only the first `header.length - OPENTITAN_BOOT_SVC_HEADER_SIZE`
  // bytes belong to the message.
  uint32_t data[OPENTITAN_BOOT_SVC_DATA_WORDS];
};
static_assert(offsetof(struct opentitan_boot_svc_msg, data) == 44, "");
static_assert(sizeof(struct opentitan_boot_svc_msg) ==
                  OPENTITAN_BOOT_SVC_MSG_SIZE,
              "");

// ROM_EXT's answer to a MAUV update (`MinBl0SecVerRes` in ROM_EXT).
struct opentitan_mauv_result {
  // The floor ROM_EXT enforces after handling the request.
  uint32_t min_bl0_sec_ver;
  // OPENTITAN_ROM_ERROR_OK if the floor was raised.
  uint32_t status;
};
static_assert(sizeof(struct opentitan_mauv_result) == 8, "");

// Reads the boot services message slot from retention RAM, as is.
libhoth_error libhoth_opentitan_get_boot_svc_msg(
    struct libhoth_device* dev, struct opentitan_boot_svc_msg* msg);

// Returns true and fills `result` if `msg` holds ROM_EXT's answer to a MAUV
// update. Returns false if the slot holds anything else (e.g. the request not
// handled yet, another message, or nothing). The digest is not checked.
bool libhoth_opentitan_parse_mauv_result(
    const struct opentitan_boot_svc_msg* msg,
    struct opentitan_mauv_result* result);

#ifdef __cplusplus
}
#endif

#endif  // _LIBHOTH_PROTOCOL_OPENTITAN_BOOT_SVC_H_
