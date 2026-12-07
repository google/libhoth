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

#include "opentitan_boot_svc.h"

#include <stdbool.h>
#include <stddef.h>
#include <string.h>

#include "protocol/host_cmd.h"
#include "protocol/status.h"

libhoth_error libhoth_opentitan_get_boot_svc_msg(
    struct libhoth_device* dev, struct opentitan_boot_svc_msg* msg) {
  if (dev == NULL || msg == NULL) {
    return LIBHOTH_ERR_CONSTRUCT(HOTH_CTX_CMD_EXEC, HOTH_HOST_SPACE_LIBHOTH,
                                 LIBHOTH_ERR_INVALID_PARAMETER);
  }

  // No `out_resp_size`: libhoth_hostcmd_exec() then fails unless the reply is
  // exactly sizeof(response).
  struct opentitan_boot_svc_msg response;
  const libhoth_error rv =
      libhoth_hostcmd_exec(dev, HOTH_OPENTITAN_GET_BOOT_SVC_MSG, /*version=*/0,
                           NULL, 0, &response, sizeof(response), NULL);
  if (rv == HOTH_SUCCESS) {
    *msg = response;
  }
  return rv;
}

bool libhoth_opentitan_parse_mauv_result(
    const struct opentitan_boot_svc_msg* msg,
    struct opentitan_mauv_result* result) {
  if (msg == NULL || result == NULL) {
    return false;
  }
  if (msg->header.identifier != OPENTITAN_BOOT_SVC_IDENTIFIER ||
      msg->header.type != OPENTITAN_BOOT_SVC_TYPE_MIN_BL0_SEC_VER_RES ||
      msg->header.length != OPENTITAN_BOOT_SVC_HEADER_SIZE + sizeof(*result)) {
    return false;
  }
  memcpy(result, msg->data, sizeof(*result));
  return true;
}
