// Copyright 2022 Google LLC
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

#ifndef LIBHOTH_TOOLS_HTOOL_HTOOL_PAYLOAD_UPDATE_H_
#define LIBHOTH_TOOLS_HTOOL_HTOOL_PAYLOAD_UPDATE_H_

#include "host_commands.h"
#include "htool.h"

#ifdef __cplusplus
extern "C" {
#endif

struct htool_invocation;
int htool_payload_update(const struct htool_invocation* inv);
int htool_payload_stage(const struct htool_invocation* inv);
int htool_payload_read(const struct htool_invocation* inv);
int htool_payload_update_getstatus(const struct htool_invocation* inv);
int htool_payload_erase(const struct htool_invocation* inv);
int htool_payload_activate(const struct htool_invocation* inv);
int htool_payload_deactivate(const struct htool_invocation* inv);
int htool_payload_update_verify(const struct htool_invocation* inv);
int htool_payload_update_confirm(const struct htool_invocation* inv);
int htool_payload_update_confirm_get_staged_timeout(
    const struct htool_invocation* inv);
int htool_payload_update_confirm_enable(const struct htool_invocation* inv);
#ifdef __cplusplus
}
#endif

#endif  // LIBHOTH_TOOLS_HTOOL_HTOOL_PAYLOAD_UPDATE_H_
