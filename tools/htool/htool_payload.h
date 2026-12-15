// Copyright 2023 Google LLC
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

#ifndef LIBHOTH_TOOLS_HTOOL_HTOOL_PAYLOAD_H_
#define LIBHOTH_TOOLS_HTOOL_HTOOL_PAYLOAD_H_

#include <stdint.h>

#include "htool.h"
#include "tools/common/htool_cmd.h"

#ifdef __cplusplus
extern "C" {
#endif

int htool_payload_status(const struct htool_invocation* inv);
int htool_payload_size(const struct htool_invocation* inv);
int htool_payload_info(const struct htool_invocation* inv);
int htool_payload_info_all(const struct htool_invocation* inv);
int htool_payload_info_nonstatic(const struct htool_invocation* inv);
int htool_payload_info_target_watchdog(const struct htool_invocation* inv);
int htool_get_compiled_payload_mauv(const struct htool_invocation* inv);
int htool_get_effective_payload_mauv(const struct htool_invocation* inv);

#ifdef __cplusplus
}
#endif

#endif  // LIBHOTH_TOOLS_HTOOL_HTOOL_PAYLOAD_H_
