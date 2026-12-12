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

#ifndef LIBHOTH_TOOLS_HTOOL_HTOOL_MAUV_H_
#define LIBHOTH_TOOLS_HTOOL_HTOOL_MAUV_H_

#include "tools/common/htool_cmd.h"

#ifdef __cplusplus
extern "C" {
#endif

int htool_mauv_compiled(const struct htool_invocation* inv);
int htool_mauv_effective(const struct htool_invocation* inv);
int htool_mauv_update(const struct htool_invocation* inv);
int htool_mauv_result(const struct htool_invocation* inv);

#ifdef __cplusplus
}
#endif

#endif  // LIBHOTH_TOOLS_HTOOL_HTOOL_MAUV_H_
