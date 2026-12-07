// Copyright 2024 Google LLC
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

#ifndef LIBHOTH_TOOLS_HTOOL_HTOOL_AUTHZ_COMMAND_H_
#define LIBHOTH_TOOLS_HTOOL_HTOOL_AUTHZ_COMMAND_H_

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct hoth_response_chip_info;

// Builds an unsigned v1 (chipinfo->version == 0) or v2 "ACMD" TLV
// (chipinfo->version == 1) authorized host command request.
//
// For chipinfo->version == 1 (OpenTitan), chipinfo->data.open_titan_device_id
// is in the reversed byte order returned by the deprecated CHIP_INFO command;
// this reverses it back to the canonical unreversed hardware byte order
// expected in the "C_ID" TLV. Prefer authz_command_build_request_tlv() when
// the unreversed chip ID (e.g. from GET_CHIP_UNIQUE_ID) is already available.
int authz_command_build_request(const struct hoth_response_chip_info* chipinfo,
                                uint32_t opcode, uint32_t key_info,
                                const uint32_t* nonce, void* out,
                                size_t max_out_len, size_t* out_len);

// Builds an unsigned v2 "ACMD" TLV authorized host command request from a
// chip family and canonical (unreversed) chip ID byte slice.
int authz_command_build_request_tlv(uint32_t chip_family,
                                    const uint8_t* chip_id, size_t chip_id_len,
                                    uint32_t opcode, const uint32_t* nonce,
                                    void* out, size_t max_out_len,
                                    size_t* out_len);

// Parses a raw "C_ID" TLV (such as the response from GET_CHIP_UNIQUE_ID) and
// returns its chip_family and pointer/length to the chip_id bytes inside
// `tlv_buf`.
int authz_command_parse_chip_id_tlv(const void* tlv_buf, size_t tlv_len,
                                    uint32_t* chip_family,
                                    const uint8_t** chip_id,
                                    size_t* chip_id_len);

void authz_command_print_request(const void* request, size_t size);

// Decodes a hex-encoded authorized host command request into `out`.
//
// Supported formats:
//   - Legacy v1 (`struct hoth_authorized_command_request`, 120 bytes):
//     outputs raw struct bytes, *out_cmd_version = 0.
//   - Signed v2 TLV (`SACR { ACMD, SIGC }`) or unsigned bypass (`SACR { ACMD
//   }`):
//     validates TLV framing and outputs `SACR` bytes as-is,
//     *out_cmd_version = AUTHORIZED_COMMAND_VERSION_2 (2).
//   - Unsigned v2 TLV (`ACMD`): validates `ACMD` and auto-wraps it in an 8-byte
//     `SACR` header (`SACR { ACMD }`) so `htool authz_host_command send` can
//     directly accept the output of `htool authz_host_command build`,
//     *out_cmd_version = AUTHORIZED_COMMAND_VERSION_2 (2).
//
// `out_cmd_version` may be NULL if the caller does not need the host command
// version.
int authz_command_hex_to_struct(const char* hexstring, void* out,
                                size_t max_out_len, size_t* out_len,
                                uint8_t* out_cmd_version);

#ifdef __cplusplus
}
#endif

#endif  // LIBHOTH_TOOLS_HTOOL_HTOOL_AUTHZ_COMMAND_H_
