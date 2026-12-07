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

#include "htool_authz_command.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "host_commands.h"
#include "protocol/chipinfo.h"

#define ACMD_FIXED_BODY_LEN \
  (sizeof(uint32_t) + sizeof(uint32_t) + AUTHORIZED_COMMAND_NONCE_SIZE)

struct parsed_tlv_header {
  uint32_t tag;
  uint16_t word_len;
  uint8_t padding_bytes;
  size_t unpadded_len;
  size_t total_len;
};

static uint16_t read_le16(const uint8_t* p) {
  return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t read_le32(const uint8_t* p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
         ((uint32_t)p[3] << 24);
}

static void write_le16(uint8_t* p, uint16_t v) {
  p[0] = (uint8_t)(v & 0xffu);
  p[1] = (uint8_t)((v >> 8) & 0xffu);
}

static void write_le32(uint8_t* p, uint32_t v) {
  p[0] = (uint8_t)(v & 0xffu);
  p[1] = (uint8_t)((v >> 8) & 0xffu);
  p[2] = (uint8_t)((v >> 16) & 0xffu);
  p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static void write_tlv_header(uint8_t* dst, uint32_t tag, uint16_t word_len,
                             uint8_t padding_bytes) {
  write_le32(dst, tag);
  write_le16(dst + 4, word_len);
  dst[6] = 0;
  dst[7] = padding_bytes & HOTH_TLV_FLAGS_PADDING_MASK;
}

static int parse_tlv_header(const uint8_t* buf, size_t buf_len,
                            struct parsed_tlv_header* out) {
  if (buf_len < sizeof(struct hoth_tlv_header)) {
    return -1;
  }
  uint32_t tag = read_le32(buf);
  uint16_t word_len = read_le16(buf + 4);
  uint8_t reserved = buf[6];
  uint8_t flags = buf[7];
  if (reserved != 0) {
    return -1;
  }
  if ((flags & (uint8_t)~HOTH_TLV_FLAGS_PADDING_MASK) != 0) {
    return -1;
  }
  uint8_t padding = flags & HOTH_TLV_FLAGS_PADDING_MASK;
  size_t padded_len = (size_t)word_len * sizeof(uint32_t);
  if (padding > padded_len) {
    return -1;
  }
  size_t total_len = sizeof(struct hoth_tlv_header) + padded_len;
  if (total_len > buf_len) {
    return -1;
  }
  size_t unpadded_len = padded_len - padding;
  for (size_t i = 0; i < padding; ++i) {
    if (buf[sizeof(struct hoth_tlv_header) + unpadded_len + i] != 0) {
      return -1;
    }
  }
  out->tag = tag;
  out->word_len = word_len;
  out->padding_bytes = padding;
  out->unpadded_len = unpadded_len;
  out->total_len = total_len;
  return 0;
}

static int validate_tlv_children_framing(const uint8_t* buf, size_t len) {
  size_t offset = 0;
  while (offset < len) {
    struct parsed_tlv_header child;
    if (parse_tlv_header(buf + offset, len - offset, &child) != 0) {
      return -1;
    }
    offset += child.total_len;
  }
  return offset == len ? 0 : -1;
}

static int validate_acmd_tlv(const uint8_t* buf, size_t len, bool verbose) {
  struct parsed_tlv_header hdr;
  if (parse_tlv_header(buf, len, &hdr) != 0) {
    if (verbose) {
      fprintf(stderr, "Malformed ACMD TLV header (len=%zu).\n", len);
    }
    return -1;
  }
  if (hdr.tag != HOTH_TLV_TAG_ACMD || hdr.padding_bytes != 0 ||
      hdr.total_len != len) {
    if (verbose) {
      fprintf(stderr,
              "Invalid ACMD TLV container (tag=0x%08x, expected_len=%zu, "
              "actual_len=%zu, padding=%u).\n",
              hdr.tag, hdr.total_len, len, hdr.padding_bytes);
    }
    return -1;
  }
  if (hdr.unpadded_len < ACMD_FIXED_BODY_LEN) {
    if (verbose) {
      fprintf(stderr, "ACMD payload too short: %zu bytes.\n", hdr.unpadded_len);
    }
    return -1;
  }

  uint32_t version = read_le32(buf + sizeof(struct hoth_tlv_header));
  if (version != AUTHORIZED_COMMAND_VERSION_2) {
    if (verbose) {
      fprintf(stderr, "Unsupported ACMD version: %u (expected %u).\n", version,
              AUTHORIZED_COMMAND_VERSION_2);
    }
    return -1;
  }

  size_t offset = sizeof(struct hoth_tlv_header) + ACMD_FIXED_BODY_LEN;
  bool has_chip_id = false;
  bool has_args = false;
  while (offset < len) {
    struct parsed_tlv_header child;
    if (parse_tlv_header(buf + offset, len - offset, &child) != 0) {
      if (verbose) {
        fprintf(stderr, "Malformed child TLV inside ACMD at offset %zu.\n",
                offset);
      }
      return -1;
    }
    if (child.tag == HOTH_TLV_TAG_C_ID) {
      if (has_chip_id || child.unpadded_len <= sizeof(uint32_t)) {
        if (verbose) {
          fprintf(stderr, "Invalid or duplicate C_ID TLV inside ACMD.\n");
        }
        return -1;
      }
      has_chip_id = true;
    } else if (child.tag == HOTH_TLV_TAG_ARGS) {
      if (has_args) {
        if (verbose) {
          fprintf(stderr, "Duplicate ARGS TLV inside ACMD.\n");
        }
        return -1;
      }
      has_args = true;
    } else {
      if (verbose) {
        fprintf(stderr, "Unexpected child TLV tag 0x%08x inside ACMD.\n",
                child.tag);
      }
      return -1;
    }
    offset += child.total_len;
  }
  if (!has_chip_id) {
    if (verbose) {
      fprintf(stderr, "Missing required C_ID TLV inside ACMD.\n");
    }
    return -1;
  }
  return 0;
}

static int validate_sacr_tlv(const uint8_t* buf, size_t len, bool verbose) {
  struct parsed_tlv_header hdr;
  if (parse_tlv_header(buf, len, &hdr) != 0) {
    if (verbose) {
      fprintf(stderr, "Malformed SACR TLV header (len=%zu).\n", len);
    }
    return -1;
  }
  if (hdr.tag != HOTH_TLV_TAG_SACR || hdr.padding_bytes != 0 ||
      hdr.total_len != len) {
    if (verbose) {
      fprintf(stderr,
              "Invalid SACR TLV container (tag=0x%08x, expected_len=%zu, "
              "actual_len=%zu, padding=%u).\n",
              hdr.tag, hdr.total_len, len, hdr.padding_bytes);
    }
    return -1;
  }

  size_t offset = sizeof(struct hoth_tlv_header);
  struct parsed_tlv_header acmd_hdr;
  if (parse_tlv_header(buf + offset, len - offset, &acmd_hdr) != 0 ||
      acmd_hdr.tag != HOTH_TLV_TAG_ACMD) {
    if (verbose) {
      fprintf(stderr, "SACR container must start with an ACMD child TLV.\n");
    }
    return -1;
  }
  if (validate_acmd_tlv(buf + offset, acmd_hdr.total_len, verbose) != 0) {
    return -1;
  }
  offset += acmd_hdr.total_len;

  if (offset == len) {
    // Unsigned SACR { ACMD } (physical-access auth bypass).
    return 0;
  }

  struct parsed_tlv_header sigc_hdr;
  if (parse_tlv_header(buf + offset, len - offset, &sigc_hdr) != 0 ||
      sigc_hdr.tag != HOTH_TLV_TAG_SIGC || sigc_hdr.padding_bytes != 0) {
    if (verbose) {
      fprintf(stderr, "Invalid SIGC child TLV inside SACR.\n");
    }
    return -1;
  }
  if (validate_tlv_children_framing(
          buf + offset + sizeof(struct hoth_tlv_header),
          sigc_hdr.unpadded_len) != 0) {
    if (verbose) {
      fprintf(stderr, "Malformed child TLVs inside SIGC.\n");
    }
    return -1;
  }
  offset += sigc_hdr.total_len;

  if (offset != len) {
    if (verbose) {
      fprintf(stderr, "Unexpected trailing bytes (%zu) inside SACR.\n",
              len - offset);
    }
    return -1;
  }
  return 0;
}

int authz_command_parse_chip_id_tlv(const void* tlv_buf, size_t tlv_len,
                                    uint32_t* chip_family,
                                    const uint8_t** chip_id,
                                    size_t* chip_id_len) {
  if (!tlv_buf || !chip_family || !chip_id || !chip_id_len) {
    return -1;
  }
  const uint8_t* buf = (const uint8_t*)tlv_buf;
  struct parsed_tlv_header hdr;
  if (parse_tlv_header(buf, tlv_len, &hdr) != 0 ||
      hdr.tag != HOTH_TLV_TAG_C_ID || hdr.total_len != tlv_len ||
      hdr.unpadded_len <= sizeof(uint32_t)) {
    fprintf(stderr, "Invalid C_ID TLV response (len=%zu).\n", tlv_len);
    return -1;
  }
  *chip_family = read_le32(buf + sizeof(struct hoth_tlv_header));
  *chip_id = buf + sizeof(struct hoth_tlv_header) + sizeof(uint32_t);
  *chip_id_len = hdr.unpadded_len - sizeof(uint32_t);
  return 0;
}

int authz_command_build_request_tlv(uint32_t chip_family,
                                    const uint8_t* chip_id, size_t chip_id_len,
                                    uint32_t opcode, const uint32_t* nonce,
                                    void* out, size_t max_out_len,
                                    size_t* out_len) {
  if (!chip_id || chip_id_len == 0 || !nonce || !out || !out_len) {
    return -1;
  }
  if (chip_id_len > UINT16_MAX * sizeof(uint32_t) - sizeof(uint32_t) -
                        ACMD_FIXED_BODY_LEN - sizeof(struct hoth_tlv_header)) {
    fprintf(stderr, "Chip ID too large for TLV request (%zu bytes).\n",
            chip_id_len);
    return -1;
  }

  size_t chip_id_payload_len = sizeof(uint32_t) + chip_id_len;
  size_t chip_id_tlv_len =
      sizeof(struct hoth_tlv_header) + HOTH_TLV_ALIGN4(chip_id_payload_len);
  size_t acmd_payload_len = ACMD_FIXED_BODY_LEN + chip_id_tlv_len;
  size_t required_len = sizeof(struct hoth_tlv_header) + acmd_payload_len;
  if (max_out_len < required_len) {
    fprintf(stderr,
            "Buffer too small for TLV request (need %zu bytes, have %zu).\n",
            required_len, max_out_len);
    return -1;
  }

  uint8_t* buf = (uint8_t*)out;
  // Zero-initialize so any word-alignment trailing padding bytes are zero.
  memset(buf, 0, required_len);

  // Outer "ACMD" TLV header + fixed body: version(4), opcode(4), nonce(32).
  write_tlv_header(buf, HOTH_TLV_TAG_ACMD, HOTH_TLV_WORD_LEN(acmd_payload_len),
                   HOTH_TLV_PADDING_BYTES(acmd_payload_len));
  write_le32(buf + 8, AUTHORIZED_COMMAND_VERSION_2);
  write_le32(buf + 12, opcode);
  for (size_t i = 0; i < AUTHORIZED_COMMAND_NONCE_SIZE / sizeof(uint32_t);
       ++i) {
    write_le32(buf + 16 + i * sizeof(uint32_t), nonce[i]);
  }

  // Nested "C_ID" sub-TLV: header(8), chip_family(4), chip_id(chip_id_len).
  uint8_t* cid_buf = buf + sizeof(struct hoth_tlv_header) + ACMD_FIXED_BODY_LEN;
  write_tlv_header(cid_buf, HOTH_TLV_TAG_C_ID,
                   HOTH_TLV_WORD_LEN(chip_id_payload_len),
                   HOTH_TLV_PADDING_BYTES(chip_id_payload_len));
  write_le32(cid_buf + sizeof(struct hoth_tlv_header), chip_family);
  memcpy(cid_buf + sizeof(struct hoth_tlv_header) + sizeof(uint32_t), chip_id,
         chip_id_len);

  *out_len = required_len;
  return 0;
}

int authz_command_build_request(const struct hoth_response_chip_info* chipinfo,
                                uint32_t opcode, uint32_t key_info,
                                const uint32_t* nonce, void* out,
                                size_t max_out_len, size_t* out_len) {
  if (!chipinfo || !nonce || !out || !out_len) {
    return -1;
  }
  if (chipinfo->version == 0) {
    if (max_out_len < sizeof(struct hoth_authorized_command_request)) {
      fprintf(stderr, "Buffer too small for V1 request.\n");
      return -1;
    }
    struct hoth_authorized_command_request request = {
        .version = AUTHORIZED_COMMAND_VERSION,
        .size = sizeof(request),
        .key_info = key_info,
        .dev_id_0 = chipinfo->data.hoth_device_id.hardware_identity &
                    UINT32_C(0xffffffff),
        .dev_id_1 = chipinfo->data.hoth_device_id.hardware_identity >> 32,
        .opcode = opcode,
    };
    memcpy(request.nonce, nonce, sizeof(request.nonce));
    memcpy(out, &request, sizeof(request));
    *out_len = sizeof(request);
    return 0;
  }

  if (chipinfo->version == 1) {
    // Deprecated CHIP_INFO returns the 32-byte OpenTitan device ID in reversed
    // byte order; reverse it back to canonical hardware byte order for C_ID.
    uint8_t unreversed_id[OPENTITAN_DEVICE_ID_LEN];
    for (size_t i = 0; i < OPENTITAN_DEVICE_ID_LEN; ++i) {
      unreversed_id[i] =
          chipinfo->data.open_titan_device_id[OPENTITAN_DEVICE_ID_LEN - 1 - i];
    }
    return authz_command_build_request_tlv(
        HOTH_CHIP_FAMILY_OPENTITAN, unreversed_id, sizeof(unreversed_id),
        opcode, nonce, out, max_out_len, out_len);
  }

  fprintf(stderr, "Unsupported chipinfo version: %u\n", chipinfo->version);
  return -1;
}

void authz_command_print_request(const void* request, size_t size) {
  const uint8_t* out = (const uint8_t*)request;
  for (size_t i = 0; i < size; ++i) {
    printf("%02x", out[i]);
  }
  printf("\n");
}

static uint8_t parse_nibble(char c) {
  if (c >= '0' && c <= '9') {
    return (uint8_t)(c - '0');
  }
  if (c >= 'a' && c <= 'f') {
    return (uint8_t)(c - 'a' + 0xa);
  }
  if (c >= 'A' && c <= 'F') {
    return (uint8_t)(c - 'A' + 0xa);
  }
  return UINT8_MAX;
}

int authz_command_hex_to_struct(const char* hexstring, void* out,
                                size_t max_out_len, size_t* out_len,
                                uint8_t* out_cmd_version) {
  if (!hexstring || !out || !out_len) {
    return -1;
  }

  size_t actual_len = strlen(hexstring);
  if (actual_len == 0 || (actual_len % 2) != 0) {
    fprintf(stderr, "Bad hexstring length: %zu (must be non-empty and even).\n",
            actual_len);
    return -1;
  }

  size_t bytes_len = actual_len / 2;
  if (bytes_len > max_out_len) {
    fprintf(stderr,
            "Hexstring too large for buffer (%zu bytes > max %zu bytes).\n",
            bytes_len, max_out_len);
    return -1;
  }

  uint8_t* buf = (uint8_t*)out;
  for (size_t i = 0; i < bytes_len; ++i) {
    uint8_t nibble_0 = parse_nibble(hexstring[2 * i]);
    uint8_t nibble_1 = parse_nibble(hexstring[2 * i + 1]);
    if (nibble_0 == UINT8_MAX || nibble_1 == UINT8_MAX) {
      fprintf(stderr, "Invalid hex character at byte %zu\n", i);
      return -1;
    }
    buf[i] = (uint8_t)((nibble_0 << 4) | nibble_1);
  }

  uint32_t first_word = bytes_len >= sizeof(uint32_t) ? read_le32(buf) : 0;

  // 1. V2 TLV container: signed `SACR { ACMD, SIGC }` or unsigned
  //    `SACR { ACMD }`.
  if (first_word == HOTH_TLV_TAG_SACR &&
      validate_sacr_tlv(buf, bytes_len, /*verbose=*/false) == 0) {
    *out_len = bytes_len;
    if (out_cmd_version) {
      *out_cmd_version = AUTHORIZED_COMMAND_VERSION_2;
    }
    return 0;
  }

  // 2. Unsigned v2 `ACMD` TLV (direct output of `htool authz_host_command
  //    build`): validate and auto-wrap in an 8-byte `SACR` header so it can be
  //    sent directly for physical-access auth bypass.
  if (first_word == HOTH_TLV_TAG_ACMD &&
      validate_acmd_tlv(buf, bytes_len, /*verbose=*/false) == 0) {
    if ((bytes_len % sizeof(uint32_t)) != 0 ||
        (bytes_len / sizeof(uint32_t)) > UINT16_MAX) {
      fprintf(stderr, "ACMD TLV length (%zu) cannot be wrapped in SACR.\n",
              bytes_len);
      return -1;
    }
    size_t wrapped_len = sizeof(struct hoth_tlv_header) + bytes_len;
    if (wrapped_len > max_out_len) {
      fprintf(stderr,
              "Buffer too small to wrap ACMD in SACR (need %zu bytes, have "
              "%zu).\n",
              wrapped_len, max_out_len);
      return -1;
    }
    memmove(buf + sizeof(struct hoth_tlv_header), buf, bytes_len);
    write_tlv_header(buf, HOTH_TLV_TAG_SACR,
                     (uint16_t)(bytes_len / sizeof(uint32_t)),
                     /*padding_bytes=*/0);
    *out_len = wrapped_len;
    if (out_cmd_version) {
      *out_cmd_version = AUTHORIZED_COMMAND_VERSION_2;
    }
    return 0;
  }

  // 3. Legacy v1 fixed struct (`struct hoth_authorized_command_request`).
  if (bytes_len == sizeof(struct hoth_authorized_command_request)) {
    uint32_t version = read_le32(buf + AUTHORIZED_COMMAND_SIGNATURE_SIZE);
    uint32_t req_size =
        read_le32(buf + AUTHORIZED_COMMAND_SIGNATURE_SIZE + sizeof(uint32_t));
    if (version == AUTHORIZED_COMMAND_VERSION) {
      if (req_size > sizeof(struct hoth_authorized_command_request)) {
        uint32_t payload_size =
            req_size - (uint32_t)sizeof(struct hoth_authorized_command_request);
        fprintf(stderr,
                "Command payloads are unsupported. Request declares a payload "
                "of size %u bytes.\n",
                payload_size);
        return -1;
      }
      if (req_size != sizeof(struct hoth_authorized_command_request)) {
        fprintf(stderr, "Invalid V1 request size field: %u (expected %zu).\n",
                req_size, sizeof(struct hoth_authorized_command_request));
        return -1;
      }
      *out_len = bytes_len;
      if (out_cmd_version) {
        *out_cmd_version = 0;
      }
      return 0;
    }
  }

  // Emit a specific diagnostic for the most likely intended format.
  if (first_word == HOTH_TLV_TAG_SACR) {
    validate_sacr_tlv(buf, bytes_len, /*verbose=*/true);
  } else if (first_word == HOTH_TLV_TAG_ACMD) {
    validate_acmd_tlv(buf, bytes_len, /*verbose=*/true);
  } else {
    fprintf(stderr,
            "Unrecognized or invalid authorized command request (len=%zu "
            "bytes, first_word=0x%08x).\n",
            bytes_len, first_word);
    if (bytes_len > sizeof(struct hoth_authorized_command_request)) {
      fprintf(stderr, "Note: V1 command payloads are unsupported.\n");
    }
  }
  return -1;
}
