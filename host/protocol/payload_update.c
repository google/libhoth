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

#include "protocol/payload_update.h"

#include <errno.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "protocol/command_version.h"
#include "protocol/host_cmd.h"
#include "protocol/payload_info.h"
#include "protocol/progress.h"
#include "protocol/status.h"
#include "protocol/util.h"
#include "transports/libhoth_device.h"

#define PAYLOAD_UPDATE_CONFIRM_OP_ENABLE 0
#define PAYLOAD_UPDATE_CONFIRM_OP_ENABLE_WITH_TIMEOUT 1
#define PAYLOAD_UPDATE_CONFIRM_OP_DISABLE 2
#define PAYLOAD_UPDATE_CONFIRM_OP_CONFIRM 3
#define PAYLOAD_UPDATE_CONFIRM_OP_GET_STAGED_TIMEOUT_VALUES 4

static libhoth_error send_payload_update_request_with_command(
    struct libhoth_device* dev, uint8_t command) {
  struct payload_update_packet request;
  request.type = command;
  request.offset = 0;
  request.len = 0;

  return libhoth_hostcmd_exec(
      dev, HOTH_CMD_BOARD_SPECIFIC_BASE + HOTH_PRV_CMD_HOTH_PAYLOAD_UPDATE, 0,
      &request, sizeof(request), NULL, 0, NULL);
}

static libhoth_error get_payload_update_version(struct libhoth_device* dev,
                                                uint8_t* version) {
  uint32_t version_mask = 0;
  const libhoth_error err = libhoth_get_command_versions(
      dev, HOTH_CMD_BOARD_SPECIFIC_BASE + HOTH_PRV_CMD_HOTH_PAYLOAD_UPDATE,
      &version_mask);
  const bool get_version_unsupported =
      (err == LIBHOTH_ERR_CONSTRUCT(HOTH_CTX_CMD_EXEC, HOTH_HOST_SPACE_EC,
                                    HOTH_RES_INVALID_COMMAND));
  const bool is_version_0 = (err == HOTH_SUCCESS && (version_mask & 0x2) == 0);
  if (get_version_unsupported || is_version_0) {
    *version = 0;
    return HOTH_SUCCESS;
  }
  if (err != HOTH_SUCCESS) {
    return err;
  }
  *version = 1;
  return HOTH_SUCCESS;
}

static libhoth_error libhoth_payload_update_finalize(
    struct libhoth_device* dev, uint8_t* pld_needs_reinitialization) {
  uint8_t version;
  libhoth_error status = get_payload_update_version(dev, &version);

  if (status != HOTH_SUCCESS) {
    return status;
  }

  if (version == 0) {
    fprintf(stderr, "Using payload update version 0\n");
    if (pld_needs_reinitialization != NULL) {
      *pld_needs_reinitialization = 0;
    }
    return send_payload_update_request_with_command(dev,
                                                    PAYLOAD_UPDATE_FINALIZE);
  }
  fprintf(stderr, "Using payload update version 1\n");
  struct payload_update_packet request = {
      .type = PAYLOAD_UPDATE_FINALIZE,
  };
  struct payload_update_finalize_response_v1 response = {0};
  status = libhoth_hostcmd_exec(
      dev, HOTH_CMD_BOARD_SPECIFIC_BASE + HOTH_PRV_CMD_HOTH_PAYLOAD_UPDATE,
      /*version=*/1, &request, sizeof(request), &response, sizeof(response),
      NULL);
  if (status != HOTH_SUCCESS) {
    return status;
  }
  if (pld_needs_reinitialization != NULL) {
    *pld_needs_reinitialization = response.pld_needs_reinitialization;
  }
  return HOTH_SUCCESS;
}

static libhoth_error payload_update_erase_chunk(
    struct libhoth_device* const dev, const uint32_t offset,
    const uint32_t len) {
  struct payload_update_packet request;
  request.type = PAYLOAD_UPDATE_ERASE;
  request.offset = offset;
  request.len = len;
  return libhoth_hostcmd_exec(
      dev, HOTH_CMD_BOARD_SPECIFIC_BASE + HOTH_PRV_CMD_HOTH_PAYLOAD_UPDATE, 0,
      &request, sizeof(request), NULL, 0, NULL);
}

static const size_t kBlockErase = 64 * 1024;
static const size_t kSectorErase = 4 * 1024;

libhoth_error libhoth_payload_update_erase_chunked(
    struct libhoth_device* const dev, const uint32_t offset, const uint32_t len,
    uint32_t max_chunk_size) {
  struct libhoth_progress_stderr erase_progress;
  libhoth_progress_stderr_init(&erase_progress, "Erase staging side");

  if (len == 0 || (len % kSectorErase) != 0) {
    fprintf(stderr,
            "error: erase length (0x%" PRIx32
            ") is zero or not sector-aligned.\n",
            len);
    return LIBHOTH_ERR_CONSTRUCT(HOTH_CTX_CMD_EXEC, HOTH_HOST_SPACE_LIBHOTH,
                                 LIBHOTH_ERR_IMAGE_NOT_SECTOR_ALIGNED);
  }
  if ((offset % kSectorErase) != 0) {
    fprintf(stderr, "error: offset (0x%" PRIx32 ") is not sector-aligned.\n",
            offset);
    return LIBHOTH_ERR_CONSTRUCT(HOTH_CTX_CMD_EXEC, HOTH_HOST_SPACE_LIBHOTH,
                                 LIBHOTH_ERR_IMAGE_NOT_SECTOR_ALIGNED);
  }
  if (UINT32_MAX - offset < len) {
    fprintf(stderr,
            "error: invalid erase range (offset 0x%" PRIx32 ", len 0x%" PRIx32
            ")\n",
            offset, len);
    return LIBHOTH_ERR_CONSTRUCT(HOTH_CTX_CMD_EXEC, HOTH_HOST_SPACE_LIBHOTH,
                                 LIBHOTH_ERR_INVALID_PARAMETER);
  }
  if (max_chunk_size == 0 || (max_chunk_size % kSectorErase) != 0) {
    return LIBHOTH_ERR_CONSTRUCT(HOTH_CTX_CMD_EXEC, HOTH_HOST_SPACE_LIBHOTH,
                                 LIBHOTH_ERR_INVALID_PARAMETER);
  }

  uint32_t erased = 0;

  while (erased < len) {
    erase_progress.progress.func(erase_progress.progress.param, erased, len);
    const uint32_t current_offset = offset + erased;
    const uint32_t remaining = len - erased;
    uint32_t chunk_size;
    if ((current_offset % kBlockErase) == 0 && remaining >= kBlockErase &&
        max_chunk_size >= kBlockErase) {
      chunk_size = remaining < max_chunk_size ? remaining : max_chunk_size;
      // Keep large chunks 64 KiB aligned so the RoT uses 64 KiB block erases.
      chunk_size = (chunk_size / (uint32_t)kBlockErase) * (uint32_t)kBlockErase;
    } else {
      // Advance to the next 64 KiB boundary or finish remaining 4 KiB sectors.
      uint32_t to_block =
          (uint32_t)kBlockErase - (current_offset % (uint32_t)kBlockErase);
      chunk_size = remaining < to_block ? remaining : to_block;
      if (chunk_size > max_chunk_size) {
        chunk_size = max_chunk_size;
      }
      if (max_chunk_size == kBlockErase) {
        chunk_size = (uint32_t)kSectorErase;
      }
    }
    const libhoth_error ret =
        payload_update_erase_chunk(dev, current_offset, chunk_size);
    if (ret != HOTH_SUCCESS) {
      return ret;
    }
    erased += chunk_size;
  }

  erase_progress.progress.func(erase_progress.progress.param, len, len);
  return HOTH_SUCCESS;
}

libhoth_error libhoth_payload_update_erase(struct libhoth_device* const dev,
                                           const uint32_t offset,
                                           const uint32_t len) {
  return libhoth_payload_update_erase_chunked(dev, offset, len,
                                              (uint32_t)kBlockErase);
}

struct payload_chunk {
  size_t offset;
  size_t len;
};

static struct payload_chunk payload_update_next_chunk(const uint8_t* image,
                                                      size_t size, size_t start,
                                                      size_t max_chunk_size) {
  size_t offset = start;
  while (offset < size && image[offset] == 0xFF) {
    ++offset;
  }

  size_t len = max_chunk_size;
  if (size - offset < len) {
    len = size - offset;
  }

  while (len > 0 && image[offset + len - 1] == 0xFF) {
    --len;
  }

  return (struct payload_chunk){.offset = offset, .len = len};
}

libhoth_error libhoth_payload_update(struct libhoth_device* dev, uint8_t* image,
                                     size_t size, bool skip_erase,
                                     bool binary_file) {
  if (!binary_file && (libhoth_find_image_descriptor(image, size) == NULL)) {
    fprintf(stderr, "Not a valid Titan image.\n");
    return LIBHOTH_ERR_CONSTRUCT(HOTH_CTX_CMD_EXEC, HOTH_HOST_SPACE_LIBHOTH,
                                 LIBHOTH_ERR_BAD_IMAGE);
  }

  if (!skip_erase) {
    size_t erase_size = size;
    if (binary_file && (erase_size % kSectorErase) != 0) {
      const size_t pad = kSectorErase - (erase_size % kSectorErase);
      if (erase_size > UINT32_MAX - pad) {
        return LIBHOTH_ERR_CONSTRUCT(HOTH_CTX_CMD_EXEC, HOTH_HOST_SPACE_LIBHOTH,
                                     LIBHOTH_ERR_INVALID_PARAMETER);
      }
      erase_size += pad;
    }
    if (erase_size > UINT32_MAX) {
      return LIBHOTH_ERR_CONSTRUCT(HOTH_CTX_CMD_EXEC, HOTH_HOST_SPACE_LIBHOTH,
                                   LIBHOTH_ERR_INVALID_PARAMETER);
    }
    libhoth_error err =
        libhoth_payload_update_erase(dev, 0, (uint32_t)erase_size);
    if (err != HOTH_SUCCESS) {
      return err;
    }
  }

  const size_t max_chunk_size = LIBHOTH_MAILBOX_SIZE -
                                sizeof(struct hoth_host_request) -
                                sizeof(struct payload_update_packet);

  // Count only the bytes that get sent, so the ETA ignores skipped 0xFF
  // regions.
  size_t total_bytes_to_send = 0;
  for (struct payload_chunk chunk =
           payload_update_next_chunk(image, size, /*start=*/0, max_chunk_size);
       chunk.len > 0;
       chunk = payload_update_next_chunk(image, size, chunk.offset + chunk.len,
                                         max_chunk_size)) {
    total_bytes_to_send += chunk.len;
  }

  size_t bytes_sent = 0;
  struct libhoth_progress_stderr program_progress;
  libhoth_progress_stderr_init(&program_progress, "Sending payload");
  for (struct payload_chunk chunk =
           payload_update_next_chunk(image, size, /*start=*/0, max_chunk_size);
       chunk.len > 0;
       chunk = payload_update_next_chunk(image, size, chunk.offset + chunk.len,
                                         max_chunk_size)) {
    program_progress.progress.func(program_progress.progress.param, bytes_sent,
                                   total_bytes_to_send);

    struct payload_update_packet request;
    request.offset = chunk.offset;
    request.len = chunk.len;
    request.type = PAYLOAD_UPDATE_CONTINUE;

    uint8_t buffer[sizeof(struct payload_update_packet) + LIBHOTH_MAILBOX_SIZE];
    memcpy(buffer, &request, sizeof(request));
    memcpy(buffer + sizeof(request), image + chunk.offset, chunk.len);

    libhoth_error ret = libhoth_hostcmd_exec(
        dev, HOTH_CMD_BOARD_SPECIFIC_BASE + HOTH_PRV_CMD_HOTH_PAYLOAD_UPDATE, 0,
        buffer, sizeof(request) + chunk.len, NULL, 0, NULL);
    if (ret != HOTH_SUCCESS) {
      return ret;
    }

    bytes_sent += chunk.len;
  }

  program_progress.progress.func(program_progress.progress.param,
                                 total_bytes_to_send, total_bytes_to_send);

  // Don't attempt to verify and activate binary file since most likely it will
  // fail (unlike actual payload images which have an image descriptor)
  if (!binary_file) {
    fprintf(stderr, "Finalizing payload update.\n");
    uint8_t pld_needs_reinitialization = 0;
    libhoth_error finalize_err =
        libhoth_payload_update_finalize(dev, &pld_needs_reinitialization);
    if (finalize_err != HOTH_SUCCESS) {
      return finalize_err;
    }
    if (pld_needs_reinitialization != 0) {
      fprintf(stderr, "PLD updated. Re-initialization needed.\n");
    }
  }

  return HOTH_SUCCESS;
}

libhoth_error libhoth_payload_update_getstatus(
    struct libhoth_device* dev, struct payload_update_status* update_status) {
  struct payload_update_packet request;
  request.type = PAYLOAD_UPDATE_GET_STATUS;
  request.offset = 0;
  request.len = 0;

  size_t rlen = 0;
  libhoth_error ret = libhoth_hostcmd_exec(
      dev, HOTH_CMD_BOARD_SPECIFIC_BASE + HOTH_PRV_CMD_HOTH_PAYLOAD_UPDATE, 0,
      &request, sizeof(request), update_status, sizeof(*update_status), &rlen);

  if (ret != HOTH_SUCCESS) {
    return ret;
  }

  if (rlen != sizeof(*update_status)) {
    fprintf(stderr,
            "HOTH_PAYLOAD_UPDATE_GET_STATUS expected exactly %zu response "
            "bytes, got %zu\n",
            sizeof(*update_status), rlen);
    return LIBHOTH_ERR_CONSTRUCT(HOTH_CTX_CMD_EXEC, HOTH_HOST_SPACE_LIBHOTH,
                                 LIBHOTH_ERR_FAIL);
  }

  return HOTH_SUCCESS;
}

libhoth_error libhoth_payload_combined_status(
    struct libhoth_device* dev, struct payload_combined_status* combined) {
  if (combined == NULL) {
    return LIBHOTH_ERR_CONSTRUCT(HOTH_CTX_CMD_EXEC, HOTH_HOST_SPACE_LIBHOTH,
                                 LIBHOTH_ERR_INVALID_PARAMETER);
  }
  memset(combined, 0, sizeof(*combined));
  libhoth_error err = libhoth_payload_status(dev, &combined->status);
  if (err != HOTH_SUCCESS) {
    return err;
  }
  return libhoth_payload_update_getstatus(dev, &combined->update_status);
}

static bool payload_read_probe_byte(struct libhoth_device* dev, uint32_t offset,
                                    libhoth_error* err_out) {
  uint8_t byte = 0;
  struct payload_update_packet pkt = {
      .offset = offset,
      .len = 1,
      .type = PAYLOAD_UPDATE_READ,
  };
  libhoth_error err = libhoth_hostcmd_exec(
      dev, HOTH_CMD_BOARD_SPECIFIC_BASE + HOTH_PRV_CMD_HOTH_PAYLOAD_UPDATE, 0,
      &pkt, sizeof(pkt), &byte, sizeof(byte), NULL);
  if (err_out != NULL) {
    *err_out = err;
  }
  return err == HOTH_SUCCESS;
}

static bool is_ec_response_error(libhoth_error err) {
  return LIBHOTH_ERR_GET_SPACE(err) == HOTH_HOST_SPACE_EC ||
         LIBHOTH_ERR_GET_SPACE(err) == HOTH_HOST_SPACE_PIEROT_ERR;
}

libhoth_error libhoth_payload_update_get_size(struct libhoth_device* dev,
                                              uint32_t* size_out) {
  if (size_out == NULL) {
    return LIBHOTH_ERR_CONSTRUCT(HOTH_CTX_CMD_EXEC, HOTH_HOST_SPACE_LIBHOTH,
                                 LIBHOTH_ERR_INVALID_PARAMETER);
  }

  libhoth_error err = HOTH_SUCCESS;
  // Verify offset 0 is readable first so transport errors fail fast.
  if (!payload_read_probe_byte(dev, 0, &err)) {
    return err;
  }

  // Fast exponential probe starting at 1 MiB (falls back to 1 byte if < 1 MiB).
  uint32_t right = 1u << 20;
  uint32_t left = 0;
  if (!payload_read_probe_byte(dev, right, &err)) {
    if (!is_ec_response_error(err)) {
      return err;
    }
    right = 1;
    while (right < (1u << 20)) {
      if (!payload_read_probe_byte(dev, right, &err)) {
        if (!is_ec_response_error(err)) {
          return err;
        }
        break;
      }
      left = right;
      right <<= 1;
    }
  } else {
    left = right;
    while (right <= (UINT32_MAX >> 1)) {
      right <<= 1;
      if (!payload_read_probe_byte(dev, right, &err)) {
        if (!is_ec_response_error(err)) {
          return err;
        }
        break;
      }
      left = right;
    }
    // If the highest power of two (2 GiB) succeeded, search up to UINT32_MAX.
    if (left == right) {
      right = UINT32_MAX;
    }
  }

  // Fast path: most SPI NOR partitions are exact powers of two.
  // If right failed and (right - 1) succeeds, size is exactly right.
  if (right > left && right > 0 &&
      payload_read_probe_byte(dev, right - 1, &err)) {
    *size_out = right;
    return HOTH_SUCCESS;
  } else if (err != HOTH_SUCCESS && !is_ec_response_error(err)) {
    return err;
  }

  // General binary search in (left, right).
  uint32_t lo = left + 1;
  uint32_t hi = right;
  while (lo < hi) {
    uint32_t mid = lo + ((hi - lo) >> 1);
    if (payload_read_probe_byte(dev, mid, &err)) {
      lo = mid + 1;
    } else {
      if (!is_ec_response_error(err)) {
        return err;
      }
      hi = mid;
    }
  }

  if (lo == 0) {
    return LIBHOTH_ERR_CONSTRUCT(HOTH_CTX_CMD_EXEC, HOTH_HOST_SPACE_LIBHOTH,
                                 LIBHOTH_ERR_FAIL);
  }
  *size_out = lo;
  return HOTH_SUCCESS;
}

libhoth_error libhoth_payload_update_read_chunk(struct libhoth_device* dev,
                                                int fd, size_t len,
                                                size_t offset) {
  const size_t max_chunk_size =
      LIBHOTH_MAILBOX_SIZE - sizeof(struct hoth_host_response);
  uint8_t buffer[LIBHOTH_MAILBOX_SIZE];

  struct payload_update_packet pkt;

  pkt.type = PAYLOAD_UPDATE_READ;

  while (len > 0) {
    size_t chunk_size = (len < max_chunk_size) ? len : max_chunk_size;

    pkt.offset = offset;
    pkt.len = chunk_size;

    libhoth_error ret = libhoth_hostcmd_exec(
        dev, HOTH_CMD_BOARD_SPECIFIC_BASE + HOTH_PRV_CMD_HOTH_PAYLOAD_UPDATE, 0,
        &pkt, sizeof(pkt), buffer, chunk_size, NULL);

    if (ret != HOTH_SUCCESS) {
      return ret;
    }

    int write_errno = libhoth_force_write(fd, buffer, chunk_size);
    if (write_errno != 0) {
      fprintf(stderr,
              "Failed to write payload during payload read, err code: %d\n",
              write_errno);
      return LIBHOTH_ERR_CONSTRUCT(HOTH_CTX_CMD_EXEC, HOTH_HOST_SPACE_POSIX,
                                   write_errno);
    }

    len -= chunk_size;
    offset += chunk_size;
  }

  return HOTH_SUCCESS;
}

// Version 0 does not return a response.
static libhoth_error libhoth_payload_update_activate_v0(
    struct libhoth_device* dev,
    struct payload_update_activate_request* request) {
  return libhoth_hostcmd_exec(
      dev, HOTH_CMD_BOARD_SPECIFIC_BASE + HOTH_PRV_CMD_HOTH_PAYLOAD_UPDATE,
      /*version=*/0, request, sizeof(*request), NULL, 0, NULL);
}

// Version 1 returns a response indicating if the PLD needs to be reinitialized.
static libhoth_error libhoth_payload_update_activate_v1(
    struct libhoth_device* dev, struct payload_update_activate_request* request,
    uint8_t* pld_needs_reinitialization) {
  struct payload_update_activate_response_v1 response = {0};
  libhoth_error status = libhoth_hostcmd_exec(
      dev, HOTH_CMD_BOARD_SPECIFIC_BASE + HOTH_PRV_CMD_HOTH_PAYLOAD_UPDATE,
      /*version=*/1, request, sizeof(*request), &response, sizeof(response),
      NULL);
  if (status != HOTH_SUCCESS) {
    return status;
  }
  if (pld_needs_reinitialization != NULL) {
    *pld_needs_reinitialization = response.pld_needs_reinitialization;
  }
  return HOTH_SUCCESS;
}

libhoth_error libhoth_payload_update_activate_ex(
    struct libhoth_device* dev, uint8_t half, bool make_persistent,
    uint8_t* pld_needs_reinitialization) {
  uint8_t version;
  libhoth_error status = get_payload_update_version(dev, &version);
  if (status != HOTH_SUCCESS) {
    return status;
  }

  struct payload_update_activate_request request = {
      .header.type = PAYLOAD_UPDATE_ACTIVATE,
      .header.offset = 0,
      .header.len = sizeof(struct payload_update_activate),
      .activate.half = half,
      .activate.make_persistent = make_persistent ? 1 : 0,
  };

  if (version == 0) {
    fprintf(stderr, "Using payload update version 0\n");
    if (pld_needs_reinitialization != NULL) {
      *pld_needs_reinitialization = 0;
    }
    return libhoth_payload_update_activate_v0(dev, &request);
  }
  fprintf(stderr, "Using payload update version 1\n");
  return libhoth_payload_update_activate_v1(dev, &request,
                                            pld_needs_reinitialization);
}

libhoth_error libhoth_payload_update_activate(
    struct libhoth_device* dev, uint8_t half,
    uint8_t* pld_needs_reinitialization) {
  return libhoth_payload_update_activate_ex(dev, half, /*make_persistent=*/true,
                                            pld_needs_reinitialization);
}

libhoth_error libhoth_payload_update_deactivate(
    struct libhoth_device* dev, uint8_t* pld_needs_reinitialization) {
  struct payload_update_status status = {0};
  libhoth_error err = libhoth_payload_update_getstatus(dev, &status);
  if (err != HOTH_SUCCESS) {
    return err;
  }
  return libhoth_payload_update_activate_ex(dev, status.active_half ? 1 : 0,
                                            /*make_persistent=*/true,
                                            pld_needs_reinitialization);
}

libhoth_error libhoth_payload_update_verify(struct libhoth_device* dev) {
  return send_payload_update_request_with_command(dev, PAYLOAD_UPDATE_VERIFY);
}

libhoth_error libhoth_payload_update_verify_descriptor(
    struct libhoth_device* dev) {
  return send_payload_update_request_with_command(
      dev, PAYLOAD_UPDATE_VERIFY_DESCRIPTOR);
}

libhoth_error libhoth_payload_update_verify_auto(struct libhoth_device* dev,
                                                 bool* used_descriptor_only) {
  libhoth_error err = libhoth_payload_update_verify_descriptor(dev);
  if (err == HOTH_SUCCESS) {
    if (used_descriptor_only != NULL) {
      *used_descriptor_only = true;
    }
    return HOTH_SUCCESS;
  }
  if (LIBHOTH_ERR_GET_SPACE(err) == HOTH_HOST_SPACE_EC &&
      (LIBHOTH_ERR_GET_CODE(err) == HOTH_RES_INVALID_PARAM ||
       LIBHOTH_ERR_GET_CODE(err) == HOTH_RES_INVALID_COMMAND)) {
    if (used_descriptor_only != NULL) {
      *used_descriptor_only = false;
    }
    return libhoth_payload_update_verify(dev);
  }
  return err;
}

libhoth_error libhoth_payload_update_confirm_ex(struct libhoth_device* dev,
                                                uint64_t cookie,
                                                bool ignore_no_pending) {
  payload_update_confirm_response_t confirm_response = {0};

  payload_update_confirm_request_t confirm_request = {0};
  confirm_request.op = PAYLOAD_UPDATE_CONFIRM_OP_CONFIRM;
  confirm_request.cookie = cookie;

  struct payload_update_packet pkt_header = {
      .type = PAYLOAD_UPDATE_CONFIRM,
      .offset = 0,
      .len = sizeof(confirm_request),
  };

  uint8_t send_buf[sizeof(pkt_header) + sizeof(confirm_request)] = {0};
  memcpy(&send_buf[0], &pkt_header, sizeof(pkt_header));
  memcpy(&send_buf[sizeof(pkt_header)], &confirm_request,
         sizeof(confirm_request));

  libhoth_error err = libhoth_hostcmd_exec(
      dev, HOTH_CMD_BOARD_SPECIFIC_BASE + HOTH_PRV_CMD_HOTH_PAYLOAD_UPDATE, 0,
      send_buf, sizeof(send_buf), &confirm_response, sizeof(confirm_response),
      NULL);
  if (ignore_no_pending && LIBHOTH_ERR_GET_SPACE(err) == HOTH_HOST_SPACE_EC &&
      LIBHOTH_ERR_GET_CODE(err) ==
          HOTH_RES_PAYLOAD_UPDATE_CONFIRM_NO_PENDING_PAYLOAD) {
    return HOTH_SUCCESS;
  }
  return err;
}

libhoth_error libhoth_payload_update_confirm(struct libhoth_device* dev) {
  return libhoth_payload_update_confirm_ex(dev, /*cookie=*/0,
                                           /*ignore_no_pending=*/false);
}

static uint64_t monotonic_ms(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
    return 0;
  }
  return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static libhoth_error plan_static_ranges_guarded(
    struct libhoth_device* dev, int fd, size_t image_size,
    struct libhoth_payload_range* ranges_out, size_t max_ranges,
    size_t* num_ranges_out, struct libhoth_payload_stage_stats* stats,
    bool* fallback_to_full) {
  *fallback_to_full = false;
  *num_ranges_out = 0;

  struct payload_info_all info_all;
  memset(&info_all, 0, sizeof(info_all));
  if (!libhoth_payload_info_all_fd(fd, image_size, &info_all) ||
      !libhoth_payload_validate_layout(&info_all, image_size)) {
    *fallback_to_full = true;
    return HOTH_SUCCESS;
  }

  uint32_t part_size = 0;
  libhoth_error err = libhoth_payload_update_get_size(dev, &part_size);
  if (err != HOTH_SUCCESS) {
    return err;
  }
  stats->partition_size = part_size;
  if (part_size != image_size) {
    *fallback_to_full = true;
    return HOTH_SUCCESS;
  }

  size_t num_ranges = 0;
  if (!libhoth_payload_get_static_ranges_fd(
          fd, image_size, &info_all, ranges_out, max_ranges, &num_ranges)) {
    *fallback_to_full = true;
    return HOTH_SUCCESS;
  }

  // Hardware descriptor uniqueness guard: ensure no stale CR51 descriptor on
  // the staging side sits outside the planned erase ranges (which would cause
  // RoT validation to fail with MULTIPLE_DESCRIPTORS_FOUND).
  struct payload_status ps;
  memset(&ps, 0, sizeof(ps));
  err = libhoth_payload_status(dev, &ps);
  if (err != HOTH_SUCCESS) {
    return err;
  }
  uint8_t staged = ps.resp_hdr.active_half ? 0 : 1;
  if (staged >= ps.resp_hdr.region_count) {
    *fallback_to_full = true;
    return HOTH_SUCCESS;
  }

  if (ps.region_state[staged].validation_state == PAYLOAD_IMAGE_UNVERIFIED) {
    // Trigger descriptor scan once; ignore EC validation error (e.g. blank
    // flash) and re-read status to learn whether a stale descriptor exists.
    libhoth_error v_err = libhoth_payload_update_verify_descriptor(dev);
    if (v_err != HOTH_SUCCESS && !is_ec_response_error(v_err)) {
      return v_err;
    }
    err = libhoth_payload_status(dev, &ps);
    if (err != HOTH_SUCCESS) {
      return err;
    }
    staged = ps.resp_hdr.active_half ? 0 : 1;
    if (staged >= ps.resp_hdr.region_count) {
      *fallback_to_full = true;
      return HOTH_SUCCESS;
    }
  }

  const struct payload_region_state* rs = &ps.region_state[staged];
  if (rs->validation_state == PAYLOAD_IMAGE_UNVERIFIED) {
    *fallback_to_full = true;
    return HOTH_SUCCESS;
  }
  if (rs->validation_state == PAYLOAD_IMAGE_INVALID &&
      rs->failure_reason ==
          PAYLOAD_VALIDATION_ERROR_MULTIPLE_DESCRIPTORS_FOUND) {
    *fallback_to_full = true;
    return HOTH_SUCCESS;
  }

  bool has_existing_descriptor =
      (rs->validation_state != PAYLOAD_IMAGE_INVALID) ||
      (rs->failure_reason != PAYLOAD_VALIDATION_ERROR_RUNTIME_FAILURE &&
       rs->failure_reason != PAYLOAD_VALIDATION_ERROR_UNSUPPORTED_DESCRIPTOR &&
       rs->failure_reason != PAYLOAD_VALIDATION_ERROR_INVALID_DESCRIPTOR);
  if (has_existing_descriptor &&
      !libhoth_payload_offset_in_ranges(rs->descriptor_offset, ranges_out,
                                        num_ranges)) {
    *fallback_to_full = true;
    return HOTH_SUCCESS;
  }

  *num_ranges_out = num_ranges;
  return HOTH_SUCCESS;
}

static libhoth_error erase_range_counted(
    struct libhoth_device* dev, uint32_t offset, uint32_t len,
    uint32_t max_chunk_size, struct libhoth_payload_stage_stats* stats) {
  uint32_t erased = 0;
  uint64_t t0 = monotonic_ms();
  while (erased < len) {
    const uint32_t cur = offset + erased;
    const uint32_t rem = len - erased;
    uint32_t chunk;
    if ((cur % kBlockErase) == 0 && rem >= kBlockErase &&
        max_chunk_size >= kBlockErase) {
      chunk = rem < max_chunk_size ? rem : max_chunk_size;
      chunk = (chunk / (uint32_t)kBlockErase) * (uint32_t)kBlockErase;
      stats->erase_blocks_64k += chunk / (uint32_t)kBlockErase;
    } else {
      uint32_t to_block = (uint32_t)kBlockErase - (cur % (uint32_t)kBlockErase);
      chunk = rem < to_block ? rem : to_block;
      if (chunk > max_chunk_size) {
        chunk = max_chunk_size;
      }
      stats->erase_sectors_4k += chunk / (uint32_t)kSectorErase;
    }
    libhoth_error ret = payload_update_erase_chunk(dev, cur, chunk);
    if (ret != HOTH_SUCCESS) {
      stats->erase_ms += monotonic_ms() - t0;
      return ret;
    }
    stats->erase_rpcs++;
    stats->erased_bytes += chunk;
    erased += chunk;
  }
  stats->erase_ms += monotonic_ms() - t0;
  return HOTH_SUCCESS;
}

libhoth_error libhoth_payload_update_erase_static_fd(
    struct libhoth_device* dev, int fd, size_t image_size,
    uint32_t max_erase_chunk, struct libhoth_payload_stage_stats* stats_out) {
  struct libhoth_payload_stage_stats local_stats;
  struct libhoth_payload_stage_stats* stats =
      stats_out != NULL ? stats_out : &local_stats;
  memset(stats, 0, sizeof(*stats));
  stats->image_size = image_size;

  if (fd < 0 || image_size == 0 || image_size > UINT32_MAX ||
      (image_size % kSectorErase) != 0) {
    return LIBHOTH_ERR_CONSTRUCT(HOTH_CTX_CMD_EXEC, HOTH_HOST_SPACE_LIBHOTH,
                                 LIBHOTH_ERR_IMAGE_NOT_SECTOR_ALIGNED);
  }
  if (max_erase_chunk == 0) {
    max_erase_chunk = LIBHOTH_PAYLOAD_ERASE_CHUNK_DEFAULT;
  }

  uint64_t t_total = monotonic_ms();
  uint64_t t_plan = t_total;
  struct libhoth_payload_range ranges[PAYLOAD_INFO_ALL_MAX_REGIONS];
  size_t num_ranges = 0;
  bool fallback_full = false;
  libhoth_error err = plan_static_ranges_guarded(
      dev, fd, image_size, ranges, PAYLOAD_INFO_ALL_MAX_REGIONS, &num_ranges,
      stats, &fallback_full);
  stats->plan_ms = monotonic_ms() - t_plan;
  if (err != HOTH_SUCCESS) {
    stats->total_ms = monotonic_ms() - t_total;
    return err;
  }

  if (fallback_full) {
    stats->used_full_erase_fallback = 1;
    ranges[0].offset = 0;
    ranges[0].len = (uint32_t)image_size;
    num_ranges = 1;
  }

  for (size_t i = 0; i < num_ranges; ++i) {
    err = erase_range_counted(dev, ranges[i].offset, ranges[i].len,
                              max_erase_chunk, stats);
    if (err != HOTH_SUCCESS) {
      stats->total_ms = monotonic_ms() - t_total;
      return err;
    }
  }
  stats->total_ms = monotonic_ms() - t_total;
  return HOTH_SUCCESS;
}

static bool pread_full(int fd, uint8_t* buf, size_t len, uint32_t offset) {
  size_t done = 0;
  while (done < len) {
    ssize_t n = pread(fd, buf + done, len - done, (off_t)(offset + done));
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      return false;
    }
    if (n == 0) {
      errno = EIO;
      return false;
    }
    done += (size_t)n;
  }
  return true;
}

static libhoth_error write_buffer_spans(
    struct libhoth_device* dev, uint32_t base_offset, const uint8_t* data,
    size_t len, uint32_t max_chunk_size, uint32_t write_align,
    struct libhoth_payload_stage_stats* stats) {
  uint8_t
      packet_buf[sizeof(struct payload_update_packet) + LIBHOTH_MAILBOX_SIZE];
  uint64_t t0 = monotonic_ms();
  size_t pos = 0;

  while (pos < len) {
    size_t skip_start = pos;
    while (pos < len && data[pos] == 0xFF) {
      pos++;
    }
    stats->skipped_ff_bytes += (pos - skip_start);
    if (pos >= len) {
      break;
    }

    size_t chunk_len = len - pos;
    if (chunk_len > max_chunk_size) {
      chunk_len = max_chunk_size;
    }

    // Align chunk end down to write_align boundary when continuing a dense run
    // so subsequent packets start aligned to the RoT's 64-byte SPI write
    // buffer without splitting a write across packet boundaries.
    if (write_align > 1 && pos + chunk_len < len) {
      uint32_t abs_end = base_offset + (uint32_t)(pos + chunk_len);
      uint32_t rem_align = abs_end % write_align;
      if (rem_align != 0 && chunk_len > rem_align) {
        chunk_len -= rem_align;
      }
    }

    size_t trimmed_len = chunk_len;
    while (trimmed_len > 0 && data[pos + trimmed_len - 1] == 0xFF) {
      trimmed_len--;
    }
    stats->skipped_ff_bytes += (chunk_len - trimmed_len);

    if (trimmed_len > 0) {
      struct payload_update_packet req = {
          .offset = base_offset + (uint32_t)pos,
          .len = (uint32_t)trimmed_len,
          .type = PAYLOAD_UPDATE_CONTINUE,
      };
      memcpy(packet_buf, &req, sizeof(req));
      memcpy(packet_buf + sizeof(req), data + pos, trimmed_len);
      libhoth_error ret = libhoth_hostcmd_exec(
          dev, HOTH_CMD_BOARD_SPECIFIC_BASE + HOTH_PRV_CMD_HOTH_PAYLOAD_UPDATE,
          0, packet_buf, sizeof(req) + trimmed_len, NULL, 0, NULL);
      if (ret != HOTH_SUCCESS) {
        stats->write_ms += monotonic_ms() - t0;
        return ret;
      }
      stats->write_rpcs++;
      stats->written_bytes += trimmed_len;
    }
    pos += chunk_len;
  }

  stats->write_ms += monotonic_ms() - t0;
  return HOTH_SUCCESS;
}

libhoth_error libhoth_payload_update_stage_fd(
    struct libhoth_device* dev, int fd, size_t image_size,
    const struct libhoth_payload_stage_options* options,
    struct libhoth_payload_stage_stats* stats_out) {
  struct libhoth_payload_stage_stats local_stats;
  struct libhoth_payload_stage_stats* stats =
      stats_out != NULL ? stats_out : &local_stats;
  memset(stats, 0, sizeof(*stats));
  stats->image_size = image_size;

  if (fd < 0 || image_size == 0 || image_size > UINT32_MAX) {
    return LIBHOTH_ERR_CONSTRUCT(HOTH_CTX_CMD_EXEC, HOTH_HOST_SPACE_LIBHOTH,
                                 LIBHOTH_ERR_INVALID_PARAMETER);
  }

  struct libhoth_payload_stage_options opts;
  if (options != NULL) {
    opts = *options;
  } else {
    memset(&opts, 0, sizeof(opts));
    opts.erase_mode = LIBHOTH_PAYLOAD_ERASE_STATIC;
    opts.write_mode = LIBHOTH_PAYLOAD_WRITE_BLIND;
    opts.verify_mode = LIBHOTH_PAYLOAD_VERIFY_AUTO;
  }

  const uint32_t max_payload_chunk =
      (uint32_t)(LIBHOTH_MAILBOX_SIZE - sizeof(struct hoth_host_request) -
                 sizeof(struct payload_update_packet));
  uint32_t erase_chunk = opts.erase_chunk_size
                             ? opts.erase_chunk_size
                             : LIBHOTH_PAYLOAD_ERASE_CHUNK_DEFAULT;
  uint32_t write_chunk = opts.write_chunk_size
                             ? opts.write_chunk_size
                             : LIBHOTH_PAYLOAD_WRITE_CHUNK_DEFAULT;
  if (write_chunk > max_payload_chunk) {
    write_chunk = max_payload_chunk;
  }
  uint32_t write_align =
      opts.write_align ? opts.write_align : LIBHOTH_PAYLOAD_WRITE_ALIGN_DEFAULT;

  if (!opts.binary_file && (image_size % kSectorErase) != 0) {
    return LIBHOTH_ERR_CONSTRUCT(HOTH_CTX_CMD_EXEC, HOTH_HOST_SPACE_LIBHOTH,
                                 LIBHOTH_ERR_IMAGE_NOT_SECTOR_ALIGNED);
  }

  uint64_t t_total = monotonic_ms();
  uint64_t t_plan = t_total;

  // Determine target ranges to erase/write.
  struct libhoth_payload_range ranges[PAYLOAD_INFO_ALL_MAX_REGIONS];
  size_t num_ranges = 0;

  if (opts.erase_mode == LIBHOTH_PAYLOAD_ERASE_STATIC && !opts.binary_file) {
    bool fallback_full = false;
    libhoth_error err = plan_static_ranges_guarded(
        dev, fd, image_size, ranges, PAYLOAD_INFO_ALL_MAX_REGIONS, &num_ranges,
        stats, &fallback_full);
    if (err != HOTH_SUCCESS) {
      stats->plan_ms = monotonic_ms() - t_plan;
      stats->total_ms = monotonic_ms() - t_total;
      return err;
    }
    if (fallback_full) {
      stats->used_full_erase_fallback = 1;
      ranges[0].offset = 0;
      ranges[0].len = (uint32_t)image_size;
      num_ranges = 1;
    }
  } else {
    if (!opts.binary_file) {
      struct payload_info_all info_all;
      if (!libhoth_payload_info_all_fd(fd, image_size, &info_all)) {
        fprintf(stderr, "Not a valid Titan image.\n");
        stats->plan_ms = monotonic_ms() - t_plan;
        stats->total_ms = monotonic_ms() - t_total;
        return LIBHOTH_ERR_CONSTRUCT(HOTH_CTX_CMD_EXEC, HOTH_HOST_SPACE_LIBHOTH,
                                     LIBHOTH_ERR_BAD_IMAGE);
      }
    }
    ranges[0].offset = 0;
    ranges[0].len = (uint32_t)image_size;
    num_ranges = 1;
  }
  stats->plan_ms = monotonic_ms() - t_plan;

  if (opts.erase_mode != LIBHOTH_PAYLOAD_ERASE_SKIP) {
    for (size_t i = 0; i < num_ranges; ++i) {
      uint32_t erase_len = ranges[i].len;
      if (opts.binary_file && (erase_len % kSectorErase) != 0) {
        uint32_t pad =
            (uint32_t)kSectorErase - (erase_len % (uint32_t)kSectorErase);
        if (erase_len > UINT32_MAX - pad) {
          stats->total_ms = monotonic_ms() - t_total;
          return LIBHOTH_ERR_CONSTRUCT(HOTH_CTX_CMD_EXEC,
                                       HOTH_HOST_SPACE_LIBHOTH,
                                       LIBHOTH_ERR_INVALID_PARAMETER);
        }
        erase_len += pad;
      }
      libhoth_error err = erase_range_counted(dev, ranges[i].offset, erase_len,
                                              erase_chunk, stats);
      if (err != HOTH_SUCCESS) {
        stats->total_ms = monotonic_ms() - t_total;
        return err;
      }
    }
  }

  bool wrote_via_fast_path = false;
  if (opts.write_mode == LIBHOTH_PAYLOAD_WRITE_SEND_PAYLOAD ||
      opts.write_mode == LIBHOTH_PAYLOAD_WRITE_AUTO) {
    if (dev->send_payload_fd != NULL) {
      uint64_t tw0 = monotonic_ms();
      libhoth_error sp_err =
          dev->send_payload_fd(dev, fd, image_size, /*timeout_sec=*/900);
      if (sp_err == HOTH_SUCCESS) {
        stats->write_ms += monotonic_ms() - tw0;
        stats->used_send_payload_fast_path = 1;
        stats->write_rpcs = 1;
        wrote_via_fast_path = true;
      } else if (opts.write_mode == LIBHOTH_PAYLOAD_WRITE_SEND_PAYLOAD) {
        stats->total_ms = monotonic_ms() - t_total;
        return sp_err;
      } else {
        // Only fall back to chunked writes if SendPayload could not start
        // (no flash writes occurred); abort if it errored mid-transfer.
        const libhoth_error err_notsup = LIBHOTH_ERR_CONSTRUCT(
            HOTH_CTX_CMD_EXEC, HOTH_HOST_SPACE_POSIX, ENOTSUP);
        const libhoth_error err_acces = LIBHOTH_ERR_CONSTRUCT(
            HOTH_CTX_CMD_EXEC, HOTH_HOST_SPACE_POSIX, EACCES);
        if (sp_err != err_notsup && sp_err != err_acces) {
          stats->total_ms = monotonic_ms() - t_total;
          return sp_err;
        }
        fprintf(stderr,
                "Transport send_payload_fd unavailable; falling back to "
                "chunked PAYLOAD_UPDATE_CONTINUE.\n");
      }
    } else if (opts.write_mode == LIBHOTH_PAYLOAD_WRITE_SEND_PAYLOAD) {
      stats->total_ms = monotonic_ms() - t_total;
      return LIBHOTH_ERR_CONSTRUCT(HOTH_CTX_CMD_EXEC, HOTH_HOST_SPACE_POSIX,
                                   ENOTSUP);
    }
  }

  if (!wrote_via_fast_path) {
    uint8_t buf[65536];
    for (size_t i = 0; i < num_ranges; ++i) {
      uint32_t done = 0;
      while (done < ranges[i].len) {
        uint32_t chunk = ranges[i].len - done;
        if (chunk > sizeof(buf)) {
          chunk = sizeof(buf);
        }
        if (!pread_full(fd, buf, chunk, ranges[i].offset + done)) {
          stats->total_ms = monotonic_ms() - t_total;
          return LIBHOTH_ERR_CONSTRUCT(HOTH_CTX_CMD_EXEC, HOTH_HOST_SPACE_POSIX,
                                       errno ? errno : EIO);
        }
        libhoth_error err =
            write_buffer_spans(dev, ranges[i].offset + done, buf, chunk,
                               write_chunk, write_align, stats);
        if (err != HOTH_SUCCESS) {
          stats->total_ms = monotonic_ms() - t_total;
          return err;
        }
        done += chunk;
      }
    }
  }

  if (!opts.binary_file && opts.verify_mode != LIBHOTH_PAYLOAD_VERIFY_NONE) {
    uint64_t tv0 = monotonic_ms();
    libhoth_error v_err = HOTH_SUCCESS;
    if (opts.verify_mode == LIBHOTH_PAYLOAD_VERIFY_DESCRIPTOR) {
      v_err = libhoth_payload_update_verify_descriptor(dev);
    } else if (opts.verify_mode == LIBHOTH_PAYLOAD_VERIFY_FULL) {
      v_err = libhoth_payload_update_verify(dev);
    } else {
      v_err = libhoth_payload_update_verify_auto(dev, NULL);
    }
    stats->verify_ms = monotonic_ms() - tv0;
    if (v_err != HOTH_SUCCESS) {
      stats->total_ms = monotonic_ms() - t_total;
      return v_err;
    }
  }

  stats->total_ms = monotonic_ms() - t_total;
  return HOTH_SUCCESS;
}

libhoth_error libhoth_payload_update_confirm_enable(struct libhoth_device* dev,
                                                    bool enable,
                                                    uint32_t timeout_seconds) {
  payload_update_confirm_response_t confirm_response = {0};

  // Initially fill timeout with the set timeout, if enabled
  // Later we will adjust timeout to default if not explicitly defined here
  payload_update_confirm_request_t confirm_request = {0};
  confirm_request.op = enable ? PAYLOAD_UPDATE_CONFIRM_OP_ENABLE_WITH_TIMEOUT
                              : PAYLOAD_UPDATE_CONFIRM_OP_DISABLE;

  confirm_request.timeout = timeout_seconds;

  struct payload_update_packet pkt_header = {
      .type = PAYLOAD_UPDATE_CONFIRM,
      .offset = 0,
      .len = sizeof(confirm_request),
  };

  // timout_seconds of 0 is treated as a special value to use the default
  // timeout value defined in the firmware.
  if (timeout_seconds == 0 && enable == true) {
    confirm_request.op = PAYLOAD_UPDATE_CONFIRM_OP_ENABLE;
  }

  uint8_t send_buf[sizeof(pkt_header) + sizeof(confirm_request)] = {0};
  memcpy(&send_buf[0], &pkt_header, sizeof(pkt_header));
  memcpy(&send_buf[sizeof(pkt_header)], &confirm_request,
         sizeof(confirm_request));

  return libhoth_hostcmd_exec(
      dev, HOTH_CMD_BOARD_SPECIFIC_BASE + HOTH_PRV_CMD_HOTH_PAYLOAD_UPDATE, 0,
      send_buf, sizeof(send_buf), &confirm_response, sizeof(confirm_response),
      NULL);
}

libhoth_error libhoth_payload_update_confirm_get_staged_timeout(
    struct libhoth_device* dev, payload_update_confirm_response_t* response) {
  payload_update_confirm_request_t confirm_request = {0};
  confirm_request.op = PAYLOAD_UPDATE_CONFIRM_OP_GET_STAGED_TIMEOUT_VALUES;

  struct payload_update_packet pkt_header = {
      .type = PAYLOAD_UPDATE_CONFIRM,
      .offset = 0,
      .len = sizeof(confirm_request),
  };

  uint8_t send_buf[sizeof(pkt_header) + sizeof(confirm_request)] = {0};
  memcpy(&send_buf[0], &pkt_header, sizeof(pkt_header));
  memcpy(&send_buf[sizeof(pkt_header)], &confirm_request,
         sizeof(confirm_request));

  return libhoth_hostcmd_exec(
      dev, HOTH_CMD_BOARD_SPECIFIC_BASE + HOTH_PRV_CMD_HOTH_PAYLOAD_UPDATE, 0,
      send_buf, sizeof(send_buf), response, sizeof(*response), NULL);
}
