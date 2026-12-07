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

#include "tools/htool/htool_payload_update.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "protocol/payload_update.h"
#include "protocol/status.h"
#include "tools/common/htool_cmd.h"
#include "tools/htool/htool.h"

int htool_payload_update(const struct htool_invocation* inv) {
  struct libhoth_device* dev = htool_libhoth_device();
  if (!dev) {
    return -1;
  }

  const char* image_file;
  if (htool_get_param_string(inv, "source-file", &image_file)) {
    return -1;
  }

  bool skip_erase;
  if (htool_get_param_bool(inv, "skip_erase", &skip_erase)) {
    return -1;
  }

  bool binary_file = false;
  if (htool_get_param_bool(inv, "binary", &binary_file)) {
    return -1;
  }

  int fd = open(image_file, O_RDONLY, 0);
  if (fd == -1) {
    fprintf(stderr, "Error opening file %s: %s\n", image_file, strerror(errno));
    return -1;
  }

  int retval = -1;

  struct stat statbuf;
  if (fstat(fd, &statbuf)) {
    fprintf(stderr, "fstat error: %s\n", strerror(errno));
    goto cleanup;
  }
  if (statbuf.st_size > SIZE_MAX) {
    fprintf(stderr, "file too large\n");
    goto cleanup;
  }

  uint8_t* image = mmap(NULL, statbuf.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
  if (image == MAP_FAILED) {
    fprintf(stderr, "mmap error: %s\n", strerror(errno));
    goto cleanup;
  }

  libhoth_error payload_update_status = libhoth_payload_update(
      dev, image, statbuf.st_size, skip_erase, binary_file);
  if (payload_update_status != HOTH_SUCCESS) {
    htool_report_error("payload_update", payload_update_status);
    retval = -1;
  } else {
    fprintf(stderr, "Payload update finished\n");
    retval = 0;
  }

  int ret = munmap(image, statbuf.st_size);
  if (ret != 0) {
    fprintf(stderr, "munmap error: %d\n", ret);
  }

cleanup:
  ret = close(fd);
  if (ret != 0) {
    fprintf(stderr, "close error: %d\n", ret);
  }
  return retval;
}

int htool_payload_read(const struct htool_invocation* inv) {
  struct libhoth_device* dev = htool_libhoth_device();
  if (!dev) {
    return -1;
  }

  const char* dest_file;

  uint32_t start;
  uint32_t length;

  if (htool_get_param_string(inv, "dest-file", &dest_file) ||
      htool_get_param_u32(inv, "start", &start) ||
      htool_get_param_u32(inv, "length", &length)) {
    return -1;
  }

  if (strlen(dest_file) == 0) {
    fprintf(stderr, "dest-file cannot be empty\n");
    return -1;
  }

  if (length == 0) {
    fprintf(stderr, "Must set --length (-n) to something non-zero\n");
    return -1;
  }

  int fd = open(dest_file, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (fd == -1) {
    fprintf(stderr, "Error opening file %s: %s\n", dest_file, strerror(errno));
    return -1;
  }

  libhoth_error err = libhoth_payload_update_read_chunk(dev, fd, length, start);

  close(fd);
  if (err != HOTH_SUCCESS) {
    htool_report_error("payload_update read", err);
    return -1;
  }
  return 0;
}

const char* payload_update_getstatus_valid_string(uint8_t v) {
  switch (v) {
    case 0:
      return "Invalid";
    case 1:
      return "Unverified";
    case 2:
      return "Valid";
    case 3:
      return "Descriptor Valid";
    default:
      return "(unknown)";
  }
}

const char* payload_update_getstatus_half_string(uint8_t h) {
  switch (h) {
    case 0:
      return "A";
    case 1:
      return "B";
    default:
      return "(unknown)";
  }
}

int htool_payload_update_getstatus(const struct htool_invocation* inv) {
  (void)inv;
  struct libhoth_device* dev = htool_libhoth_device();
  if (!dev) {
    return -1;
  }

  struct payload_update_status pus;
  libhoth_error err = libhoth_payload_update_getstatus(dev, &pus);

  if (err != HOTH_SUCCESS) {
    htool_report_error("payload_update getstatus", err);
    return -1;
  }

  printf("a_valid        : %s (%u)\n",
         payload_update_getstatus_valid_string(pus.a_valid), pus.a_valid);
  printf("b_valid        : %s (%u)\n",
         payload_update_getstatus_valid_string(pus.b_valid), pus.b_valid);
  printf("active_half    : %s (%u)\n",
         payload_update_getstatus_half_string(pus.active_half),
         pus.active_half);
  printf("next_half      : %s (%u)\n",
         payload_update_getstatus_half_string(pus.next_half), pus.next_half);
  printf("persistent_half: %s (%u)\n",
         payload_update_getstatus_half_string(pus.persistent_half),
         pus.persistent_half);

  return 0;
}

static void print_stage_stats(const struct libhoth_payload_stage_stats* s) {
  fprintf(stderr,
          "image_size=%" PRIu64 " partition_size=%" PRIu64
          " erased_bytes=%" PRIu64 " written_bytes=%" PRIu64
          " skipped_ff_bytes=%" PRIu64 " erase_rpcs=%" PRIu32
          " write_rpcs=%" PRIu32 " erase_blocks_64k=%" PRIu32
          " erase_sectors_4k=%" PRIu32 " used_full_erase_fallback=%" PRIu32
          " used_send_payload_fast_path=%" PRIu32 " plan_ms=%" PRIu64
          " erase_ms=%" PRIu64 " write_ms=%" PRIu64 " verify_ms=%" PRIu64
          " total_ms=%" PRIu64 "\n",
          s->image_size, s->partition_size, s->erased_bytes, s->written_bytes,
          s->skipped_ff_bytes, s->erase_rpcs, s->write_rpcs,
          s->erase_blocks_64k, s->erase_sectors_4k, s->used_full_erase_fallback,
          s->used_send_payload_fast_path, s->plan_ms, s->erase_ms, s->write_ms,
          s->verify_ms, s->total_ms);
}

int htool_payload_stage(const struct htool_invocation* inv) {
  struct libhoth_device* dev = htool_libhoth_device();
  if (!dev) {
    return -1;
  }

  const char* image_file = NULL;
  const char* erase_mode_str = NULL;
  const char* write_mode_str = NULL;
  const char* verify_mode_str = NULL;
  uint32_t erase_chunk_size = 0;
  uint32_t write_chunk_size = 0;
  uint32_t write_align = 0;
  bool binary_file = false;
  bool show_stats = false;

  if (htool_get_param_string(inv, "source-file", &image_file) ||
      htool_get_param_string(inv, "erase_mode", &erase_mode_str) ||
      htool_get_param_string(inv, "write_mode", &write_mode_str) ||
      htool_get_param_string(inv, "verify", &verify_mode_str) ||
      htool_get_param_u32(inv, "erase_chunk_size", &erase_chunk_size) ||
      htool_get_param_u32(inv, "write_chunk_size", &write_chunk_size) ||
      htool_get_param_u32(inv, "write_align", &write_align) ||
      htool_get_param_bool(inv, "binary", &binary_file) ||
      htool_get_param_bool(inv, "stats", &show_stats)) {
    return -1;
  }

  struct libhoth_payload_stage_options opts;
  memset(&opts, 0, sizeof(opts));
  if (strcasecmp(erase_mode_str, "static") == 0) {
    opts.erase_mode = LIBHOTH_PAYLOAD_ERASE_STATIC;
  } else if (strcasecmp(erase_mode_str, "full") == 0) {
    opts.erase_mode = LIBHOTH_PAYLOAD_ERASE_FULL;
  } else if (strcasecmp(erase_mode_str, "skip") == 0) {
    opts.erase_mode = LIBHOTH_PAYLOAD_ERASE_SKIP;
  } else {
    fprintf(stderr, "Invalid --erase_mode: %s (expected static, full, skip)\n",
            erase_mode_str);
    return -1;
  }

  if (strcasecmp(write_mode_str, "auto") == 0) {
    opts.write_mode = LIBHOTH_PAYLOAD_WRITE_AUTO;
  } else if (strcasecmp(write_mode_str, "send-payload") == 0) {
    opts.write_mode = LIBHOTH_PAYLOAD_WRITE_SEND_PAYLOAD;
  } else if (strcasecmp(write_mode_str, "blind") == 0) {
    opts.write_mode = LIBHOTH_PAYLOAD_WRITE_BLIND;
  } else {
    fprintf(stderr,
            "Invalid --write_mode: %s (expected auto, send-payload, blind)\n",
            write_mode_str);
    return -1;
  }

  if (strcasecmp(verify_mode_str, "auto") == 0) {
    opts.verify_mode = LIBHOTH_PAYLOAD_VERIFY_AUTO;
  } else if (strcasecmp(verify_mode_str, "descriptor") == 0) {
    opts.verify_mode = LIBHOTH_PAYLOAD_VERIFY_DESCRIPTOR;
  } else if (strcasecmp(verify_mode_str, "full") == 0) {
    opts.verify_mode = LIBHOTH_PAYLOAD_VERIFY_FULL;
  } else if (strcasecmp(verify_mode_str, "none") == 0) {
    opts.verify_mode = LIBHOTH_PAYLOAD_VERIFY_NONE;
  } else {
    fprintf(stderr,
            "Invalid --verify: %s (expected auto, descriptor, full, none)\n",
            verify_mode_str);
    return -1;
  }

  opts.erase_chunk_size = erase_chunk_size;
  opts.write_chunk_size = write_chunk_size;
  opts.write_align = write_align;
  opts.binary_file = binary_file;

  int fd = open(image_file, O_RDONLY, 0);
  if (fd == -1) {
    fprintf(stderr, "Error opening file %s: %s\n", image_file, strerror(errno));
    return -1;
  }

  struct stat statbuf;
  if (fstat(fd, &statbuf) != 0) {
    fprintf(stderr, "fstat error: %s\n", strerror(errno));
    close(fd);
    return -1;
  }
  if (statbuf.st_size <= 0 || (uint64_t)statbuf.st_size > UINT32_MAX) {
    fprintf(stderr, "Invalid image size: %lld\n", (long long)statbuf.st_size);
    close(fd);
    return -1;
  }

  struct libhoth_payload_stage_stats stats;
  memset(&stats, 0, sizeof(stats));
  libhoth_error err = libhoth_payload_update_stage_fd(
      dev, fd, (size_t)statbuf.st_size, &opts, &stats);
  close(fd);

  if (show_stats) {
    print_stage_stats(&stats);
  }
  if (err != HOTH_SUCCESS) {
    htool_report_error("payload stage", err);
    return -1;
  }
  return 0;
}

int htool_payload_erase(const struct htool_invocation* inv) {
  struct libhoth_device* dev = htool_libhoth_device();
  if (!dev) {
    return -1;
  }

  uint32_t start = 0;
  uint32_t length = 0;
  uint32_t chunk_size = 0;
  bool full = false;
  bool static_only = false;
  bool show_stats = false;
  const char* image_file = "";
  if (htool_get_param_u32(inv, "start", &start) ||
      htool_get_param_u32(inv, "length", &length) ||
      htool_get_param_u32(inv, "chunk_size", &chunk_size) ||
      htool_get_param_bool(inv, "full", &full) ||
      htool_get_param_bool(inv, "static", &static_only) ||
      htool_get_param_bool(inv, "stats", &show_stats) ||
      htool_get_param_string(inv, "image", &image_file)) {
    return -1;
  }

  if (static_only || strlen(image_file) > 0) {
    if (strlen(image_file) == 0) {
      fprintf(stderr, "--static requires --image=<source-file>\n");
      return -1;
    }
    int fd = open(image_file, O_RDONLY, 0);
    if (fd == -1) {
      fprintf(stderr, "Error opening file %s: %s\n", image_file,
              strerror(errno));
      return -1;
    }
    struct stat statbuf;
    if (fstat(fd, &statbuf) != 0 || statbuf.st_size <= 0 ||
        (uint64_t)statbuf.st_size > UINT32_MAX) {
      fprintf(stderr, "Invalid image file %s\n", image_file);
      close(fd);
      return -1;
    }
    struct libhoth_payload_stage_stats stats;
    memset(&stats, 0, sizeof(stats));
    libhoth_error err = libhoth_payload_update_erase_static_fd(
        dev, fd, (size_t)statbuf.st_size, chunk_size, &stats);
    close(fd);
    if (show_stats) {
      print_stage_stats(&stats);
    }
    if (err != HOTH_SUCCESS) {
      htool_report_error("payload_update erase --static", err);
      return -1;
    }
    return 0;
  }

  if (full) {
    uint32_t part_size = 0;
    libhoth_error err = libhoth_payload_update_get_size(dev, &part_size);
    if (err != HOTH_SUCCESS) {
      htool_report_error("payload_update get_size", err);
      return -1;
    }
    start = 0;
    length = part_size;
  }

  if (length == 0) {
    fprintf(stderr,
            "Must specify --start and --length, --full, or --static --image\n");
    return -1;
  }

  libhoth_error err;
  if (chunk_size > 0) {
    err = libhoth_payload_update_erase_chunked(dev, start, length, chunk_size);
  } else if (full) {
    err = libhoth_payload_update_erase_chunked(
        dev, start, length, LIBHOTH_PAYLOAD_ERASE_CHUNK_DEFAULT);
  } else {
    err = libhoth_payload_update_erase(dev, start, length);
  }
  if (err != HOTH_SUCCESS) {
    htool_report_error("payload_update erase", err);
    return -1;
  }
  return 0;
}

int htool_payload_activate(const struct htool_invocation* inv) {
  struct libhoth_device* dev = htool_libhoth_device();
  if (!dev) {
    return -1;
  }

  const char* side_str;
  bool persistent = true;
  if (htool_get_param_string(inv, "side", &side_str) ||
      htool_get_param_bool(inv, "persistent", &persistent)) {
    return -1;
  }

  uint8_t half;
  if (strcasecmp(side_str, "A") == 0) {
    half = 0;
  } else if (strcasecmp(side_str, "B") == 0) {
    half = 1;
  } else if (strcasecmp(side_str, "staging") == 0 ||
             strcasecmp(side_str, "active") == 0) {
    struct payload_update_status status = {0};
    libhoth_error st_err = libhoth_payload_update_getstatus(dev, &status);
    if (st_err != HOTH_SUCCESS) {
      htool_report_error("payload_update getstatus", st_err);
      return -1;
    }
    if (strcasecmp(side_str, "active") == 0) {
      half = status.active_half ? 1 : 0;
    } else {
      half = status.active_half ? 0 : 1;
    }
  } else {
    fprintf(stderr, "Unknown side: %s (expected A, B, staging, or active)\n",
            side_str);
    return -1;
  }

  uint8_t pld_needs_reinitialization = 0;
  libhoth_error err = libhoth_payload_update_activate_ex(
      dev, half, persistent, &pld_needs_reinitialization);
  if (err != HOTH_SUCCESS) {
    htool_report_error("payload_update activate", err);
    return -1;
  }

  printf("PLD needs re-initialization?: %d\n", pld_needs_reinitialization);
  return 0;
}

int htool_payload_deactivate(const struct htool_invocation* inv) {
  (void)inv;
  struct libhoth_device* dev = htool_libhoth_device();
  if (!dev) {
    return -1;
  }

  uint8_t pld_needs_reinitialization = 0;
  libhoth_error err =
      libhoth_payload_update_deactivate(dev, &pld_needs_reinitialization);
  if (err != HOTH_SUCCESS) {
    htool_report_error("payload_update deactivate", err);
    return -1;
  }
  printf("PLD needs re-initialization?: %d\n", pld_needs_reinitialization);
  return 0;
}

int htool_payload_update_verify(const struct htool_invocation* inv) {
  struct libhoth_device* dev = htool_libhoth_device();
  if (!dev) {
    return -1;
  }

  bool verify_only_descriptor = false;
  bool verify_auto = false;
  if (htool_get_param_bool(inv, "descriptor", &verify_only_descriptor) ||
      htool_get_param_bool(inv, "auto", &verify_auto)) {
    return -1;
  }
  libhoth_error err;
  bool used_descriptor = verify_only_descriptor;
  if (verify_only_descriptor) {
    err = libhoth_payload_update_verify_descriptor(dev);
  } else if (verify_auto) {
    err = libhoth_payload_update_verify_auto(dev, &used_descriptor);
  } else {
    fprintf(stderr,
            "Verifying the payload. This can take up to three minutes...\n");
    err = libhoth_payload_update_verify(dev);
  }
  if (err != HOTH_SUCCESS) {
    htool_report_error("payload_update verify", err);
    return -1;
  }
  if (used_descriptor) {
    printf("Payload verify descriptor successful\n");
  } else {
    printf("Payload verify successful\n");
  }
  return 0;
}

int htool_payload_update_confirm(const struct htool_invocation* inv) {
  struct libhoth_device* dev = htool_libhoth_device();
  if (!dev) {
    return -1;
  }

  uint64_t cookie = 0;
  bool ignore_no_pending = false;
  if (htool_get_param_u64(inv, "cookie", &cookie) ||
      htool_get_param_bool(inv, "ignore_no_pending", &ignore_no_pending)) {
    return -1;
  }

  libhoth_error err =
      libhoth_payload_update_confirm_ex(dev, cookie, ignore_no_pending);
  if (err != HOTH_SUCCESS) {
    htool_report_error("payload_update confirm", err);
    return -1;
  }

  return 0;
}

int htool_payload_update_confirm_get_staged_timeout(
    const struct htool_invocation* inv) {
  struct libhoth_device* dev = htool_libhoth_device();
  if (!dev) {
    return -1;
  }

  payload_update_confirm_response_t response = {0};

  libhoth_error err =
      libhoth_payload_update_confirm_get_staged_timeout(dev, &response);
  if (err != HOTH_SUCCESS) {
    htool_report_error("payload_update confirm_get_staged_timeout", err);
    return -1;
  }

  printf("Current timeout: %u seconds\n", response.timeouts.current);
  printf("Current MIN timeout: %u seconds\n", response.timeouts.min);
  printf("Current MAX timeout: %u seconds\n", response.timeouts.max);
  printf("Current default timeout: %u seconds\n",
         response.timeouts.default_val);

  return 0;
}

int htool_payload_update_confirm_enable(const struct htool_invocation* inv) {
  struct libhoth_device* dev = htool_libhoth_device();
  if (!dev) {
    return -1;
  }

  uint32_t timeout = 0;
  if (htool_get_param_u32(inv, "timeout", &timeout)) {
    return -1;
  }

  bool enable_confirm = true;
  if (htool_get_param_bool(inv, "enable", &enable_confirm)) {
    return -1;
  }

  libhoth_error err =
      libhoth_payload_update_confirm_enable(dev, enable_confirm, timeout);
  if (err != HOTH_SUCCESS) {
    htool_report_error("payload_update confirm_enable", err);
    return -1;
  }

  return 0;
}
