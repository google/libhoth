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

#include "htool_mauv.h"

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "htool.h"
#include "protocol/mauv.h"
#include "protocol/opentitan_boot_svc.h"
#include "protocol/opentitan_version.h"

static void print_firmware_mauv(const struct hoth_response_mauv* mauv) {
  printf("Firmware MAUV:\n");
  printf("  Struct Version: %u\n", mauv->haven.struct_version);
  printf("  MAUV Version:   %u\n", mauv->haven.mauv_version);
  printf("  Minimum Version: %u.%u.%lu\n",
         mauv->haven.minimum_acceptable_update_version.epoch,
         mauv->haven.minimum_acceptable_update_version.major,
         mauv->haven.minimum_acceptable_update_version.minor);
  printf("  Denylist (%u entries):\n", mauv->haven.denylist_num_entries);
  for (uint32_t i = 0;
       i < mauv->haven.denylist_num_entries && i < HAVEN_MAUV_MAX_DENYLIST_SIZE;
       i++) {
    printf("    [%u]: %u.%u.%lu\n", i, mauv->haven.denylist[i].epoch,
           mauv->haven.denylist[i].major, mauv->haven.denylist[i].minor);
  }
}

int htool_mauv_compiled(const struct htool_invocation* inv) {
  struct libhoth_device* dev = htool_libhoth_device();
  if (!dev) {
    return -1;
  }

  struct hoth_response_mauv mauv = {0};
  libhoth_error err =
      libhoth_fetch_mauv(dev, MAUV_STATE_COMPILED, HAVEN_MAUV, &mauv);
  if (err != HOTH_SUCCESS) {
    htool_report_error("fetch_mauv", err);
    return -1;
  }

  print_firmware_mauv(&mauv);
  return 0;
}

int htool_mauv_effective(const struct htool_invocation* inv) {
  struct libhoth_device* dev = htool_libhoth_device();
  if (!dev) {
    return -1;
  }

  struct hoth_response_mauv mauv = {0};
  libhoth_error err =
      libhoth_fetch_mauv(dev, MAUV_STATE_EFFECTIVE, HAVEN_MAUV, &mauv);
  if (err != HOTH_SUCCESS) {
    htool_report_error("fetch_mauv", err);
    return -1;
  }

  print_firmware_mauv(&mauv);
  return 0;
}

int htool_mauv_update(const struct htool_invocation* inv) {
  const char* record_file;
  if (htool_get_param_string(inv, "record-file", &record_file)) {
    return -1;
  }

  int fd = open(record_file, O_RDONLY);
  if (fd == -1) {
    fprintf(stderr, "Error opening file %s: %s\n", record_file,
            strerror(errno));
    return -1;
  }

  struct stat statbuf;
  if (fstat(fd, &statbuf)) {
    fprintf(stderr, "fstat error: %s\n", strerror(errno));
    close(fd);
    return -1;
  }

  if (statbuf.st_size > LIBHOTH_MAX_MAILBOX_SIZE) {
    fprintf(stderr,
            "Error: MAUV record file is too large (%lld bytes, max %d)\n",
            (long long)statbuf.st_size, LIBHOTH_MAX_MAILBOX_SIZE);
    close(fd);
    return -1;
  }

  uint8_t* record_data = malloc(statbuf.st_size);
  if (!record_data) {
    fprintf(stderr, "Memory allocation failed\n");
    close(fd);
    return -1;
  }

  ssize_t bytes_read = read(fd, record_data, statbuf.st_size);
  if (bytes_read != statbuf.st_size) {
    fprintf(stderr, "Error reading file: %s\n", strerror(errno));
    free(record_data);
    close(fd);
    return -1;
  }
  close(fd);

  struct libhoth_device* dev = htool_libhoth_device();
  if (!dev) {
    free(record_data);
    return -1;
  }

  const bool is_signed_record =
      bytes_read >= 4 && memcmp(record_data, MAUV_SIGNED_RECORD_MAGIC, 4) == 0;

  printf("Sending MAUV update record (%zd bytes)...\n", bytes_read);
  libhoth_error err = libhoth_update_mauv(dev, record_data, bytes_read);
  free(record_data);

  if (err != HOTH_SUCCESS) {
    htool_report_error("update_mauv", err);
    return -1;
  }

  printf("MAUV update record accepted.\n");
  if (is_signed_record) {
    // The firmware only checked the record. ROM_EXT raises the floor after
    // the reset and makes the final decision.
    printf(
        "The RoT will reset so ROM_EXT can apply the new floor. Run "
        "'htool mauv result' after it reboots to check the outcome.\n");
  }
  return 0;
}

int htool_mauv_result(const struct htool_invocation* inv) {
  (void)inv;
  struct libhoth_device* dev = htool_libhoth_device();
  if (!dev) {
    return -1;
  }

  struct opentitan_boot_svc_msg boot_svc_msg = {0};
  // Sends 0x3303
  libhoth_error err = libhoth_opentitan_get_boot_svc_msg(dev, &boot_svc_msg);
  if (err != HOTH_SUCCESS) {
    htool_report_error("opentitan_get_boot_svc_msg", err);
    return -1;
  }

  struct opentitan_get_version_resp version_resp = {0};
  // Sends 0x3300
  err = libhoth_opentitan_version(dev, &version_resp);
  if (err != HOTH_SUCCESS) {
    htool_report_error("opentitan_version", err);
    return -1;
  }

  struct opentitan_mauv_result result = {0};
  if (libhoth_opentitan_parse_mauv_result(&boot_svc_msg, &result)) {
    if (result.status == OPENTITAN_ROM_ERROR_OK) {
      printf("MAUV update result: applied\n");
      printf("  floor: %u\n", result.min_bl0_sec_ver);
      printf("  status: 0x%08x (OK)\n", result.status);
    } else if (result.status == OPENTITAN_ROM_ERROR_BOOT_SVC_BAD_SEC_VER) {
      printf("MAUV update result: refused\n");
      printf("  floor: %u\n", result.min_bl0_sec_ver);
      printf("  status: 0x%08x (BAD_SEC_VER)\n", result.status);
    } else {
      printf("MAUV update result: failed\n");
      printf("  floor: %u\n", result.min_bl0_sec_ver);
      printf("  status: 0x%08x\n", result.status);
    }
  } else if (boot_svc_msg.header.identifier != OPENTITAN_BOOT_SVC_IDENTIFIER) {
    printf(
        "MAUV update result: none (no boot services message in retention "
        "RAM)\n");
  } else if (boot_svc_msg.header.type ==
             OPENTITAN_BOOT_SVC_TYPE_MIN_BL0_SEC_VER_REQ) {
    printf("MAUV update result: pending (not handled by ROM_EXT yet)\n");
    printf("  requested_floor: %u\n", boot_svc_msg.data[0]);
  } else {
    printf(
        "MAUV update result: unavailable (slot holds another boot services "
        "message, type 0x%08x)\n",
        boot_svc_msg.header.type);
  }

  printf("Current BL0 min_sec_ver: %u\n", version_resp.bl0_min_sec_ver);
  return 0;
}
