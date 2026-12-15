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

#include "htool_payload.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include "host_commands.h"
#include "htool.h"
#include "protocol/mauv.h"
#include "protocol/payload_info.h"
#include "protocol/payload_status.h"
#include "protocol/payload_update.h"

static void print_region_attributes(uint16_t attributes) {
  static const struct {
    uint16_t mask;
    const char* name;
  } flags[] = {
      {IMAGE_REGION_STATIC, "STATIC"},
      {IMAGE_REGION_COMPRESSED, "COMPRESSED"},
      {IMAGE_REGION_WRITE_PROTECTED, "WRITE_PROTECTED"},
      {IMAGE_REGION_PERSISTENT, "PERSISTENT"},
      {IMAGE_REGION_PERSISTENT_RELOCATABLE, "PERSISTENT_RELOCATABLE"},
      {IMAGE_REGION_PERSISTENT_EXPANDABLE, "PERSISTENT_EXPANDABLE"},
      {IMAGE_REGION_OVERRIDE, "OVERRIDE"},
      {IMAGE_REGION_OVERRIDE_ON_TRANSITION, "OVERRIDE_ON_TRANSITION"},
      {IMAGE_REGION_MAILBOX, "MAILBOX"},
      {IMAGE_REGION_SKIP_BOOT_VALIDATION, "SKIP_BOOT_VALIDATION"},
      {IMAGE_REGION_EMPTY, "EMPTY"},
  };

  printf("0x%04x", attributes);
  bool first = true;
  for (size_t i = 0; i < sizeof(flags) / sizeof(flags[0]); i++) {
    if (attributes & flags[i].mask) {
      printf("%s%s", first ? " (" : " | ", flags[i].name);
      first = false;
    }
  }
  if (!first) {
    printf(")");
  }
  printf("\n");
}

static void print_regions(const struct payload_info_all* info_all,
                          uint16_t skip_mask) {
  for (uint8_t i = 0; i < info_all->region_count; i++) {
    const struct payload_region_info* r = &info_all->regions[i];
    if (r->region_attributes & skip_mask) {
      continue;
    }
    printf("  Region %u:\n", i);
    printf("    name: %s\n", r->region_name);
    printf("    offset: 0x%08x\n", r->region_offset);
    printf("    size: 0x%08x\n", r->region_size);
    printf("    version: %u\n", r->region_version);
    printf("    attributes: ");
    print_region_attributes(r->region_attributes);
  }
}

static const char* hash_type_string(uint8_t hash_type) {
  switch (hash_type) {
    case HASH_NONE:
      return "None";
    case HASH_SHA2_256:
      return "SHA2-256";
    default:
      return "Unknown";
  }
}

struct htool_payload_image {
  uint8_t* image;
  size_t size;
  int fd;
};

static int htool_payload_image_open(const struct htool_invocation* inv,
                                    struct htool_payload_image* img) {
  const char* image_file;
  if (htool_get_param_string(inv, "source-file", &image_file) != 0) {
    return -1;
  }
  img->fd = open(image_file, O_RDONLY, 0);
  if (img->fd == -1) {
    fprintf(stderr, "Error opening file %s: %s\n", image_file, strerror(errno));
    return -1;
  }
  struct stat statbuf;
  if (fstat(img->fd, &statbuf)) {
    fprintf(stderr, "fstat error: %s\n", strerror(errno));
    close(img->fd);
    return -1;
  }
  if (statbuf.st_size > SIZE_MAX) {
    fprintf(stderr, "file too large\n");
    close(img->fd);
    return -1;
  }
  img->size = (size_t)statbuf.st_size;
  img->image = mmap(NULL, img->size, PROT_READ, MAP_PRIVATE, img->fd, 0);
  if (img->image == MAP_FAILED) {
    fprintf(stderr, "mmap error: %s\n", strerror(errno));
    close(img->fd);
    return -1;
  }
  return 0;
}

static int htool_payload_image_close(struct htool_payload_image* img) {
  int rv = 0;
  if (munmap(img->image, img->size) != 0) {
    fprintf(stderr, "munmap error: %s\n", strerror(errno));
    rv = -1;
  }
  if (close(img->fd) != 0) {
    fprintf(stderr, "close error: %s\n", strerror(errno));
    rv = -1;
  }
  return rv;
}

int htool_payload_status(const struct htool_invocation* inv) {
  bool combined = false;
  bool kv = false;
  if (htool_get_param_bool(inv, "combined", &combined) != 0 ||
      htool_get_param_bool(inv, "kv", &kv) != 0) {
    return -1;
  }

  struct libhoth_device* dev = htool_libhoth_device();
  if (!dev) {
    return -1;
  }

  struct payload_combined_status cs;
  memset(&cs, 0, sizeof(cs));
  libhoth_error err;
  if (combined || kv) {
    err = libhoth_payload_combined_status(dev, &cs);
  } else {
    err = libhoth_payload_status(dev, &cs.status);
  }
  if (err != HOTH_SUCCESS) {
    htool_report_error("payload_status", err);
    return -1;
  }

  struct payload_status* ps = &cs.status;
  struct payload_status_response_header* ppsr = &ps->resp_hdr;

  if (kv) {
    uint8_t active_half = ppsr->active_half ? 1 : 0;
    uint8_t staged_half = active_half ? 0 : 1;
    printf("lockdown_state=%u\n", ppsr->lockdown_state);
    printf("active_half=%u\n", active_half);
    printf("staged_half=%u\n", staged_half);
    printf("region_count=%u\n", ppsr->region_count);
    printf("a_valid=%u\n", cs.update_status.a_valid);
    printf("b_valid=%u\n", cs.update_status.b_valid);
    printf("next_half=%u\n", cs.update_status.next_half);
    printf("persistent_half=%u\n", cs.update_status.persistent_half);
    for (int i = 0; i < ppsr->region_count && i < 2; i++) {
      const struct payload_region_state* rs = &ps->region_state[i];
      const char* prefix = (i == 0) ? "region_a" : "region_b";
      printf("%s_validation_state=%u\n", prefix, rs->validation_state);
      printf("%s_failure_reason=%u\n", prefix, rs->failure_reason);
      printf("%s_image_type=%u\n", prefix, rs->image_type);
      printf("%s_image_family=0x%08" PRIx32 "\n", prefix, rs->image_family);
      printf("%s_version=%" PRIu32 ".%" PRIu32 ".%" PRIu32 ".%" PRIu32 "\n",
             prefix, rs->version_major, rs->version_minor, rs->version_point,
             rs->version_subpoint);
      printf("%s_descriptor_offset=0x%08" PRIx32 "\n", prefix,
             rs->descriptor_offset);
    }
    return 0;
  }

  printf("lockdown_state: %s (%u)\n",
         libhoth_sps_eeprom_lockdown_status_string(ppsr->lockdown_state),
         ppsr->lockdown_state);
  printf("active_half   : %c\n", ppsr->active_half ? 'B' : 'A');
  if (combined) {
    printf("next_half     : %c (%u)\n", cs.update_status.next_half ? 'B' : 'A',
           cs.update_status.next_half);
    printf("persistent_half: %c (%u)\n",
           cs.update_status.persistent_half ? 'B' : 'A',
           cs.update_status.persistent_half);
  }

  for (int region_index = 0; region_index < ppsr->region_count;
       region_index++) {
    const struct payload_region_state* rs = &ps->region_state[region_index];

    printf("Region %c:\n", region_index == 0 ? 'A' : 'B');
    printf("  validation_state: %s (%u)\n",
           libhoth_payload_validation_state_string(rs->validation_state),
           rs->validation_state);
    if (rs->validation_state == PAYLOAD_IMAGE_UNVERIFIED) {
      // The rest of the fields won't have meaningful values.
      continue;
    }
    if (rs->failure_reason) {
      printf(
          "  failure_reason: %s (%u)\n",
          libhoth_payload_validation_failure_reason_string(rs->failure_reason),
          rs->failure_reason);
    }
    printf("  image_type: %s (%u)\n", libhoth_image_type_string(rs->image_type),
           rs->image_type);
    printf("  image_family: (0x%08x)\n", rs->image_family);
    printf("  version: %u.%u.%u.%u\n", rs->version_major, rs->version_minor,
           rs->version_point, rs->version_subpoint);
    printf("  descriptor_offset: 0x%08x\n", rs->descriptor_offset);
  }
  return 0;
}

int htool_payload_size(const struct htool_invocation* inv) {
  (void)inv;
  struct libhoth_device* dev = htool_libhoth_device();
  if (!dev) {
    return -1;
  }

  uint32_t size = 0;
  libhoth_error err = libhoth_payload_update_get_size(dev, &size);
  if (err != HOTH_SUCCESS) {
    htool_report_error("payload_size", err);
    return -1;
  }

  printf("%" PRIu32 "\n", size);
  return 0;
}

int htool_payload_info(const struct htool_invocation* inv) {
  struct htool_payload_image img;
  if (htool_payload_image_open(inv, &img) != 0) {
    return -1;
  }

  struct payload_info info;
  if (!libhoth_payload_info(img.image, img.size, &info)) {
    fprintf(stderr, "Failed to parse payload image.  Is this a titan image?\n");
    return htool_payload_image_close(&img);
  }

  printf("Payload Info:\n");
  printf("  name: %-32s\n", info.image_name);
  printf("  family: %u\n", info.image_family);
  printf("  version: %u.%u.%u.%u\n", info.image_version.major,
         info.image_version.minor, info.image_version.point,
         info.image_version.subpoint);
  printf("  type: %u\n", info.image_type);
  printf("  hash: ");
  for (size_t i = 0; i < sizeof(info.image_hash); i++) {
    printf("%02x", info.image_hash[i]);
  }
  printf("\n");

  return htool_payload_image_close(&img);
}

int htool_payload_info_all(const struct htool_invocation* inv) {
  struct htool_payload_image img;
  if (htool_payload_image_open(inv, &img) != 0) {
    return -1;
  }

  struct payload_info_all info_all;
  if (!libhoth_payload_info_all(img.image, img.size, &info_all)) {
    fprintf(stderr, "Failed to parse payload image.  Is this a titan image?\n");
    return htool_payload_image_close(&img);
  }

  printf("Payload Info All:\n");
  printf("  name: %-32s\n", info_all.info.image_name);
  printf("  family: %u\n", info_all.info.image_family);
  printf("  version: %u.%u.%u.%u\n", info_all.info.image_version.major,
         info_all.info.image_version.minor, info_all.info.image_version.point,
         info_all.info.image_version.subpoint);
  printf("  type: %u (%s)\n", info_all.info.image_type,
         libhoth_image_type_string(info_all.info.image_type));
  printf("  hash_type: %u (%s)\n", info_all.hash_type,
         hash_type_string(info_all.hash_type));
  printf("  hash: ");
  for (size_t i = 0; i < sizeof(info_all.info.image_hash); i++) {
    printf("%02x", info_all.info.image_hash[i]);
  }
  printf("\n");
  printf("  descriptor_version: %u.%u\n", info_all.descriptor_major,
         info_all.descriptor_minor);
  printf("  build_timestamp: %" PRIu64, info_all.build_timestamp);
#if __SIZEOF_POINTER__ >= 8
  if (info_all.build_timestamp != 0) {
    time_t t = (time_t)info_all.build_timestamp;
    struct tm tm;
    if (gmtime_r(&t, &tm)) {
      char buf[64];
      if (strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S UTC", &tm) > 0) {
        printf(" (%s)", buf);
      }
    }
  }
#endif
  printf("\n");
  printf("  image_size: 0x%08x\n", info_all.image_size);
  printf("  blob_size: %u\n", info_all.blob_size);
  printf("  region_count: %u\n", info_all.region_count);

  print_regions(&info_all, /*skip_mask=*/0);

  return htool_payload_image_close(&img);
}

int htool_payload_info_target_watchdog(const struct htool_invocation* inv) {
  struct htool_payload_image img;
  if (htool_payload_image_open(inv, &img) != 0) {
    return -1;
  }

  struct target_watchdog_config config;
  enum image_blob_status status =
      libhoth_payload_target_watchdog_config(img.image, img.size, &config);
  int rv = htool_payload_image_close(&img);
  if (status == IMAGE_BLOB_NOT_FOUND) {
    fprintf(stderr, "Image has no target watchdog (TWCH) blob\n");
    return -1;
  }
  if (status != IMAGE_BLOB_OK) {
    fprintf(stderr, "Invalid target watchdog config in image: %s\n",
            libhoth_image_blob_status_string(status));
    return -1;
  }

  printf("initial_delay_seconds=%" PRIu32 "\n", config.initial_delay_seconds);
  printf("watchdog_timeout_seconds=%" PRIu32 "\n",
         config.watchdog_timeout_seconds);
  printf("hold_in_reset_microseconds=%" PRIu32 "\n",
         config.hold_in_reset_microseconds);
  printf("disarm_after_seconds=%" PRIu32 "\n", config.disarm_after_seconds);
  return rv;
}

int htool_payload_info_nonstatic(const struct htool_invocation* inv) {
  struct htool_payload_image img;
  if (htool_payload_image_open(inv, &img) != 0) {
    return -1;
  }

  struct payload_info_all info_all;
  if (!libhoth_payload_info_all(img.image, img.size, &info_all)) {
    fprintf(stderr, "Failed to parse payload image.  Is this a titan image?\n");
    return htool_payload_image_close(&img);
  }

  printf("Non-static regions:\n");
  print_regions(&info_all, /*skip_mask=*/IMAGE_REGION_STATIC);

  return htool_payload_image_close(&img);
}

static void print_payload_mauv(const struct image_mauv* mauv,
                               const char* state) {
  printf("Payload MAUV (%s):\n", state);
  printf("  Struct Version: %u\n", mauv->mauv_struct_version);
  printf("  Security Version: %" PRIu64 "\n", mauv->payload_security_version);
  printf("  Update Timestamp: %" PRIu64 "\n", mauv->mauv_update_timestamp);
  printf("  Min Acceptable Version: %" PRIu64 "\n",
         mauv->minimum_acceptable_update_version);
  printf("  Denylist Entries: %u\n", mauv->version_denylist_num_entries);

  for (uint32_t i = 0; i < mauv->version_denylist_num_entries; i++) {
    printf("    [%u]: %" PRIu64 "\n", i, mauv->version_denylist[i]);
  }
}

int htool_get_compiled_payload_mauv(const struct htool_invocation* inv) {
  (void)inv;
  struct libhoth_device* dev = htool_libhoth_device();
  if (!dev) {
    return -1;
  }

  struct hoth_response_mauv mauv_resp = {0};
  libhoth_error err =
      libhoth_fetch_mauv(dev, MAUV_STATE_COMPILED, IMAGE_MAUV, &mauv_resp);
  if (err != HOTH_SUCCESS) {
    htool_report_error("fetch_mauv", err);
    return -1;
  }

  print_payload_mauv(&mauv_resp.image, "Compiled");
  return 0;
}

int htool_get_effective_payload_mauv(const struct htool_invocation* inv) {
  (void)inv;
  struct libhoth_device* dev = htool_libhoth_device();
  if (!dev) {
    return -1;
  }

  struct hoth_response_mauv mauv_resp = {0};
  libhoth_error err =
      libhoth_fetch_mauv(dev, MAUV_STATE_EFFECTIVE, IMAGE_MAUV, &mauv_resp);
  if (err != HOTH_SUCCESS) {
    htool_report_error("fetch_mauv", err);
    return -1;
  }

  print_payload_mauv(&mauv_resp.image, "Effective");
  return 0;
}
