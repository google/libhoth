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

#include "payload_info.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

const struct image_descriptor* libhoth_find_image_descriptor(
    const uint8_t* image, size_t len) {
  for (size_t off = 0; off + sizeof(struct image_descriptor) - 1 < len;
       off += TITAN_IMAGE_DESCRIPTOR_ALIGNMENT) {
    int64_t magic_candidate;
    memcpy(&magic_candidate, image + off, sizeof(magic_candidate));
    if (magic_candidate == TITAN_IMAGE_DESCRIPTOR_MAGIC) {
      struct image_descriptor* img_dsc =
          (struct image_descriptor*)(image + off);

      if (img_dsc->descriptor_area_size > len - off) {
        // Image descriptor is clipped
        return NULL;
      }

      return img_dsc;
    }
  }
  return NULL;
}

bool libhoth_payload_info(const uint8_t* image, size_t len,
                          struct payload_info* payload_info) {
  const struct image_descriptor* descr =
      libhoth_find_image_descriptor(image, len);
  if (descr == NULL) {
    return false;
  }

  memcpy(payload_info->image_name, descr->image_name,
         sizeof(payload_info->image_name));
  payload_info->image_name[sizeof(payload_info->image_name) - 1] = 0;

  payload_info->image_family = descr->image_family;
  payload_info->image_version.major = descr->image_major;
  payload_info->image_version.minor = descr->image_minor;
  payload_info->image_version.point = descr->image_point;
  payload_info->image_version.subpoint = descr->image_subpoint;
  payload_info->image_type = descr->image_type;

  // Any hash type other than SHA256 is treated as no hash and fail the
  // retrieval. HW doesnt have support for other hash types.
  if (descr->hash_type != HASH_SHA2_256) {
    memset(payload_info->image_hash, 0, sizeof(payload_info->image_hash));
    return false;
  } else {
    // Check for integer overflow
    if (descr->descriptor_area_size <=
        sizeof(struct image_descriptor) + sizeof(struct hash_sha256)) {
      return false;
    }

    uint32_t region_size = descr->region_count * sizeof(struct image_region);
    // Check for overread
    if (region_size >
        (descr->descriptor_area_size - sizeof(struct image_descriptor) -
         sizeof(struct hash_sha256))) {
      return false;
    }

    struct hash_sha256* hash =
        (struct hash_sha256*)((uint8_t*)&descr->image_regions + region_size);
    memcpy(payload_info->image_hash, hash->hash, sizeof(hash->hash));
  }

  return true;
}

bool libhoth_payload_info_all(const uint8_t* image, size_t len,
                              struct payload_info_all* info_all) {
  if (!libhoth_payload_info(image, len, &info_all->info)) {
    return false;
  }

  const struct image_descriptor* descr =
      libhoth_find_image_descriptor(image, len);
  if (descr == NULL) {
    return false;
  }

  // Reject images with more regions than PAYLOAD_INFO_ALL_MAX_REGIONS
  uint8_t count = descr->region_count;
  if (count > PAYLOAD_INFO_ALL_MAX_REGIONS) {
    return false;
  }

  // Validate that the claimed region_count fits within descriptor_area_size.
  uint32_t regions_end =
      sizeof(struct image_descriptor) + count * sizeof(struct image_region);
  if (regions_end > descr->descriptor_area_size) {
    return false;
  }

  info_all->descriptor_major = descr->descriptor_major;
  info_all->descriptor_minor = descr->descriptor_minor;
  info_all->build_timestamp = descr->build_timestamp;
  info_all->hash_type = descr->hash_type;
  info_all->region_count = descr->region_count;
  info_all->image_size = descr->image_size;
  info_all->blob_size = descr->blob_size;
  info_all->descriptor_offset = (uint32_t)((const uint8_t*)descr - image);
  info_all->descriptor_area_size = descr->descriptor_area_size;

  for (uint8_t i = 0; i < count; i++) {
    const struct image_region* src = &descr->image_regions[i];
    struct payload_region_info* dst = &info_all->regions[i];
    memcpy(dst->region_name, src->region_name, sizeof(dst->region_name));
    dst->region_name[sizeof(dst->region_name) - 1] = 0;
    dst->region_offset = src->region_offset;
    dst->region_size = src->region_size;
    dst->region_version = src->region_version;
    dst->region_attributes = src->region_attributes;
  }

  return true;
}

static bool pread_exact(int fd, void* buf, size_t len, off_t offset) {
  uint8_t* p = (uint8_t*)buf;
  size_t remaining = len;
  while (remaining > 0) {
    ssize_t n = pread(fd, p, remaining, offset);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      return false;
    }
    if (n == 0) {
      return false;
    }
    p += (size_t)n;
    offset += n;
    remaining -= (size_t)n;
  }
  return true;
}

bool libhoth_payload_info_all_fd(int fd, size_t image_size,
                                 struct payload_info_all* info_all) {
  if (fd < 0 || info_all == NULL ||
      image_size < sizeof(struct image_descriptor)) {
    return false;
  }

  // Scan 64 KiB-aligned offsets in ascending order (matching
  // libhoth_find_image_descriptor) and reject if multiple descriptors exist.
  size_t found_offset = 0;
  bool found = false;
  uint32_t area_size = 0;
  for (size_t off = 0; off + sizeof(struct image_descriptor) - 1 < image_size;
       off += TITAN_IMAGE_DESCRIPTOR_ALIGNMENT) {
    uint64_t magic = 0;
    if (!pread_exact(fd, &magic, sizeof(magic), (off_t)off)) {
      return false;
    }
    if (magic == TITAN_IMAGE_DESCRIPTOR_MAGIC) {
      if (found) {
        // Multiple descriptors in image.
        return false;
      }
      struct image_descriptor hdr;
      if (!pread_exact(fd, &hdr, sizeof(hdr), (off_t)off)) {
        return false;
      }
      if (hdr.descriptor_area_size < sizeof(struct image_descriptor) ||
          hdr.descriptor_area_size > image_size - off) {
        return false;
      }
      found = true;
      found_offset = off;
      area_size = hdr.descriptor_area_size;
    }
  }
  if (!found) {
    return false;
  }

  uint8_t* area = (uint8_t*)malloc(area_size);
  if (area == NULL) {
    return false;
  }
  if (!pread_exact(fd, area, area_size, (off_t)found_offset)) {
    free(area);
    return false;
  }
  bool ok = libhoth_payload_info_all(area, area_size, info_all);
  free(area);
  if (!ok) {
    return false;
  }
  info_all->descriptor_offset = (uint32_t)found_offset;
  return true;
}

#define PAYLOAD_SECTOR_SIZE 4096u

bool libhoth_payload_validate_layout(const struct payload_info_all* info_all,
                                     size_t image_size) {
  if (info_all == NULL || info_all->region_count == 0 ||
      info_all->region_count > PAYLOAD_INFO_ALL_MAX_REGIONS) {
    return false;
  }
  if (image_size == 0 || image_size > UINT32_MAX ||
      (image_size % PAYLOAD_SECTOR_SIZE) != 0) {
    return false;
  }
  if (info_all->image_size != (uint32_t)image_size) {
    return false;
  }
  if ((info_all->descriptor_offset % TITAN_IMAGE_DESCRIPTOR_ALIGNMENT) != 0 ||
      info_all->descriptor_area_size == 0 ||
      info_all->descriptor_offset > info_all->image_size ||
      info_all->descriptor_area_size >
          info_all->image_size - info_all->descriptor_offset) {
    return false;
  }

  uint32_t expected_offset = 0;
  for (uint8_t i = 0; i < info_all->region_count; ++i) {
    const struct payload_region_info* r = &info_all->regions[i];
    if (r->region_offset != expected_offset) {
      return false;
    }
    if (r->region_size == 0 || (r->region_size % PAYLOAD_SECTOR_SIZE) != 0) {
      return false;
    }
    if (r->region_size > info_all->image_size - expected_offset) {
      return false;
    }
    expected_offset += r->region_size;
  }
  return expected_offset == info_all->image_size;
}

static bool buffer_has_non_ff(const uint8_t* buf, size_t len) {
  for (size_t i = 0; i < len; ++i) {
    if (buf[i] != 0xFF) {
      return true;
    }
  }
  return false;
}

static bool fd_range_has_non_ff(int fd, uint32_t offset, uint32_t len,
                                bool* has_non_ff) {
  uint8_t buf[65536];
  uint32_t pos = offset;
  uint32_t rem = len;
  *has_non_ff = false;
  while (rem > 0) {
    size_t chunk = rem < sizeof(buf) ? rem : sizeof(buf);
    if (!pread_exact(fd, buf, chunk, (off_t)pos)) {
      return false;
    }
    if (buffer_has_non_ff(buf, chunk)) {
      *has_non_ff = true;
      return true;
    }
    pos += (uint32_t)chunk;
    rem -= (uint32_t)chunk;
  }
  return true;
}

static bool append_merged_range(struct libhoth_payload_range* ranges,
                                size_t max_ranges, size_t* num_ranges,
                                uint32_t offset, uint32_t len) {
  if (len == 0) {
    return true;
  }
  if (*num_ranges > 0) {
    struct libhoth_payload_range* prev = &ranges[*num_ranges - 1];
    if (prev->offset + prev->len == offset) {
      prev->len += len;
      return true;
    }
  }
  if (*num_ranges >= max_ranges) {
    return false;
  }
  ranges[*num_ranges].offset = offset;
  ranges[*num_ranges].len = len;
  (*num_ranges)++;
  return true;
}

// CR51 verification only hashes IMAGE_REGION_STATIC regions. Non-static regions
// marked WRITE_PROTECTED (e.g. OpenBMC "empty" padding) are skipped when all
// 0xFF, while non-static regions with non-0xFF payload data are still included
// below.
static const uint16_t kAlwaysEraseRegionAttrMask =
    IMAGE_REGION_STATIC | IMAGE_REGION_OVERRIDE |
    IMAGE_REGION_OVERRIDE_ON_TRANSITION;

bool libhoth_payload_get_static_ranges(const uint8_t* image, size_t image_size,
                                       const struct payload_info_all* info_all,
                                       struct libhoth_payload_range* ranges_out,
                                       size_t max_ranges,
                                       size_t* num_ranges_out) {
  if (image == NULL || ranges_out == NULL || num_ranges_out == NULL) {
    return false;
  }
  if (!libhoth_payload_validate_layout(info_all, image_size)) {
    return false;
  }

  size_t count = 0;
  for (uint8_t i = 0; i < info_all->region_count; ++i) {
    const struct payload_region_info* r = &info_all->regions[i];
    bool include = (r->region_attributes & kAlwaysEraseRegionAttrMask) != 0;
    if (!include) {
      include = buffer_has_non_ff(image + r->region_offset, r->region_size);
    }
    if (include) {
      if (!append_merged_range(ranges_out, max_ranges, &count, r->region_offset,
                               r->region_size)) {
        return false;
      }
    }
  }
  *num_ranges_out = count;
  return count > 0;
}

bool libhoth_payload_get_static_ranges_fd(
    int fd, size_t image_size, const struct payload_info_all* info_all,
    struct libhoth_payload_range* ranges_out, size_t max_ranges,
    size_t* num_ranges_out) {
  if (fd < 0 || ranges_out == NULL || num_ranges_out == NULL) {
    return false;
  }
  if (!libhoth_payload_validate_layout(info_all, image_size)) {
    return false;
  }

  size_t count = 0;
  for (uint8_t i = 0; i < info_all->region_count; ++i) {
    const struct payload_region_info* r = &info_all->regions[i];
    bool include = (r->region_attributes & kAlwaysEraseRegionAttrMask) != 0;
    if (!include) {
      if (!fd_range_has_non_ff(fd, r->region_offset, r->region_size,
                               &include)) {
        return false;
      }
    }
    if (include) {
      if (!append_merged_range(ranges_out, max_ranges, &count, r->region_offset,
                               r->region_size)) {
        return false;
      }
    }
  }
  *num_ranges_out = count;
  return count > 0;
}

bool libhoth_payload_offset_in_ranges(
    uint32_t offset, const struct libhoth_payload_range* ranges,
    size_t num_ranges) {
  if (ranges == NULL) {
    return false;
  }
  for (size_t i = 0; i < num_ranges; ++i) {
    if (offset >= ranges[i].offset &&
        offset - ranges[i].offset < ranges[i].len) {
      return true;
    }
  }
  return false;
}

#define TITAN_IMAGE_DESCRIPTOR_MAX_MAJOR_VERSION 1
#define TITAN_IMAGE_DESCRIPTOR_BLOB_MAGIC 0x424f4c42  // "BLOB"
#define IMAGE_BLOB_ALIGNMENT 4
#define IMAGE_BLOB_TYPE_TARGET_WATCHDOG 0x48435754  // "TWCH"

struct image_blob_header {
  uint32_t blob_type;
  // Size of the blob in bytes. Does NOT include `sizeof(image_blob_header)`.
  uint32_t payload_size;
} __attribute__((__packed__));

static uint32_t blob_list_magic_offset(const struct image_descriptor* descr) {
  uint32_t offset = sizeof(struct image_descriptor) +
                    descr->region_count * sizeof(struct image_region) +
                    sizeof(struct hash_sha256);
  if (descr->denylist_size != 0) {
    offset += sizeof(uint32_t) +
              descr->denylist_size * sizeof(struct payload_version);
  }
  return offset;
}

const char* libhoth_image_blob_status_string(enum image_blob_status status) {
  switch (status) {
    case IMAGE_BLOB_OK:
      return "ok";
    case IMAGE_BLOB_NOT_FOUND:
      return "blob not found";
    case IMAGE_BLOB_NO_DESCRIPTOR:
      return "no image descriptor found";
    case IMAGE_BLOB_UNSUPPORTED_DESCRIPTOR:
      return "unsupported image descriptor version or hash type";
    case IMAGE_BLOB_LIST_INVALID_MAGIC:
      return "invalid blob list magic";
    case IMAGE_BLOB_LIST_MALFORMED:
      return "malformed blob list";
    case IMAGE_BLOB_DUPLICATE:
      return "duplicate blob";
    case IMAGE_BLOB_INVALID_SIZE:
      return "invalid blob payload size";
  }
  return "unknown error";
}

enum image_blob_status libhoth_payload_target_watchdog_config(
    const uint8_t* image, size_t len, struct target_watchdog_config* config) {
  const struct image_descriptor* descr =
      libhoth_find_image_descriptor(image, len);
  if (descr == NULL) {
    return IMAGE_BLOB_NO_DESCRIPTOR;
  }
  // The blob list's location depends on the descriptor's layout.
  if (descr->descriptor_major > TITAN_IMAGE_DESCRIPTOR_MAX_MAJOR_VERSION ||
      descr->hash_type != HASH_SHA2_256) {
    return IMAGE_BLOB_UNSUPPORTED_DESCRIPTOR;
  }
  if (descr->blob_size == 0) {
    return IMAGE_BLOB_NOT_FOUND;
  }

  // libhoth_find_image_descriptor() guarantees that the whole descriptor area
  // is inside `image`, so bounding the list by it keeps every read in bounds.
  const uint8_t* descr_bytes = (const uint8_t*)descr;
  uint64_t magic_offset = blob_list_magic_offset(descr);
  uint64_t list_end = magic_offset + sizeof(uint32_t) + descr->blob_size;
  if (list_end > descr->descriptor_area_size) {
    return IMAGE_BLOB_LIST_MALFORMED;
  }
  uint32_t magic;
  memcpy(&magic, descr_bytes + magic_offset, sizeof(magic));
  if (magic != TITAN_IMAGE_DESCRIPTOR_BLOB_MAGIC) {
    return IMAGE_BLOB_LIST_INVALID_MAGIC;
  }

  bool found = false;
  uint64_t offset = magic_offset + sizeof(magic);
  while (offset < list_end) {
    struct image_blob_header header;
    if (list_end - offset < sizeof(header)) {
      return IMAGE_BLOB_LIST_MALFORMED;
    }
    memcpy(&header, descr_bytes + offset, sizeof(header));
    offset += sizeof(header);
    if (header.payload_size > list_end - offset) {
      return IMAGE_BLOB_LIST_MALFORMED;
    }

    if (header.blob_type == IMAGE_BLOB_TYPE_TARGET_WATCHDOG) {
      if (found) {
        return IMAGE_BLOB_DUPLICATE;
      }
      if (header.payload_size != sizeof(*config)) {
        return IMAGE_BLOB_INVALID_SIZE;
      }
      memcpy(config, descr_bytes + offset, sizeof(*config));
      found = true;
    }

    offset += header.payload_size;
    offset = (offset + IMAGE_BLOB_ALIGNMENT - 1) / IMAGE_BLOB_ALIGNMENT *
             IMAGE_BLOB_ALIGNMENT;
  }
  return found ? IMAGE_BLOB_OK : IMAGE_BLOB_NOT_FOUND;
}
