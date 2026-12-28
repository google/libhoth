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

#include "transports/libhoth_mtd.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/types.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include "transports/libhoth_device.h"
#include "transports/libhoth_ec.h"

static libhoth_error mtd_err_libhoth(int libhoth_err) {
  if (libhoth_err == LIBHOTH_OK) {
    return HOTH_SUCCESS;
  }
  return LIBHOTH_ERR_CONSTRUCT(HOTH_CTX_INIT, HOTH_HOST_SPACE_LIBHOTH,
                               libhoth_err);
}

static int mtd_read(int fd, unsigned int address, void* data, size_t data_len) {
  if (fd < 0 || !data) {
    return LIBHOTH_ERR_INVALID_PARAMETER;
  }
  if (!data_len) {
    return LIBHOTH_OK;
  }

  if (lseek(fd, address, SEEK_SET) < 0) {
    return LIBHOTH_ERR_FAIL;
  }

  while (data_len > 0) {
    int ret = read(fd, data, data_len);
    if (ret < 0) {
      if (errno == EINTR) {
        continue;  // interrupted; try again
      }
      return LIBHOTH_ERR_FAIL;
    } else if (ret == 0) {
      // EOF hit
      return LIBHOTH_ERR_IN_OVERFLOW;
    } else {
      // ret > 0
      data += ret;
      data_len -= ret;
    }
  }
  return LIBHOTH_OK;
}

static int mtd_write(int fd, unsigned int address, const void* data,
                     size_t data_len) {
  if (fd < 0 || !data || !data_len) return LIBHOTH_ERR_INVALID_PARAMETER;

  if (lseek(fd, address, SEEK_SET) < 0) {
    return LIBHOTH_ERR_FAIL;
  }

  ssize_t ret = -1;
  do {
    ret = write(fd, data, data_len);
    // Retry if interrupted
  } while (ret < 0 && errno == EINTR);

  if (ret < 0) {
    return LIBHOTH_ERR_FAIL;
  }

  if (ret != data_len) {
    // Fail on incomplete writes because they can confuse Hoth
    return LIBHOTH_ERR_OUT_UNDERFLOW;
  }

  return LIBHOTH_OK;
}

static libhoth_error libhoth_mtd_claim(struct libhoth_device* dev) {
  if (dev == NULL) {
    return mtd_err_libhoth(LIBHOTH_ERR_INVALID_PARAMETER);
  }

  const struct libhoth_mtd_device* mtd_dev = dev->user_ctx;
  if (mtd_dev == NULL) {
    return mtd_err_libhoth(LIBHOTH_ERR_INVALID_PARAMETER);
  }

  if (flock(mtd_dev->fd, LOCK_EX | LOCK_NB) != 0) {
    // Maybe some other process has the lock?
    return mtd_err_libhoth(LIBHOTH_ERR_INTERFACE_BUSY);
  }
  return HOTH_SUCCESS;
}

static libhoth_error libhoth_mtd_release(struct libhoth_device* dev) {
  if (dev == NULL) {
    return mtd_err_libhoth(LIBHOTH_ERR_INVALID_PARAMETER);
  }

  const struct libhoth_mtd_device* mtd_dev = dev->user_ctx;
  if (mtd_dev == NULL) {
    return mtd_err_libhoth(LIBHOTH_ERR_INVALID_PARAMETER);
  }

  if (flock(mtd_dev->fd, LOCK_UN) != 0) {
    // Maybe `fd` is invalid?
    return mtd_err_libhoth(LIBHOTH_ERR_FAIL);
  }
  return HOTH_SUCCESS;
}

static int mtd_open(const char* path, const char* name) {
  if (strlen(path) > 0) {
    return open(path, O_RDWR);
  }

  FILE* fp = NULL;
  char* line = NULL;
  size_t len = 0;
  ssize_t read = 0;

  fp = fopen("/proc/mtd", "r");
  if (fp == NULL) {
    return -1;
  }

  int status = LIBHOTH_ERR_FAIL;
  int mtd_id = -1;
  char mtd_size[20] = "";
  char mtd_erasesize[20] = "";
  char mtd_name[20] = "";
  char resolved_path[20] = "";
  while ((read = getline(&line, &len, fp)) != -1) {
    status = sscanf(line, "mtd%d: %19s %19s %19s", &mtd_id, mtd_size,
                    mtd_erasesize, mtd_name);
    if (status != 4 || mtd_id < 0) {
      continue;
    }
    // Strip '"' if any.
    if (mtd_name[0] == '"') {
      int name_len = strlen(mtd_name);
      for (int i = 0; i < name_len - 2; ++i) {
        mtd_name[i] = mtd_name[i + 1];
        mtd_name[i + 1] = 0;
      }
    }
    if (strcmp(mtd_name, name) == 0) {
      sprintf(resolved_path, "/dev/mtd%d", mtd_id);
      return open(resolved_path, O_RDWR);
    }
  }

  return -1;
}

libhoth_error libhoth_mtd_open(
    const struct libhoth_mtd_device_init_options* options,
    struct libhoth_device** out) {
  if (out == NULL || options == NULL || options->path == NULL ||
      options->name == NULL) {
    return mtd_err_libhoth(LIBHOTH_ERR_INVALID_PARAMETER);
  }

  libhoth_error status = mtd_err_libhoth(LIBHOTH_ERR_FAIL);
  int fd = -1;
  struct libhoth_device* dev = NULL;
  struct libhoth_mtd_device* mtd_dev = NULL;

  fd = mtd_open(options->path, options->name);
  if (fd < 0) {
    status = mtd_err_libhoth(LIBHOTH_ERR_INTERFACE_NOT_FOUND);
    goto err_out;
  }

  // Try to take an exclusive advisory lock without blocking. This lock is
  // meant to prevent situation where multiple threads/processes are writing to
  // and receiving data from HOTH mailbox (assuming that all processes using
  // this MTD character device and corresponding MTD block device check for this
  // advisory lock)
  //
  // This lock is intentionally not released explicitly in `libhoth_mtd_close`.
  // `man 2 flock` mentions that if the file descriptor is duplicated (for eg.
  // using `fork`), unlocking **any** of the file descriptors would release the
  // lock. Without explicitly releasing the lock, the lock will be
  // automatically released when **all** the duplicated file descriptors are
  // closed. API users may choose to override this behavior and manage this
  // lock using `libhoth_mtd_claim` and `libhoth_mtd_release` APIs
  if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
    // Maybe some other process has the lock?
    status = mtd_err_libhoth(LIBHOTH_ERR_INTERFACE_BUSY);
    goto err_out;
  }

  dev = calloc(1, sizeof(struct libhoth_device));
  if (dev == NULL) {
    status = mtd_err_libhoth(LIBHOTH_ERR_MALLOC_FAILED);
    goto err_out;
  }

  mtd_dev = calloc(1, sizeof(struct libhoth_mtd_device));
  if (mtd_dev == NULL) {
    status = mtd_err_libhoth(LIBHOTH_ERR_MALLOC_FAILED);
    goto err_out;
  }

  mtd_dev->fd = fd;
  mtd_dev->mailbox_address = options->mailbox;

  dev->send = libhoth_mtd_send_request;
  dev->receive = libhoth_mtd_receive_response;
  dev->close = libhoth_mtd_close;
  dev->claim = libhoth_mtd_claim;
  dev->release = libhoth_mtd_release;
  dev->reconnect = libhoth_mtd_reconnect;
  dev->user_ctx = mtd_dev;

  *out = dev;
  return HOTH_SUCCESS;

err_out:
  if (fd >= 0) {
    close(fd);
  }
  if (dev != NULL) {
    free(dev);
  }
  if (mtd_dev != NULL) {
    free(mtd_dev);
  }
  return status;
}

libhoth_error libhoth_mtd_send_request(struct libhoth_device* dev,
                                       const void* request,
                                       size_t request_size) {
  if (dev == NULL) {
    return mtd_err_libhoth(LIBHOTH_ERR_INVALID_PARAMETER);
  }

  struct libhoth_mtd_device* mtd_dev =
      (struct libhoth_mtd_device*)dev->user_ctx;

  return mtd_err_libhoth(
      mtd_write(mtd_dev->fd, mtd_dev->mailbox_address, request, request_size));
}

libhoth_error libhoth_mtd_receive_response(struct libhoth_device* dev,
                                           void* response,
                                           size_t max_response_size,
                                           size_t* actual_size,
                                           int timeout_ms) {
  if (dev == NULL) {
    return mtd_err_libhoth(LIBHOTH_ERR_INVALID_PARAMETER);
  }

  if (max_response_size < 8) {
    return mtd_err_libhoth(LIBHOTH_ERR_INVALID_PARAMETER);
  }

  size_t total_bytes = 0;
  int status = LIBHOTH_ERR_FAIL;
  struct hoth_host_response host_response = {0};
  struct libhoth_mtd_device* mtd_dev =
      (struct libhoth_mtd_device*)dev->user_ctx;

  // Read Header From Mailbox
  status = mtd_read(mtd_dev->fd, mtd_dev->mailbox_address, response, 8);
  if (status != LIBHOTH_OK) {
    return mtd_err_libhoth(status);
  }

  total_bytes = 8;
  memcpy(&host_response, response, sizeof(host_response));
  if (actual_size) {
    *actual_size = total_bytes;
  }

  if (max_response_size < (total_bytes + host_response.data_len)) {
    return mtd_err_libhoth(LIBHOTH_ERR_RESPONSE_BUFFER_OVERFLOW);
  }

  // Read remainder of data based on header length
  uint8_t* const data_start = (uint8_t*)response + total_bytes;
  status = mtd_read(mtd_dev->fd, mtd_dev->mailbox_address + total_bytes,
                    data_start, host_response.data_len);
  if (status != LIBHOTH_OK) {
    return mtd_err_libhoth(status);
  }

  if (actual_size) {
    *actual_size += host_response.data_len;
  }

  return HOTH_SUCCESS;
}

libhoth_error libhoth_mtd_close(struct libhoth_device* dev) {
  if (dev == NULL) {
    return mtd_err_libhoth(LIBHOTH_ERR_INVALID_PARAMETER);
  }
  struct libhoth_mtd_device* mtd_dev =
      (struct libhoth_mtd_device*)dev->user_ctx;
  close(mtd_dev->fd);
  free(dev->user_ctx);
  return HOTH_SUCCESS;
}

libhoth_error libhoth_mtd_reconnect(struct libhoth_device* dev) {
  // no-op
  return HOTH_SUCCESS;
}
