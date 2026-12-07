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

#include "transports/libhoth_dbus.h"

#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <systemd/sd-bus.h>
#include <time.h>
#include <unistd.h>

#include "transports/libhoth_device.h"

static libhoth_error dbus_err_posix(int errnum) {
  if (errnum == 0) {
    return HOTH_SUCCESS;
  }
  return LIBHOTH_ERR_CONSTRUCT(HOTH_CTX_INIT, HOTH_HOST_SPACE_POSIX, errnum);
}

static libhoth_error dbus_err_libhoth(int libhoth_err) {
  if (libhoth_err == LIBHOTH_OK) {
    return HOTH_SUCCESS;
  }
  return LIBHOTH_ERR_CONSTRUCT(HOTH_CTX_INIT, HOTH_HOST_SPACE_LIBHOTH,
                               libhoth_err);
}

#define HOTHD_SERVICE "xyz.openbmc_project.Control.Hoth"
#define HOTHD_OBJECT "/xyz/openbmc_project/Control/Hoth"
#define HOTHD_INTERFACE "xyz.openbmc_project.Control.Hoth"
#define SEND_HOST_CMD_METHOD "SendHostCommand"
#define SEND_PAYLOAD_METHOD "SendPayload"
#define GET_SEND_PAYLOAD_STATUS_METHOD "GetSendPayloadStatus"
#define FW_UPDATE_STATUS_NONE \
  "xyz.openbmc_project.Control.Hoth.FirmwareUpdateStatus.None"
#define FW_UPDATE_STATUS_IN_PROGRESS \
  "xyz.openbmc_project.Control.Hoth.FirmwareUpdateStatus.InProgress"
#define FW_UPDATE_STATUS_DONE \
  "xyz.openbmc_project.Control.Hoth.FirmwareUpdateStatus.Done"
#define FW_UPDATE_STATUS_ERROR \
  "xyz.openbmc_project.Control.Hoth.FirmwareUpdateStatus.Error"

struct libhoth_dbus_device {
  // A handle to the system bus.
  sd_bus* bus;

  // A pending D-Bus host command request.
  sd_bus_message* request;

  char* service;

  char* object;
};

static libhoth_error send(struct libhoth_device* dev, const void* request,
                          size_t request_size) {
  struct libhoth_dbus_device* ctx = (struct libhoth_dbus_device*)dev->user_ctx;

  if (ctx->request) {
    // Clear the pending request because we can't have more than one.
    sd_bus_message_unref(ctx->request);
    ctx->request = NULL;
  }

  sd_bus_message* message = NULL;

  // Create a D-Bus message for our host command request.
  int rv = sd_bus_message_new_method_call(ctx->bus, &message, ctx->service,
                                          ctx->object, HOTHD_INTERFACE,
                                          SEND_HOST_CMD_METHOD);
  if (rv < 0) {
    fprintf(stderr, "Failed to create D-Bus message: %s\n", strerror(-rv));
    goto cleanup;
  }

  // Copy the host command request bytes into the D-Bus message.
  rv = sd_bus_message_append_array(message, 'y', request, request_size);
  if (rv < 0) {
    fprintf(stderr, "Failed to copy request bytes into D-Bus message: %s\n",
            strerror(-rv));
    goto cleanup;
  }

  // Record the pending request.
  ctx->request = message;
  return HOTH_SUCCESS;

cleanup:
  sd_bus_message_unref(message);
  return dbus_err_posix(-rv);
}

static libhoth_error receive(struct libhoth_device* dev, void* response,
                             size_t max_response_size, size_t* actual_size,
                             int timeout_ms) {
  struct libhoth_dbus_device* ctx = (struct libhoth_dbus_device*)dev->user_ctx;
  sd_bus_error error = SD_BUS_ERROR_NULL;
  sd_bus_message* reply = NULL;
  libhoth_error rc = HOTH_SUCCESS;

  if (!ctx->request) {
    fprintf(stderr,
            "Can't receive a response because there's no pending request.\n");
    rc = dbus_err_libhoth(LIBHOTH_ERR_FAIL);
    goto cleanup;
  }

  // Send the pending host command request.
  uint64_t timeout_usec =
      timeout_ms > 0 ? (uint64_t)timeout_ms * 1000ULL : 0ULL;
  int rv = sd_bus_call(ctx->bus, ctx->request, timeout_usec, &error, &reply);
  if (rv < 0) {
    fprintf(stderr, "D-Bus call failed: %s\n", error.message);
    rc = dbus_err_posix(-rv);
    goto cleanup;
  }

  // Read out host command response bytes.
  const void* buf = NULL;
  size_t size = 0;
  rv = sd_bus_message_read_array(reply, 'y', &buf, &size);
  if (rv < 0) {
    fprintf(stderr, "Failed to read response array: %s\n", strerror(-rv));
    rc = dbus_err_posix(-rv);
    goto cleanup;
  }

  if (size > max_response_size) {
    fprintf(stderr, "response size (%ld) greater than max allowed size (%ld)\n",
            size, max_response_size);
    rc = dbus_err_libhoth(LIBHOTH_ERR_RESPONSE_BUFFER_OVERFLOW);
    goto cleanup;
  }

  if (actual_size) {
    *actual_size = size;
  }

  // `buf` is reference to a byte array inside of `reply`.
  // `reply` deallocates when this function ends.
  // We need to copy the response bytes out.
  memcpy(response, buf, size);

cleanup:
  sd_bus_message_unref(reply);
  sd_bus_error_free(&error);
  sd_bus_message_unref(ctx->request);
  ctx->request = NULL;
  return rc;
}

static libhoth_error dbus_close(struct libhoth_device* dev) {
  struct libhoth_dbus_device* ctx = (struct libhoth_dbus_device*)dev->user_ctx;

  free(ctx->object);
  ctx->object = NULL;

  free(ctx->service);
  ctx->service = NULL;

  sd_bus_message_unref(ctx->request);
  ctx->request = NULL;

  sd_bus_unref(ctx->bus);
  ctx->bus = NULL;

  free(ctx);
  dev->user_ctx = NULL;

  return HOTH_SUCCESS;
}

static libhoth_error claim(struct libhoth_device* dev) {
  // no-op
  return HOTH_SUCCESS;
}

static libhoth_error release(struct libhoth_device* dev) {
  // no-op
  return HOTH_SUCCESS;
}

static libhoth_error reconnect(struct libhoth_device* dev) {
  // no-op
  return HOTH_SUCCESS;
}

static uint64_t dbus_monotonic_ms(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
    return 0;
  }
  return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

static int query_hothd_uid_gid(struct libhoth_dbus_device* ctx, uid_t* out_uid,
                               gid_t* out_gid) {
  sd_bus_creds* creds = NULL;
  int rv = sd_bus_get_name_creds(
      ctx->bus, ctx->service,
      SD_BUS_CREDS_EUID | SD_BUS_CREDS_EGID | SD_BUS_CREDS_PID, &creds);
  if (rv < 0) {
    return rv;
  }

  uid_t uid = (uid_t)-1;
  gid_t gid = (gid_t)-1;
  int have_uid = (sd_bus_creds_get_euid(creds, &uid) >= 0);
  int have_gid = (sd_bus_creds_get_egid(creds, &gid) >= 0);

  if (!have_uid || !have_gid) {
    pid_t pid = 0;
    if (sd_bus_creds_get_pid(creds, &pid) >= 0 && pid > 0) {
      char proc_dir[64];
      struct stat st;
      snprintf(proc_dir, sizeof(proc_dir), "/proc/%d", (int)pid);
      if (stat(proc_dir, &st) == 0) {
        if (!have_uid) {
          uid = st.st_uid;
          have_uid = 1;
        }
        if (!have_gid) {
          gid = st.st_gid;
          have_gid = 1;
        }
      }
    }
  }

  sd_bus_creds_unref(creds);
  if (!have_uid || !have_gid) {
    return -ENODATA;
  }
  *out_uid = uid;
  *out_gid = gid;
  return 0;
}

// Polls GetSendPayloadStatus until Done/Error or timeout_sec elapses.
// Returns 0 for Done (or None when allow_none is true), 1 for Error,
// -ETIMEDOUT on overall timeout, or negative errno.
static int wait_send_payload_status(struct libhoth_dbus_device* ctx,
                                    uint32_t timeout_sec, bool allow_none) {
  uint64_t deadline = dbus_monotonic_ms() + (uint64_t)timeout_sec * 1000ULL;
  for (;;) {
    sd_bus_error error = SD_BUS_ERROR_NULL;
    sd_bus_message* reply = NULL;
    int rv =
        sd_bus_call_method(ctx->bus, ctx->service, ctx->object, HOTHD_INTERFACE,
                           GET_SEND_PAYLOAD_STATUS_METHOD, &error, &reply, "");
    if (rv < 0) {
      sd_bus_error_free(&error);
      sd_bus_message_unref(reply);
      if (rv == -ETIMEDOUT && dbus_monotonic_ms() < deadline) {
        // A single D-Bus poll timed out (default 25 s) while hothd's event
        // loop was busy; keep polling until the overall deadline expires.
        continue;
      }
      return rv;
    }
    const char* status_str = NULL;
    rv = sd_bus_message_read(reply, "s", &status_str);
    if (rv < 0 || status_str == NULL) {
      sd_bus_error_free(&error);
      sd_bus_message_unref(reply);
      return rv < 0 ? rv : -EIO;
    }

    int done = -1;
    if (strcmp(status_str, FW_UPDATE_STATUS_DONE) == 0 ||
        (allow_none && strcmp(status_str, FW_UPDATE_STATUS_NONE) == 0)) {
      done = 0;
    } else if (strcmp(status_str, FW_UPDATE_STATUS_ERROR) == 0) {
      done = 1;
    } else if (strcmp(status_str, FW_UPDATE_STATUS_IN_PROGRESS) != 0) {
      fprintf(stderr, "Unexpected GetSendPayloadStatus: %s\n", status_str);
      done = 1;
    }

    sd_bus_error_free(&error);
    sd_bus_message_unref(reply);

    if (done >= 0) {
      return done;
    }
    if (dbus_monotonic_ms() >= deadline) {
      return -ETIMEDOUT;
    }
    struct timespec poll_delay = {.tv_sec = 0, .tv_nsec = 250000000L};
    nanosleep(&poll_delay, NULL);
  }
}

static bool fd_readable_by(int fd, uid_t uid, gid_t gid) {
  struct stat st;
  if (fstat(fd, &st) != 0) {
    return false;
  }
  if (uid == 0) {
    return true;
  }
  if ((st.st_mode & S_IROTH) != 0) {
    return true;
  }
  if (st.st_uid == uid && (st.st_mode & S_IRUSR) != 0) {
    return true;
  }
  if (st.st_gid == gid && (st.st_mode & S_IRGRP) != 0) {
    return true;
  }
  return false;
}

static libhoth_error dbus_transfer_payload_fd(struct libhoth_device* dev,
                                              const char* method_name, int fd,
                                              size_t image_size,
                                              uint32_t timeout_sec) {
  (void)image_size;
  struct libhoth_dbus_device* ctx = (struct libhoth_dbus_device*)dev->user_ctx;
  if (ctx == NULL || ctx->bus == NULL || fd < 0) {
    return dbus_err_libhoth(LIBHOTH_ERR_INVALID_PARAMETER);
  }
  if (timeout_sec == 0) {
    timeout_sec = 900;
  }

  uid_t hothd_uid = 0;
  gid_t hothd_gid = 0;
  int rv = query_hothd_uid_gid(ctx, &hothd_uid, &hothd_gid);
  if (rv < 0) {
    return LIBHOTH_ERR_CONSTRUCT(HOTH_CTX_CMD_EXEC, HOTH_HOST_SPACE_POSIX,
                                 ENOTSUP);
  }
  if (!fd_readable_by(fd, hothd_uid, hothd_gid)) {
    return LIBHOTH_ERR_CONSTRUCT(HOTH_CTX_CMD_EXEC, HOTH_HOST_SPACE_POSIX,
                                 EACCES);
  }

  // Drain any stale async status before invoking the payload method.
  (void)wait_send_payload_status(ctx, 10, /*allow_none=*/true);

  pid_t holder_pid = -1;
  int hold_pipe[2] = {-1, -1};
  char proc_path[64];

  if (geteuid() == hothd_uid) {
    snprintf(proc_path, sizeof(proc_path), "/proc/%d/fd/%d", (int)getpid(), fd);
  } else if (geteuid() == 0) {
    int ready_pipe[2] = {-1, -1};
    if (pipe(hold_pipe) != 0) {
      return LIBHOTH_ERR_CONSTRUCT(HOTH_CTX_CMD_EXEC, HOTH_HOST_SPACE_POSIX,
                                   errno ? errno : EIO);
    }
    if (pipe(ready_pipe) != 0) {
      close(hold_pipe[0]);
      close(hold_pipe[1]);
      return LIBHOTH_ERR_CONSTRUCT(HOTH_CTX_CMD_EXEC, HOTH_HOST_SPACE_POSIX,
                                   errno ? errno : EIO);
    }
    fflush(NULL);
    pid_t pid = fork();
    if (pid < 0) {
      int errnum = errno ? errno : EAGAIN;
      close(hold_pipe[0]);
      close(hold_pipe[1]);
      close(ready_pipe[0]);
      close(ready_pipe[1]);
      return LIBHOTH_ERR_CONSTRUCT(HOTH_CTX_CMD_EXEC, HOTH_HOST_SPACE_POSIX,
                                   errnum);
    }
    if (pid == 0) {
      // Zero-copy FD holder running as hothd's UID/GID so hothd can traverse
      // /proc/<holder_pid>/fd/<fd> across mount namespaces (e.g. an isolated
      // update chroot).
      (void)prctl(PR_SET_PDEATHSIG, SIGKILL);
      close(hold_pipe[1]);
      close(ready_pipe[0]);
      (void)setgroups(0, NULL);
      if (setgid(hothd_gid) != 0 || setuid(hothd_uid) != 0) {
        _exit(126);
      }
      // Restore procfs ownership of /proc/self/fd/ to hothd_uid after setuid.
      if (prctl(PR_SET_DUMPABLE, 1) != 0) {
        _exit(125);
      }
      char ready = 'R';
      if (write(ready_pipe[1], &ready, 1) != 1) {
        _exit(124);
      }
      close(ready_pipe[1]);
      char buf[16];
      for (;;) {
        ssize_t n = read(hold_pipe[0], buf, sizeof(buf));
        if (n < 0 && errno == EINTR) {
          continue;
        }
        if (n <= 0) {
          break;
        }
      }
      _exit(0);
    }
    holder_pid = pid;
    close(hold_pipe[0]);
    hold_pipe[0] = -1;
    close(ready_pipe[1]);
    ready_pipe[1] = -1;

    char ready = 0;
    ssize_t n;
    do {
      n = read(ready_pipe[0], &ready, 1);
    } while (n < 0 && errno == EINTR);
    close(ready_pipe[0]);
    if (n != 1 || ready != 'R') {
      close(hold_pipe[1]);
      (void)waitpid(holder_pid, NULL, 0);
      return LIBHOTH_ERR_CONSTRUCT(HOTH_CTX_CMD_EXEC, HOTH_HOST_SPACE_POSIX,
                                   EACCES);
    }
    snprintf(proc_path, sizeof(proc_path), "/proc/%d/fd/%d", (int)holder_pid,
             fd);
  } else {
    return LIBHOTH_ERR_CONSTRUCT(HOTH_CTX_CMD_EXEC, HOTH_HOST_SPACE_POSIX,
                                 EACCES);
  }

  libhoth_error result = HOTH_SUCCESS;
  sd_bus_error error = SD_BUS_ERROR_NULL;
  sd_bus_message* reply = NULL;
  rv = sd_bus_call_method(ctx->bus, ctx->service, ctx->object, HOTHD_INTERFACE,
                          method_name, &error, &reply, "s", proc_path);
  if (rv < 0) {
    fprintf(stderr, "D-Bus %s(%s) failed: %s\n", method_name, proc_path,
            error.message ? error.message : strerror(-rv));
    // ENOTSUP allows auto mode to fall back cleanly before any flash write.
    result = LIBHOTH_ERR_CONSTRUCT(HOTH_CTX_CMD_EXEC, HOTH_HOST_SPACE_POSIX,
                                   ENOTSUP);
  }
  sd_bus_error_free(&error);
  sd_bus_message_unref(reply);

  if (result == HOTH_SUCCESS) {
    int wait_rv = wait_send_payload_status(ctx, timeout_sec,
                                           /*allow_none=*/false);
    if (wait_rv == 0) {
      result = HOTH_SUCCESS;
    } else if (wait_rv == -ETIMEDOUT) {
      fprintf(stderr, "D-Bus %s timed out after %u s\n", method_name,
              timeout_sec);
      result = LIBHOTH_ERR_CONSTRUCT(HOTH_CTX_CMD_EXEC, HOTH_HOST_SPACE_LIBHOTH,
                                     LIBHOTH_ERR_TIMEOUT);
    } else {
      fprintf(stderr, "D-Bus %s failed during transfer (rv=%d)\n", method_name,
              wait_rv);
      result = LIBHOTH_ERR_CONSTRUCT(HOTH_CTX_CMD_EXEC, HOTH_HOST_SPACE_LIBHOTH,
                                     LIBHOTH_ERR_FAIL);
    }
  }

  if (hold_pipe[1] >= 0) {
    close(hold_pipe[1]);
  }
  if (holder_pid > 0) {
    while (waitpid(holder_pid, NULL, 0) < 0 && errno == EINTR) {
    }
  }
  return result;
}

static libhoth_error dbus_send_payload_fd(struct libhoth_device* dev, int fd,
                                          size_t image_size,
                                          uint32_t timeout_sec) {
  return dbus_transfer_payload_fd(dev, SEND_PAYLOAD_METHOD, fd, image_size,
                                  timeout_sec);
}

char* with_hoth_id(const char* base, char delimiter, const char* hoth_id) {
  size_t base_len = strlen(base);
  size_t hoth_id_len = strlen(hoth_id);

  // base + delimiter + hoth_id + NULL TERMINATOR
  char* ret = calloc(base_len + 1 + hoth_id_len + 1, sizeof(char));
  if (ret == NULL) {
    return NULL;
  }

  strcpy(ret, base);

  if (hoth_id_len == 0) {
    // Nothing to append.
    return ret;
  }

  // Append delimiter and hoth_id.
  ret[base_len] = delimiter;
  strcpy(ret + base_len + 1, hoth_id);
  return ret;
}

libhoth_error libhoth_dbus_open(
    const struct libhoth_dbus_device_init_options* options,
    struct libhoth_device** out) {
  *out = NULL;

  if (!options || !options->hoth_id || !out) {
    return dbus_err_libhoth(LIBHOTH_ERR_INVALID_PARAMETER);
  }

  sd_bus* bus = NULL;
  struct libhoth_device* dev = NULL;
  struct libhoth_dbus_device* dbus_dev = NULL;
  char* service = NULL;
  char* object = NULL;
  libhoth_error status = HOTH_SUCCESS;

  int rv = sd_bus_open_system(&bus);
  if (rv < 0) {
    fprintf(stderr, "Failed to connect to system bus: %s\n", strerror(-rv));
    status = dbus_err_posix(-rv);
    goto cleanup;
  }

  dev = calloc(1, sizeof(struct libhoth_device));
  if (dev == NULL) {
    status = dbus_err_libhoth(LIBHOTH_ERR_MALLOC_FAILED);
    goto cleanup;
  }

  dbus_dev = calloc(1, sizeof(struct libhoth_dbus_device));
  if (dbus_dev == NULL) {
    status = dbus_err_libhoth(LIBHOTH_ERR_MALLOC_FAILED);
    goto cleanup;
  }

  service = with_hoth_id(HOTHD_SERVICE, '.', options->hoth_id);
  if (service == NULL) {
    status = dbus_err_libhoth(LIBHOTH_ERR_MALLOC_FAILED);
    goto cleanup;
  }

  object = with_hoth_id(HOTHD_OBJECT, '/', options->hoth_id);
  if (object == NULL) {
    status = dbus_err_libhoth(LIBHOTH_ERR_MALLOC_FAILED);
    goto cleanup;
  }

  dbus_dev->bus = bus;
  dbus_dev->service = service;
  dbus_dev->object = object;

  dev->send = send;
  dev->receive = receive;
  dev->close = dbus_close;
  dev->claim = claim;
  dev->release = release;
  dev->reconnect = reconnect;
  dev->send_payload_fd = dbus_send_payload_fd;
  dev->user_ctx = dbus_dev;

  *out = dev;
  return HOTH_SUCCESS;

cleanup:
  free(object);
  free(service);
  free(dbus_dev);
  free(dev);
  sd_bus_unref(bus);
  return status;
}
