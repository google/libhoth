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

#ifndef _LIBHOTH_TRANSPORTS_LIBHOTH_DEVICE_H_
#define _LIBHOTH_TRANSPORTS_LIBHOTH_DEVICE_H_

#include <stddef.h>
#include <stdint.h>

#include "protocol/status.h"

#ifdef __cplusplus
extern "C" {
#endif

// Legacy host command buffer size, used for chunked protocols.
#define LIBHOTH_MAILBOX_SIZE 1024
// Maximum host command buffer size supported by any target (e.g. OpenTitan).
#define LIBHOTH_MAX_MAILBOX_SIZE 6144
#define LIBHOTH_REBOOT_DELAY_MS 1000

struct libhoth_device {
  libhoth_error (*send)(struct libhoth_device* dev, const void* request,
                        size_t request_size);
  libhoth_error (*receive)(struct libhoth_device* dev, void* response,
                           size_t max_response_size, size_t* actual_size,
                           int timeout_ms);
  libhoth_error (*close)(struct libhoth_device* dev);
  libhoth_error (*claim)(struct libhoth_device* dev);
  libhoth_error (*release)(struct libhoth_device* dev);
  libhoth_error (*reconnect)(struct libhoth_device* dev);

  // Optional transport-accelerated bulk payload write from an open read-only
  // file descriptor (e.g. hothd's D-Bus SendPayload over /proc/<pid>/fd/<fd>).
  // NULL when the transport only supports chunked host commands.
  libhoth_error (*send_payload_fd)(struct libhoth_device* dev, int fd,
                                   size_t image_size, uint32_t timeout_sec);

  void* user_ctx;
};

// Request is a buffer containing the EC request header and trailing payload.
// This function is not thread-safe. In multi-threaded contexts, callers must
// ensure libhoth_send_request() and libhoth_receive_response() occur
// atomically (with respect to other calls to those functions).
libhoth_error libhoth_send_request(struct libhoth_device* dev,
                                   const void* request, size_t request_size);

// Response is a buffer where the EC response header and trailing payload will
// be written. Errors if libhoth_send_request() wasn't called previously.
// Returns LIBHOTH_ERR_TIMEOUT if the response is not ready by the
// specified timeout, and the user can call again later. If timeout_ms is zero,
// returns immediately.
// This function is not thread-safe. In multi-threaded contexts, callers must
// ensure libhoth_send_request() and libhoth_receive_response() occur
// atomically (with respect to other calls to those functions).
libhoth_error libhoth_receive_response(struct libhoth_device* dev,
                                       void* response, size_t max_response_size,
                                       size_t* actual_size, int timeout_ms);

libhoth_error libhoth_device_reconnect(struct libhoth_device* dev);

libhoth_error libhoth_device_close(struct libhoth_device* dev);

// Try to claim `dev`. If `dev` is already claimed, then try to claim later by
// waiting an exponentially backed off amount of time.
libhoth_error libhoth_claim_device(struct libhoth_device* dev,
                                   uint32_t timeout_us);

libhoth_error libhoth_release_device(struct libhoth_device* dev);

#ifdef __cplusplus
}
#endif

#endif  // _LIBHOTH_TRANSPORTS_LIBHOTH_DEVICE_H_
