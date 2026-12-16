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

#include "transports/libhoth_usb.h"

#include <gtest/gtest.h>
#include <libusb.h>
#include <unistd.h>

#include <cstdint>
#include <cstring>
#include <deque>

#include "protocol/status.h"
#include "transports/libhoth_device.h"
#include "transports/libhoth_usb_device.h"

namespace {

constexpr uint16_t kHothVendorId = 0x18d1;
constexpr uint16_t kHothEProductId = 0x023b;
constexpr uint8_t kBusNumber = 1;
constexpr uint8_t kPortPath[3] = {1, 2, 3};

struct FakeUsbState {
  int fake_ctx_storage = 0;
  int fake_dev_storage = 0;
  int fake_handle_storage = 0;
  libusb_context* fake_ctx =
      reinterpret_cast<libusb_context*>(&fake_ctx_storage);
  libusb_device* fake_dev = reinterpret_cast<libusb_device*>(&fake_dev_storage);
  libusb_device_handle* fake_handle =
      reinterpret_cast<libusb_device_handle*>(&fake_handle_storage);

  libusb_device* present_list[2] = {fake_dev, nullptr};
  libusb_device* empty_list[1] = {nullptr};

  struct libusb_endpoint_descriptor endpoints[2]{};
  struct libusb_interface_descriptor altsetting{};
  struct libusb_interface iface{};
  struct libusb_config_descriptor config{};

  bool default_device_present = true;
  std::deque<bool> device_present_seq;

  int default_config_result = LIBUSB_SUCCESS;
  std::deque<int> config_results;

  uint8_t default_num_endpoints = 2;
  std::deque<uint8_t> num_endpoints_seq;

  int default_open_result = LIBUSB_SUCCESS;
  std::deque<int> open_results;

  int default_claim_result = LIBUSB_SUCCESS;
  std::deque<int> claim_results;

  uint64_t now_ms = 0;
  int get_device_list_calls = 0;
  int open_calls = 0;
  int claim_calls = 0;
  int close_calls = 0;
  int active_refs = 0;

  FakeUsbState() {
    endpoints[0].bEndpointAddress = LIBUSB_ENDPOINT_IN | 0x01;
    endpoints[0].bmAttributes = LIBUSB_TRANSFER_TYPE_BULK;
    endpoints[0].wMaxPacketSize = 64;
    endpoints[1].bEndpointAddress = LIBUSB_ENDPOINT_OUT | 0x02;
    endpoints[1].bmAttributes = LIBUSB_TRANSFER_TYPE_BULK;
    endpoints[1].wMaxPacketSize = 64;

    altsetting.bInterfaceClass = LIBHOTH_USB_INTERFACE_CLASS;
    altsetting.bInterfaceSubClass = LIBHOTH_USB_MAILBOX_INTERFACE_SUBCLASS;
    altsetting.bInterfaceProtocol = LIBHOTH_USB_MAILBOX_INTERFACE_PROTOCOL;
    altsetting.bNumEndpoints = 2;
    altsetting.endpoint = endpoints;

    iface.altsetting = &altsetting;
    iface.num_altsetting = 1;

    config.bNumInterfaces = 1;
    config.interface = &iface;
  }

  template <typename T>
  static T PopOrDefault(std::deque<T>& q, T default_val) {
    if (q.empty()) {
      return default_val;
    }
    T val = q.front();
    q.pop_front();
    return val;
  }
};

FakeUsbState* g_usb_state = nullptr;

extern "C" {

uint64_t __real_libhoth_get_monotonic_ms(void);
int __real_usleep(useconds_t usec);

ssize_t __wrap_libusb_get_device_list(libusb_context* ctx,
                                      libusb_device*** list) {
  (void)ctx;
  g_usb_state->get_device_list_calls++;
  bool present = FakeUsbState::PopOrDefault(
      g_usb_state->device_present_seq, g_usb_state->default_device_present);
  if (present) {
    *list = g_usb_state->present_list;
    return 1;
  }
  *list = g_usb_state->empty_list;
  return 0;
}

void __wrap_libusb_free_device_list(libusb_device** list, int unref_devices) {
  (void)list;
  (void)unref_devices;
}

uint8_t __wrap_libusb_get_bus_number(libusb_device* dev) {
  (void)dev;
  return kBusNumber;
}

int __wrap_libusb_get_port_numbers(libusb_device* dev, uint8_t* port_numbers,
                                   int port_numbers_len) {
  (void)dev;
  if (port_numbers_len < static_cast<int>(sizeof(kPortPath))) {
    return LIBUSB_ERROR_OVERFLOW;
  }
  std::memcpy(port_numbers, kPortPath, sizeof(kPortPath));
  return sizeof(kPortPath);
}

int __wrap_libusb_get_device_descriptor(libusb_device* dev,
                                        struct libusb_device_descriptor* desc) {
  (void)dev;
  std::memset(desc, 0, sizeof(*desc));
  desc->idVendor = kHothVendorId;
  desc->idProduct = kHothEProductId;
  return LIBUSB_SUCCESS;
}

libusb_device* __wrap_libusb_ref_device(libusb_device* dev) {
  g_usb_state->active_refs++;
  return dev;
}

void __wrap_libusb_unref_device(libusb_device* dev) {
  (void)dev;
  g_usb_state->active_refs--;
}

int __wrap_libusb_get_active_config_descriptor(
    libusb_device* dev, struct libusb_config_descriptor** config) {
  (void)dev;
  int rc = FakeUsbState::PopOrDefault(g_usb_state->config_results,
                                      g_usb_state->default_config_result);
  if (rc != LIBUSB_SUCCESS) {
    *config = nullptr;
    return rc;
  }
  g_usb_state->altsetting.bNumEndpoints = FakeUsbState::PopOrDefault(
      g_usb_state->num_endpoints_seq, g_usb_state->default_num_endpoints);
  *config = &g_usb_state->config;
  return LIBUSB_SUCCESS;
}

void __wrap_libusb_free_config_descriptor(
    struct libusb_config_descriptor* config) {
  (void)config;
}

int __wrap_libusb_open(libusb_device* dev, libusb_device_handle** dev_handle) {
  (void)dev;
  g_usb_state->open_calls++;
  int rc = FakeUsbState::PopOrDefault(g_usb_state->open_results,
                                      g_usb_state->default_open_result);
  if (rc != LIBUSB_SUCCESS) {
    *dev_handle = nullptr;
    return rc;
  }
  *dev_handle = g_usb_state->fake_handle;
  return LIBUSB_SUCCESS;
}

int __wrap_libusb_claim_interface(libusb_device_handle* dev_handle,
                                  int interface_number) {
  (void)dev_handle;
  (void)interface_number;
  g_usb_state->claim_calls++;
  return FakeUsbState::PopOrDefault(g_usb_state->claim_results,
                                    g_usb_state->default_claim_result);
}

int __wrap_libusb_release_interface(libusb_device_handle* dev_handle,
                                    int interface_number) {
  (void)dev_handle;
  (void)interface_number;
  return LIBUSB_SUCCESS;
}

void __wrap_libusb_close(libusb_device_handle* dev_handle) {
  (void)dev_handle;
  g_usb_state->close_calls++;
}

uint64_t __wrap_libhoth_get_monotonic_ms(void) {
  if (!g_usb_state) {
    return __real_libhoth_get_monotonic_ms();
  }
  return g_usb_state->now_ms;
}

int __wrap_usleep(useconds_t usec) {
  if (!g_usb_state) {
    return __real_usleep(usec);
  }
  g_usb_state->now_ms += (static_cast<uint64_t>(usec) + 999) / 1000;
  return 0;
}

}  // extern "C"

class LibHothUsbReconnectTest : public ::testing::Test {
 protected:
  void SetUp() override {
    g_usb_state = &state_;
    struct libhoth_usb_device_init_options opts = {
        .usb_device = state_.fake_dev,
        .usb_ctx = state_.fake_ctx,
        .prng_seed = 0x12345678,
        .timeout_us = 10000,
    };
    ASSERT_EQ(libhoth_usb_open(&opts, &dev_), HOTH_SUCCESS);
    ASSERT_NE(dev_, nullptr);
    // Reset counters after initial open.
    state_.get_device_list_calls = 0;
    state_.open_calls = 0;
    state_.claim_calls = 0;
    state_.close_calls = 0;
    state_.now_ms = 0;
  }

  void TearDown() override {
    if (dev_ != nullptr) {
      libhoth_device_close(dev_);
      dev_ = nullptr;
    }
    EXPECT_EQ(state_.active_refs, 0);
    g_usb_state = nullptr;
  }

  FakeUsbState state_;
  struct libhoth_device* dev_ = nullptr;
};

// Simulates a post-DFU_COMPLETE USB reset race: libhoth_usb_get_device
// sees a stale/transient sysfs USB node, libusb_open fails with
// LIBUSB_ERROR_NO_DEVICE (-4) while the RoT resets, the device briefly
// disappears from the bus, and then re-enumerates cleanly.
TEST_F(LibHothUsbReconnectTest, ReconnectRetriesAfterTransientNoDeviceOnOpen) {
  state_.device_present_seq = {true, false, true};
  state_.open_results = {LIBUSB_ERROR_NO_DEVICE, LIBUSB_SUCCESS};

  EXPECT_EQ(libhoth_device_reconnect(dev_), HOTH_SUCCESS);
  EXPECT_EQ(state_.get_device_list_calls, 3);
  EXPECT_EQ(state_.open_calls, 2);
  EXPECT_EQ(state_.close_calls, 1);
  auto* usb_dev = static_cast<struct libhoth_usb_device*>(dev_->user_ctx);
  EXPECT_NE(usb_dev->handle, nullptr);
}

// Simulates the device vanishing mid-open during config descriptor lookup or
// interface claim before re-enumerating on the next poll.
TEST_F(LibHothUsbReconnectTest,
       ReconnectRetriesAfterTransientNoDeviceOnConfigDescriptorAndClaim) {
  state_.device_present_seq = {true, true, true};
  state_.config_results = {LIBUSB_ERROR_NO_DEVICE, LIBUSB_SUCCESS,
                           LIBUSB_SUCCESS};
  state_.claim_results = {LIBUSB_ERROR_NO_DEVICE, LIBUSB_SUCCESS};

  EXPECT_EQ(libhoth_device_reconnect(dev_), HOTH_SUCCESS);
  EXPECT_EQ(state_.get_device_list_calls, 3);
  EXPECT_EQ(state_.open_calls, 2);
  EXPECT_EQ(state_.claim_calls, 2);
  EXPECT_EQ(state_.close_calls, 2);
}

// If LIBUSB_ERROR_NO_DEVICE persists for the full 60s window, reconnect must
// time out and return the last error (not HOTH_SUCCESS).
TEST_F(LibHothUsbReconnectTest, ReconnectTimesOutReturningLastError) {
  state_.default_device_present = true;
  state_.default_open_result = LIBUSB_ERROR_NO_DEVICE;

  EXPECT_EQ(libhoth_device_reconnect(dev_),
            LIBHOTH_ERR_CONSTRUCT(HOTH_CTX_USB, HOTH_HOST_SPACE_LIBUSB,
                                  LIBUSB_ERROR_NO_DEVICE));
  EXPECT_GE(state_.now_ms, 60000u);
  EXPECT_GT(state_.open_calls, 1);
  EXPECT_EQ(state_.close_calls, 1);
}

// If the device never reappears, reconnect must wrap the non-libusb
// LIBHOTH_ERR_INTERFACE_NOT_FOUND return code in HOTH_HOST_SPACE_LIBHOTH.
TEST_F(LibHothUsbReconnectTest,
       ReconnectTimesOutWithLibhothSpaceWhenDeviceAbsent) {
  state_.default_device_present = false;

  EXPECT_EQ(libhoth_device_reconnect(dev_),
            LIBHOTH_ERR_CONSTRUCT(HOTH_CTX_USB, HOTH_HOST_SPACE_LIBHOTH,
                                  LIBHOTH_ERR_INTERFACE_NOT_FOUND));
  EXPECT_GE(state_.now_ms, 60000u);
  EXPECT_EQ(state_.open_calls, 0);
}

// A partial mailbox driver open (IN endpoint parsed, OUT endpoint missing)
// leaves ep_in populated in driver_data; reconnect must reset usb_dev so a
// subsequent retry with a valid descriptor succeeds.
TEST_F(LibHothUsbReconnectTest,
       ReconnectResetsUsbDevAfterPartialDriverOpenFailure) {
  state_.num_endpoints_seq = {1, 2};

  EXPECT_EQ(libhoth_device_reconnect(dev_), HOTH_SUCCESS);
  EXPECT_EQ(state_.open_calls, 2);
  EXPECT_EQ(state_.close_calls, 2);
  auto* usb_dev = static_cast<struct libhoth_usb_device*>(dev_->user_ctx);
  EXPECT_NE(usb_dev->handle, nullptr);
}

}  // namespace
