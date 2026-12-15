#include "protocol/test/libhoth_device_mock.h"

#include <cstring>

static libhoth_error send(struct libhoth_device* dev, const void* request,
                          size_t request_size) {
  LibHothDeviceMock* mock = (LibHothDeviceMock*)dev->user_ctx;
  return mock->send(dev, request, request_size);
}

static libhoth_error receive(struct libhoth_device* dev, void* response,
                             size_t max_response_size, size_t* actual_size,
                             int timeout_ms) {
  LibHothDeviceMock* mock = (LibHothDeviceMock*)dev->user_ctx;
  return mock->receive(dev, response, max_response_size, actual_size,
                       timeout_ms);
}

static libhoth_error reconnect(struct libhoth_device* dev) {
  LibHothDeviceMock* mock = (LibHothDeviceMock*)dev->user_ctx;
  return mock->reconnect(dev);
}

LibHothTest::LibHothTest() {
  std::memset(&hoth_dev_, 0, sizeof(hoth_dev_));
  hoth_dev_.user_ctx = &mock_;
  hoth_dev_.send = send;
  hoth_dev_.receive = receive;
  hoth_dev_.reconnect = reconnect;

  // protocol operations should never touch these
  hoth_dev_.close = nullptr;
  hoth_dev_.claim = nullptr;
  hoth_dev_.release = nullptr;
}
