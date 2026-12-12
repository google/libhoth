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

#include "protocol/opentitan_boot_svc.h"

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <cstdint>
#include <cstring>

#include "protocol/host_cmd.h"
#include "protocol/status.h"
#include "protocol/test/libhoth_device_mock.h"
#include "transports/libhoth_device.h"

using ::testing::_;
using ::testing::DoAll;
using ::testing::Return;

namespace {

// Builds a boot services message with a two-word payload, as ROM_EXT writes
// it. The digest is left zero: libhoth does not check it.
struct opentitan_boot_svc_msg MakeBootSvcMsg(uint32_t type, uint32_t word0,
                                             uint32_t word1) {
  struct opentitan_boot_svc_msg msg = {};
  msg.header.identifier = OPENTITAN_BOOT_SVC_IDENTIFIER;
  msg.header.type = type;
  msg.header.length = OPENTITAN_BOOT_SVC_HEADER_SIZE + 2 * sizeof(uint32_t);
  msg.data[0] = word0;
  msg.data[1] = word1;
  return msg;
}

struct opentitan_boot_svc_msg MakeMauvResultMsg(uint32_t floor,
                                                uint32_t status) {
  return MakeBootSvcMsg(OPENTITAN_BOOT_SVC_TYPE_MIN_BL0_SEC_VER_RES, floor,
                        status);
}

}  // namespace

TEST_F(LibHothTest, get_boot_svc_msg_returns_raw_message) {
  struct opentitan_boot_svc_msg mock_response = MakeMauvResultMsg(7, 0x739);
  // Bytes past `length` are returned unchanged too.
  mock_response.data[OPENTITAN_BOOT_SVC_DATA_WORDS - 1] = 0xdeadbeef;

  size_t request_size = 0;
  EXPECT_CALL(mock_, send(_, UsesCommand(HOTH_OPENTITAN_GET_BOOT_SVC_MSG), _))
      .WillOnce([&](struct libhoth_device*, const void*, size_t size) {
        request_size = size;
        return LIBHOTH_OK;
      });
  EXPECT_CALL(mock_, receive)
      .WillOnce(DoAll(CopyResp(&mock_response, sizeof(mock_response)),
                      Return(LIBHOTH_OK)));

  struct opentitan_boot_svc_msg msg = {};
  EXPECT_EQ(libhoth_opentitan_get_boot_svc_msg(&hoth_dev_, &msg), HOTH_SUCCESS);
  // The request has a header and no body.
  EXPECT_EQ(request_size, sizeof(struct hoth_host_request));
  EXPECT_EQ(std::memcmp(&msg, &mock_response, sizeof(msg)), 0);
}

TEST_F(LibHothTest, get_boot_svc_msg_rejects_short_reply) {
  struct opentitan_boot_svc_msg mock_response = MakeMauvResultMsg(7, 0x739);
  EXPECT_CALL(mock_, send(_, UsesCommand(HOTH_OPENTITAN_GET_BOOT_SVC_MSG), _))
      .WillOnce(Return(LIBHOTH_OK));
  EXPECT_CALL(mock_, receive)
      .WillOnce(DoAll(CopyResp(&mock_response, sizeof(mock_response) - 4),
                      Return(LIBHOTH_OK)));

  struct opentitan_boot_svc_msg msg = {};
  msg.header.type = 0x1234;
  EXPECT_EQ(libhoth_opentitan_get_boot_svc_msg(&hoth_dev_, &msg),
            LIBHOTH_ERR_CONSTRUCT(HOTH_CTX_CMD_EXEC, HOTH_HOST_SPACE_LIBHOTH,
                                  LIBHOTH_ERR_FAIL));
  // `msg` is left untouched on error.
  EXPECT_EQ(msg.header.type, 0x1234u);
}

TEST_F(LibHothTest, get_boot_svc_msg_reports_device_failure) {
  const libhoth_error dev_err = LIBHOTH_ERR_CONSTRUCT(
      HOTH_CTX_CMD_EXEC, HOTH_HOST_SPACE_LIBHOTH, LIBHOTH_ERR_FAIL);
  EXPECT_CALL(mock_, send(_, UsesCommand(HOTH_OPENTITAN_GET_BOOT_SVC_MSG), _))
      .WillOnce(Return(dev_err));

  struct opentitan_boot_svc_msg msg = {};
  EXPECT_EQ(libhoth_opentitan_get_boot_svc_msg(&hoth_dev_, &msg), dev_err);
}

TEST_F(LibHothTest, get_boot_svc_msg_rejects_null) {
  EXPECT_CALL(mock_, send).Times(0);
  EXPECT_EQ(libhoth_opentitan_get_boot_svc_msg(&hoth_dev_, nullptr),
            LIBHOTH_ERR_CONSTRUCT(HOTH_CTX_CMD_EXEC, HOTH_HOST_SPACE_LIBHOTH,
                                  LIBHOTH_ERR_INVALID_PARAMETER));
}

TEST_F(LibHothTest, parse_mauv_result_applied) {
  const struct opentitan_boot_svc_msg msg =
      MakeMauvResultMsg(7, OPENTITAN_ROM_ERROR_OK);
  struct opentitan_mauv_result result = {};
  ASSERT_TRUE(libhoth_opentitan_parse_mauv_result(&msg, &result));
  EXPECT_EQ(result.min_bl0_sec_ver, 7u);
  EXPECT_EQ(result.status, static_cast<uint32_t>(OPENTITAN_ROM_ERROR_OK));
}

TEST_F(LibHothTest, parse_mauv_result_refused) {
  const struct opentitan_boot_svc_msg msg =
      MakeMauvResultMsg(3, OPENTITAN_ROM_ERROR_BOOT_SVC_BAD_SEC_VER);
  struct opentitan_mauv_result result = {};
  ASSERT_TRUE(libhoth_opentitan_parse_mauv_result(&msg, &result));
  EXPECT_EQ(result.min_bl0_sec_ver, 3u);
  EXPECT_EQ(result.status,
            static_cast<uint32_t>(OPENTITAN_ROM_ERROR_BOOT_SVC_BAD_SEC_VER));
}

TEST_F(LibHothTest, parse_mauv_result_rejects_other_messages) {
  struct opentitan_mauv_result result = {};

  // Our request, not yet handled by ROM_EXT.
  struct opentitan_boot_svc_msg msg =
      MakeBootSvcMsg(OPENTITAN_BOOT_SVC_TYPE_MIN_BL0_SEC_VER_REQ, 7, 0);
  msg.header.length = OPENTITAN_BOOT_SVC_HEADER_SIZE + sizeof(uint32_t);
  EXPECT_FALSE(libhoth_opentitan_parse_mauv_result(&msg, &result));

  // Another response type.
  msg = MakeBootSvcMsg(0x12345678, 7, OPENTITAN_ROM_ERROR_OK);
  EXPECT_FALSE(libhoth_opentitan_parse_mauv_result(&msg, &result));

  // No "BSVC" identifier: the slot is empty or invalid.
  msg = MakeMauvResultMsg(7, OPENTITAN_ROM_ERROR_OK);
  msg.header.identifier = 0;
  EXPECT_FALSE(libhoth_opentitan_parse_mauv_result(&msg, &result));

  // Wrong length.
  msg = MakeMauvResultMsg(7, OPENTITAN_ROM_ERROR_OK);
  msg.header.length = OPENTITAN_BOOT_SVC_HEADER_SIZE + 4;
  EXPECT_FALSE(libhoth_opentitan_parse_mauv_result(&msg, &result));
  msg.header.length = OPENTITAN_BOOT_SVC_MSG_SIZE;
  EXPECT_FALSE(libhoth_opentitan_parse_mauv_result(&msg, &result));

  EXPECT_FALSE(libhoth_opentitan_parse_mauv_result(nullptr, &result));
  EXPECT_FALSE(libhoth_opentitan_parse_mauv_result(&msg, nullptr));
}
