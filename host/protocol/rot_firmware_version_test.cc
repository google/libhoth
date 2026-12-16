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

#include "protocol/rot_firmware_version.h"

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include "test/libhoth_device_mock.h"

using ::testing::_;
using ::testing::DoAll;
using ::testing::Return;
using ::testing::StrEq;

TEST_F(LibHothTest, firmware_version_test) {
  struct hoth_response_get_version exp_ver = {};

  strcpy(exp_ver.version_string_ro, "0.0.343/36e0ecd5 ok");
  strcpy(exp_ver.version_string_rw, "0.6.2024102310/platform ok");
  exp_ver.current_image = 0;

  EXPECT_CALL(mock_, send(_, UsesCommand(HOTH_CMD_GET_VERSION), _))
      .WillOnce(Return(LIBHOTH_OK));

  EXPECT_CALL(mock_, receive)
      .WillOnce(DoAll(CopyResp(&exp_ver, sizeof(exp_ver)), Return(LIBHOTH_OK)));

  struct hoth_response_get_version ver;
  EXPECT_EQ(libhoth_get_rot_fw_version(&hoth_dev_, &ver), HOTH_SUCCESS);

  ASSERT_THAT(exp_ver.version_string_ro, StrEq(ver.version_string_ro));
  ASSERT_THAT(exp_ver.version_string_rw, StrEq(ver.version_string_rw));
  EXPECT_EQ(exp_ver.current_image, ver.current_image);
}

TEST_F(LibHothTest, firmware_version_null_param_test) {
  libhoth_error err = libhoth_get_rot_fw_version(&hoth_dev_, nullptr);
  EXPECT_NE(err, HOTH_SUCCESS);
  EXPECT_EQ(LIBHOTH_ERR_GET_CTX(err), HOTH_CTX_CMD_EXEC);
  EXPECT_EQ(LIBHOTH_ERR_GET_SPACE(err), HOTH_HOST_SPACE_LIBHOTH);
  EXPECT_EQ(LIBHOTH_ERR_GET_CODE(err), LIBHOTH_ERR_INVALID_PARAMETER);
}

TEST_F(LibHothTest, app_version_success_test) {
  struct hoth_response_get_app_version exp_ver = {};
  exp_ver.variant = 36;
  exp_ver.epoch = 1;
  exp_ver.major = 7;
  exp_ver.minor = 2026120311;
  exp_ver.timestamp = 0x123456789ABCDEF0ULL;

  EXPECT_CALL(mock_,
              send(_,
                   UsesCommandWithVersion(HOTH_CMD_BOARD_SPECIFIC_BASE +
                                              HOTH_PRV_CMD_HOTH_GET_APP_VERSION,
                                          0),
                   sizeof(struct hoth_host_request)))
      .WillOnce(Return(LIBHOTH_OK));

  EXPECT_CALL(mock_, receive)
      .WillOnce(DoAll(CopyResp(&exp_ver, sizeof(exp_ver)), Return(LIBHOTH_OK)));

  struct hoth_response_get_app_version ver = {};
  EXPECT_EQ(libhoth_get_app_version(&hoth_dev_, &ver), HOTH_SUCCESS);

  EXPECT_EQ(ver.variant, exp_ver.variant);
  EXPECT_EQ(ver.epoch, exp_ver.epoch);
  EXPECT_EQ(ver.major, exp_ver.major);
  EXPECT_EQ(ver.minor, exp_ver.minor);
  EXPECT_EQ(ver.timestamp, exp_ver.timestamp);
}

TEST_F(LibHothTest, app_version_null_param_test) {
  libhoth_error err = libhoth_get_app_version(&hoth_dev_, nullptr);
  EXPECT_NE(err, HOTH_SUCCESS);
  EXPECT_EQ(LIBHOTH_ERR_GET_CTX(err), HOTH_CTX_CMD_EXEC);
  EXPECT_EQ(LIBHOTH_ERR_GET_SPACE(err), HOTH_HOST_SPACE_LIBHOTH);
  EXPECT_EQ(LIBHOTH_ERR_GET_CODE(err), LIBHOTH_ERR_INVALID_PARAMETER);
}

TEST_F(LibHothTest, app_version_null_device_test) {
  struct hoth_response_get_app_version ver = {};
  libhoth_error err = libhoth_get_app_version(nullptr, &ver);
  EXPECT_NE(err, HOTH_SUCCESS);
  EXPECT_EQ(LIBHOTH_ERR_GET_CTX(err), HOTH_CTX_CMD_EXEC);
  EXPECT_EQ(LIBHOTH_ERR_GET_SPACE(err), HOTH_HOST_SPACE_LIBHOTH);
  EXPECT_EQ(LIBHOTH_ERR_GET_CODE(err), LIBHOTH_ERR_INVALID_PARAMETER);
}

TEST_F(LibHothTest, app_version_short_response_test) {
  uint8_t short_resp[4] = {0};

  EXPECT_CALL(mock_, send(_,
                          UsesCommand(HOTH_CMD_BOARD_SPECIFIC_BASE +
                                      HOTH_PRV_CMD_HOTH_GET_APP_VERSION),
                          _))
      .WillOnce(Return(LIBHOTH_OK));

  EXPECT_CALL(mock_, receive)
      .WillOnce(
          DoAll(CopyResp(short_resp, sizeof(short_resp)), Return(LIBHOTH_OK)));

  struct hoth_response_get_app_version ver = {};
  libhoth_error err = libhoth_get_app_version(&hoth_dev_, &ver);
  EXPECT_NE(err, HOTH_SUCCESS);
  EXPECT_EQ(LIBHOTH_ERR_GET_CTX(err), HOTH_CTX_CMD_EXEC);
  EXPECT_EQ(LIBHOTH_ERR_GET_SPACE(err), HOTH_HOST_SPACE_LIBHOTH);
  EXPECT_EQ(LIBHOTH_ERR_GET_CODE(err), LIBHOTH_ERR_FAIL);
}

TEST_F(LibHothTest, app_version_transport_error_propagated_test) {
  const libhoth_error kTimeoutErr = LIBHOTH_ERR_CONSTRUCT(
      HOTH_CTX_USB, HOTH_HOST_SPACE_LIBHOTH, LIBHOTH_ERR_TIMEOUT);
  EXPECT_CALL(mock_, send(_,
                          UsesCommand(HOTH_CMD_BOARD_SPECIFIC_BASE +
                                      HOTH_PRV_CMD_HOTH_GET_APP_VERSION),
                          _))
      .WillOnce(Return(LIBHOTH_OK));
  EXPECT_CALL(mock_, receive).WillOnce(Return(kTimeoutErr));

  struct hoth_response_get_app_version ver = {};
  EXPECT_EQ(libhoth_get_app_version(&hoth_dev_, &ver), kTimeoutErr);
}
