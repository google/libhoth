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

#include "protocol/payload_update.h"

#include <gmock/gmock.h>
#include <gtest/gtest.h>
#include <unistd.h>

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

#include "protocol/command_version.h"
#include "protocol/payload_info.h"
#include "protocol/status.h"
#include "test/libhoth_device_mock.h"
#include "transports/libhoth_device.h"

using ::testing::_;
using ::testing::DoAll;
using ::testing::InSequence;
using ::testing::Return;
using ::testing::Sequence;

constexpr int kCmd =
    HOTH_CMD_BOARD_SPECIFIC_BASE + HOTH_PRV_CMD_HOTH_PAYLOAD_UPDATE;
constexpr int64_t kMagic = 0x5F435344474D495F;
constexpr int64_t kAlign = 1 << 16;
constexpr int64_t kDummy = 0;
constexpr size_t kBlockErase = 64 * 1024;
constexpr size_t kSectorErase = 4 * 1024;

MATCHER_P2(IsEraseRequest, offset, len, "") {
  const struct hoth_host_request* req =
      static_cast<const struct hoth_host_request*>(arg);
  if (req->struct_version != HOTH_HOST_REQUEST_VERSION ||
      req->command != kCmd) {
    return false;
  }
  const struct payload_update_packet* p =
      reinterpret_cast<const struct payload_update_packet*>(
          static_cast<const uint8_t*>(arg) + sizeof(struct hoth_host_request));
  return p->type == PAYLOAD_UPDATE_ERASE &&
         p->offset == static_cast<uint32_t>(offset) &&
         p->len == static_cast<uint32_t>(len);
}

MATCHER_P2(IsReadRequest, offset, len, "") {
  const struct hoth_host_request* req =
      static_cast<const struct hoth_host_request*>(arg);
  if (req->struct_version != HOTH_HOST_REQUEST_VERSION ||
      req->command != kCmd) {
    return false;
  }
  const struct payload_update_packet* p =
      reinterpret_cast<const struct payload_update_packet*>(
          static_cast<const uint8_t*>(arg) + sizeof(struct hoth_host_request));
  return p->type == PAYLOAD_UPDATE_READ &&
         p->offset == static_cast<uint32_t>(offset) &&
         p->len == static_cast<uint32_t>(len);
}

MATCHER_P3(IsContinueRequest, offset, len, expected_data, "") {
  const struct hoth_host_request* req =
      static_cast<const struct hoth_host_request*>(arg);
  if (req->struct_version != HOTH_HOST_REQUEST_VERSION ||
      req->command != kCmd) {
    return false;
  }
  const struct payload_update_packet* p =
      reinterpret_cast<const struct payload_update_packet*>(
          static_cast<const uint8_t*>(arg) + sizeof(struct hoth_host_request));
  if (p->type != PAYLOAD_UPDATE_CONTINUE ||
      p->offset != static_cast<uint32_t>(offset) ||
      p->len != static_cast<uint32_t>(len)) {
    return false;
  }
  const uint8_t* payload = static_cast<const uint8_t*>(arg) +
                           sizeof(struct hoth_host_request) +
                           sizeof(struct payload_update_packet);
  return std::memcmp(payload, expected_data, len) == 0;
}

TEST_F(LibHothTest, payload_update_bad_image_test) {
  EXPECT_CALL(mock_, send(_, UsesCommand(kCmd), _))
      .WillRepeatedly(Return(LIBHOTH_OK));

  uint8_t bad_buffer[100] = {0};

  EXPECT_EQ(libhoth_payload_update(&hoth_dev_, bad_buffer, sizeof(bad_buffer),
                                   /*skip_erase=*/false,
                                   /*binary_file=*/false),
            LIBHOTH_ERR_CONSTRUCT(HOTH_CTX_CMD_EXEC, HOTH_HOST_SPACE_LIBHOTH,
                                  LIBHOTH_ERR_BAD_IMAGE));
}

TEST_F(LibHothTest, payload_update_test) {
  {
    Sequence s_send, s_receive;

    EXPECT_CALL(mock_, send(_, UsesCommand(kCmd), _))
        .InSequence(s_send)
        .WillRepeatedly(Return(LIBHOTH_OK));
    EXPECT_CALL(mock_, receive)
        .InSequence(s_receive)
        .WillRepeatedly(DoAll(CopyResp(&kDummy, 0), Return(LIBHOTH_OK)));

    static constexpr uint32_t kVersionMask = 0x3;
    EXPECT_CALL(mock_, send(_, UsesCommand(HOTH_CMD_GET_CMD_VERSIONS), _))
        .InSequence(s_send, s_receive)
        .WillOnce(Return(LIBHOTH_OK));
    EXPECT_CALL(mock_, receive)
        .InSequence(s_send, s_receive)
        .WillOnce(DoAll(CopyResp(&kVersionMask, sizeof(kVersionMask)),
                        Return(LIBHOTH_OK)));

    static constexpr uint8_t kPldNeedsReinitialization = 1;
    EXPECT_CALL(mock_, send(_, UsesCommandWithVersion(kCmd, 1), _))
        .InSequence(s_send, s_receive)
        .WillOnce(Return(LIBHOTH_OK));
    EXPECT_CALL(mock_, receive)
        .InSequence(s_send, s_receive)
        .WillOnce(DoAll(CopyResp(&kPldNeedsReinitialization,
                                 sizeof(kPldNeedsReinitialization)),
                        Return(LIBHOTH_OK)));
  }

  std::unique_ptr<uint8_t[]> buffer = std::make_unique<uint8_t[]>(2 * kAlign);
  std::memcpy(buffer.get() + kAlign, &kMagic, sizeof(kMagic));

  EXPECT_EQ(libhoth_payload_update(&hoth_dev_, buffer.get(), 2 * kAlign,
                                   /*skip_erase=*/false,
                                   /*binary_file=*/false),
            HOTH_SUCCESS);
}

TEST_F(LibHothTest, payload_update_command_version_unsupported) {
  {
    InSequence s;

    EXPECT_CALL(mock_, send(_, UsesCommand(kCmd), _))
        .WillOnce(Return(LIBHOTH_OK));
    EXPECT_CALL(mock_, send(_, UsesCommand(HOTH_CMD_GET_CMD_VERSIONS), _))
        .WillOnce(Return(LIBHOTH_OK));
    EXPECT_CALL(mock_, send(_, UsesCommandWithVersion(kCmd, 0), _))
        .WillOnce(Return(LIBHOTH_OK));
  }

  static constexpr uint32_t kVersionMask = 0x1;
  EXPECT_CALL(mock_, receive)
      .WillOnce(DoAll(CopyResp(&kDummy, 0), Return(LIBHOTH_OK)))
      .WillOnce(DoAll(CopyResp(&kVersionMask, sizeof(kVersionMask)),
                      Return(LIBHOTH_OK)))
      .WillOnce(DoAll(CopyResp(&kDummy, 0), Return(LIBHOTH_OK)));

  uint8_t buffer[100] = {0};
  std::memcpy(buffer, &kMagic, sizeof(kMagic));

  EXPECT_EQ(libhoth_payload_update(&hoth_dev_, buffer, sizeof(buffer),
                                   /*skip_erase=*/true,
                                   /*binary_file=*/false),
            HOTH_SUCCESS);
}

TEST_F(LibHothTest, payload_update_erase_fail) {
  EXPECT_CALL(mock_, send(_, UsesCommand(kCmd), _))
      .WillRepeatedly(Return(LIBHOTH_OK));
  libhoth_error mock_err = LIBHOTH_ERR_CONSTRUCT(
      HOTH_CTX_CMD_EXEC, HOTH_HOST_SPACE_LIBHOTH, LIBHOTH_ERR_FAIL);
  EXPECT_CALL(mock_, receive).WillOnce(Return(mock_err));

  uint8_t buffer[4096] = {0};
  std::memcpy(buffer, &kMagic, sizeof(kMagic));

  EXPECT_EQ(libhoth_payload_update(&hoth_dev_, buffer, sizeof(buffer),
                                   /*skip_erase=*/false,
                                   /*binary_file=*/false),
            mock_err);
}

TEST_F(LibHothTest, payload_update_flash_fail) {
  EXPECT_CALL(mock_, send(_, UsesCommand(kCmd), _))
      .WillRepeatedly(Return(LIBHOTH_OK));
  libhoth_error mock_err = LIBHOTH_ERR_CONSTRUCT(
      HOTH_CTX_CMD_EXEC, HOTH_HOST_SPACE_LIBHOTH, LIBHOTH_ERR_FAIL);
  EXPECT_CALL(mock_, receive).WillOnce(Return(mock_err));

  uint8_t buffer[100] = {0};
  std::memcpy(buffer, &kMagic, sizeof(kMagic));

  EXPECT_EQ(libhoth_payload_update(&hoth_dev_, buffer, sizeof(buffer),
                                   /*skip_erase=*/true,
                                   /*binary_file=*/false),
            mock_err);
}

TEST_F(LibHothTest, payload_update_command_version_fail) {
  {
    InSequence s;

    EXPECT_CALL(mock_, send(_, UsesCommand(kCmd), _))
        .WillOnce(Return(LIBHOTH_OK));
    EXPECT_CALL(mock_, send(_, UsesCommand(HOTH_CMD_GET_CMD_VERSIONS), _))
        .WillOnce(Return(LIBHOTH_OK));
  }

  libhoth_error mock_err = LIBHOTH_ERR_CONSTRUCT(
      HOTH_CTX_CMD_EXEC, HOTH_HOST_SPACE_LIBHOTH, LIBHOTH_ERR_FAIL);
  EXPECT_CALL(mock_, receive)
      .WillOnce(DoAll(CopyResp(&kDummy, 0), Return(LIBHOTH_OK)))
      .WillOnce(DoAll(CopyResp(&kDummy, 0), Return(mock_err)));

  uint8_t buffer[100] = {0};
  std::memcpy(buffer, &kMagic, sizeof(kMagic));

  EXPECT_EQ(libhoth_payload_update(&hoth_dev_, buffer, sizeof(buffer),
                                   /*skip_erase=*/true,
                                   /*binary_file=*/false),
            mock_err);
}

TEST_F(LibHothTest, payload_update_finalize_fail) {
  {
    InSequence s;

    EXPECT_CALL(mock_, send(_, UsesCommand(kCmd), _))
        .WillOnce(Return(LIBHOTH_OK));
    EXPECT_CALL(mock_, send(_, UsesCommand(HOTH_CMD_GET_CMD_VERSIONS), _))
        .WillOnce(Return(LIBHOTH_OK));
    EXPECT_CALL(mock_, send(_, UsesCommand(kCmd), _))
        .WillOnce(Return(LIBHOTH_OK));
  }

  static constexpr uint32_t kVersionMask = 0x1;
  libhoth_error mock_err = LIBHOTH_ERR_CONSTRUCT(
      HOTH_CTX_CMD_EXEC, HOTH_HOST_SPACE_LIBHOTH, LIBHOTH_ERR_FAIL);
  EXPECT_CALL(mock_, receive)
      .WillOnce(DoAll(CopyResp(&kDummy, 0), Return(LIBHOTH_OK)))
      .WillOnce(DoAll(CopyResp(&kVersionMask, sizeof(kVersionMask)),
                      Return(LIBHOTH_OK)))
      .WillOnce(DoAll(CopyResp(&kDummy, 0), Return(mock_err)));

  uint8_t buffer[100] = {0};
  std::memcpy(buffer, &kMagic, sizeof(kMagic));

  EXPECT_EQ(libhoth_payload_update(&hoth_dev_, buffer, sizeof(buffer),
                                   /*skip_erase=*/true,
                                   /*binary_file=*/false),
            mock_err);
}

TEST_F(LibHothTest, payload_update_activate_v0) {
  {
    InSequence s;

    EXPECT_CALL(mock_, send(_, UsesCommand(HOTH_CMD_GET_CMD_VERSIONS), _))
        .WillOnce(Return(LIBHOTH_OK));
    EXPECT_CALL(mock_, send(_, UsesCommand(kCmd), _))
        .WillOnce(Return(LIBHOTH_OK));
  }

  static constexpr uint32_t kVersionMask = 0;
  EXPECT_CALL(mock_, receive)
      .WillOnce(DoAll(CopyResp(&kVersionMask, sizeof(kVersionMask)),
                      Return(LIBHOTH_OK)))
      .WillOnce(DoAll(CopyResp(&kDummy, 0), Return(LIBHOTH_OK)));

  uint8_t pld_needs_reinit = 0xff;
  EXPECT_EQ(libhoth_payload_update_activate(&hoth_dev_, 1, &pld_needs_reinit),
            HOTH_SUCCESS);
  EXPECT_EQ(pld_needs_reinit, 0);
}

TEST_F(LibHothTest, payload_update_activate_v1) {
  {
    InSequence s;

    EXPECT_CALL(mock_, send(_, UsesCommand(HOTH_CMD_GET_CMD_VERSIONS), _))
        .WillOnce(Return(LIBHOTH_OK));
    EXPECT_CALL(mock_, send(_, UsesCommandWithVersion(kCmd, 1), _))
        .WillOnce(Return(LIBHOTH_OK));
  }

  static constexpr uint32_t kVersionMask = 0x3;
  static constexpr uint8_t kPldNeedsReinitialization = 1;
  EXPECT_CALL(mock_, receive)
      .WillOnce(DoAll(CopyResp(&kVersionMask, sizeof(kVersionMask)),
                      Return(LIBHOTH_OK)))
      .WillOnce(DoAll(CopyResp(&kPldNeedsReinitialization,
                               sizeof(kPldNeedsReinitialization)),
                      Return(LIBHOTH_OK)));

  uint8_t pld_needs_reinit = 0xff;
  EXPECT_EQ(libhoth_payload_update_activate(&hoth_dev_, 0, &pld_needs_reinit),
            HOTH_SUCCESS);
  EXPECT_EQ(pld_needs_reinit, 1);
}

TEST_F(LibHothTest, payload_update_activate_fail) {
  {
    InSequence s;

    EXPECT_CALL(mock_, send(_, UsesCommand(HOTH_CMD_GET_CMD_VERSIONS), _))
        .WillOnce(Return(LIBHOTH_OK));
    EXPECT_CALL(mock_, send(_, UsesCommand(kCmd), _))
        .WillOnce(Return(LIBHOTH_OK));
  }

  static constexpr uint32_t kVersionMask = 0;
  libhoth_error mock_err = LIBHOTH_ERR_CONSTRUCT(
      HOTH_CTX_CMD_EXEC, HOTH_HOST_SPACE_LIBHOTH, LIBHOTH_ERR_FAIL);
  EXPECT_CALL(mock_, receive)
      .WillOnce(DoAll(CopyResp(&kVersionMask, sizeof(kVersionMask)),
                      Return(LIBHOTH_OK)))
      .WillOnce(DoAll(CopyResp(&kDummy, 0), Return(mock_err)));

  uint8_t pld_needs_reinit = 0xff;
  EXPECT_EQ(libhoth_payload_update_activate(&hoth_dev_, 1, &pld_needs_reinit),
            mock_err);
}

TEST_F(LibHothTest, payload_update_status) {
  EXPECT_CALL(mock_, send(_, UsesCommand(kCmd), _))
      .WillOnce(Return(LIBHOTH_OK));

  struct payload_update_status exp_us = {0};
  exp_us.a_valid = 1;
  exp_us.active_half = 1;

  EXPECT_CALL(mock_, receive)
      .WillOnce(DoAll(CopyResp(&exp_us, sizeof(exp_us)), Return(LIBHOTH_OK)));

  struct payload_update_status us = {0};
  EXPECT_EQ(libhoth_payload_update_getstatus(&hoth_dev_, &us), HOTH_SUCCESS);

  EXPECT_EQ(exp_us.a_valid, us.a_valid);
  EXPECT_EQ(exp_us.active_half, us.active_half);
}

TEST_F(LibHothTest, payload_update_verify) {
  auto payload_verify_matcher = [](const void* reqdata) {
    const struct payload_update_packet* payload_update_req_data =
        (struct payload_update_packet*)reqdata;
    return payload_update_req_data->type == PAYLOAD_UPDATE_VERIFY;
  };
  EXPECT_CALL(mock_,
              send(_, UsesCommandWithData(kCmd, payload_verify_matcher), _))
      .WillOnce(Return(LIBHOTH_OK));
  EXPECT_CALL(mock_, receive)
      .WillOnce(DoAll(CopyResp(&kDummy, 0), Return(LIBHOTH_OK)));

  EXPECT_EQ(libhoth_payload_update_verify(&hoth_dev_), HOTH_SUCCESS);
}

TEST_F(LibHothTest, payload_update_verify_descriptor) {
  auto payload_verify_matcher = [](const void* reqdata) {
    const struct payload_update_packet* payload_update_req_data =
        (struct payload_update_packet*)reqdata;
    return payload_update_req_data->type == PAYLOAD_UPDATE_VERIFY_DESCRIPTOR;
  };
  EXPECT_CALL(mock_,
              send(_, UsesCommandWithData(kCmd, payload_verify_matcher), _))
      .WillOnce(Return(LIBHOTH_OK));
  EXPECT_CALL(mock_, receive)
      .WillOnce(DoAll(CopyResp(&kDummy, 0), Return(LIBHOTH_OK)));

  EXPECT_EQ(libhoth_payload_update_verify_descriptor(&hoth_dev_), HOTH_SUCCESS);
}

TEST_F(LibHothTest, payload_update_erase_test) {
  constexpr size_t kBlockErase = 64 * 1024;
  constexpr size_t kSectorErase = 4 * 1024;
  constexpr size_t kSize = kBlockErase + kSectorErase;
  uint8_t buffer[kSize];
  std::memset(buffer, 0xFF, kSize);

  struct image_descriptor desc = {};
  desc.descriptor_magic = TITAN_IMAGE_DESCRIPTOR_MAGIC;
  desc.descriptor_area_size = sizeof(desc);
  std::memcpy(buffer, &desc, sizeof(desc));

  {
    InSequence s;

    // Block Erase
    EXPECT_CALL(mock_, send(_, IsEraseRequest(0, kBlockErase), _))
        .WillOnce(Return(LIBHOTH_OK));
    EXPECT_CALL(mock_, receive)
        .WillOnce(DoAll(CopyResp(&kDummy, 0), Return(LIBHOTH_OK)));

    // Sector Erase
    EXPECT_CALL(mock_, send(_, IsEraseRequest(kBlockErase, kSectorErase), _))
        .WillOnce(Return(LIBHOTH_OK));
    EXPECT_CALL(mock_, receive)
        .WillOnce(DoAll(CopyResp(&kDummy, 0), Return(LIBHOTH_OK)));

    // Flash
    EXPECT_CALL(mock_, send(_, UsesCommand(kCmd), _))
        .WillOnce(Return(LIBHOTH_OK));
    EXPECT_CALL(mock_, receive)
        .WillOnce(DoAll(CopyResp(&kDummy, 0), Return(LIBHOTH_OK)));

    // Finalize version check
    static constexpr uint32_t kVersionMask = 0;
    EXPECT_CALL(mock_, send(_, UsesCommand(HOTH_CMD_GET_CMD_VERSIONS), _))
        .WillOnce(Return(LIBHOTH_OK));
    EXPECT_CALL(mock_, receive)
        .WillOnce(DoAll(CopyResp(&kVersionMask, sizeof(kVersionMask)),
                        Return(LIBHOTH_OK)));

    // Finalize
    EXPECT_CALL(mock_, send(_, UsesCommand(kCmd), _))
        .WillOnce(Return(LIBHOTH_OK));
    EXPECT_CALL(mock_, receive)
        .WillOnce(DoAll(CopyResp(&kDummy, 0), Return(LIBHOTH_OK)));
  }

  EXPECT_EQ(
      libhoth_payload_update(&hoth_dev_, buffer, kSize, /*skip_erase=*/false,
                             /*binary_file=*/false),
      HOTH_SUCCESS);
}

TEST_F(LibHothTest, payload_update_test_with_binary_image) {
  // All erase operation succeed
  auto payload_erase_matcher = [](const void* reqdata) {
    const struct payload_update_packet* payload_update_req_data =
        (struct payload_update_packet*)reqdata;
    return payload_update_req_data->type == PAYLOAD_UPDATE_ERASE;
  };
  EXPECT_CALL(mock_,
              send(_, UsesCommandWithData(kCmd, payload_erase_matcher), _))
      .WillRepeatedly(Return(LIBHOTH_OK));

  // All staging operations succeed
  auto payload_continue_matcher = [](const void* reqdata) {
    const struct payload_update_packet* payload_update_req_data =
        (struct payload_update_packet*)reqdata;
    return payload_update_req_data->type == PAYLOAD_UPDATE_CONTINUE;
  };
  EXPECT_CALL(mock_,
              send(_, UsesCommandWithData(kCmd, payload_continue_matcher), _))
      .WillRepeatedly(Return(LIBHOTH_OK));

  // No other operations succeed
  auto not_expected_commands_matcher = [](const void* reqdata) {
    const struct payload_update_packet* payload_update_req_data =
        (struct payload_update_packet*)reqdata;
    return ((payload_update_req_data->type != PAYLOAD_UPDATE_ERASE) &&
            (payload_update_req_data->type != PAYLOAD_UPDATE_CONTINUE));
  };
  EXPECT_CALL(
      mock_,
      send(_, UsesCommandWithData(kCmd, not_expected_commands_matcher), _))
      .Times(0);

  // All response receive operations succeed
  EXPECT_CALL(mock_, receive)
      .WillRepeatedly(DoAll(CopyResp(&kDummy, 0), Return(LIBHOTH_OK)));

  EXPECT_CALL(mock_, send(_, UsesCommand(HOTH_CMD_GET_CMD_VERSIONS), _))
      .Times(0);

  // Use buffer with arbitrary data
  std::unique_ptr<uint8_t[]> buffer = std::make_unique<uint8_t[]>(2 * kAlign);

  EXPECT_EQ(libhoth_payload_update(&hoth_dev_, buffer.get(), 2 * kAlign,
                                   /*skip_erase=*/false,
                                   /*binary_file=*/true),
            HOTH_SUCCESS);
}

TEST_F(LibHothTest, payload_update_unaligned_binary_rounds_up_erase) {
  constexpr size_t kUnalignedSize = kBlockErase + 100;
  uint8_t buffer[kUnalignedSize];
  std::memset(buffer, 0xFF, kUnalignedSize);
  buffer[0] = 0xAA;

  {
    InSequence s;

    // 64KB Block Erase for [0, 64KB)
    EXPECT_CALL(mock_, send(_, IsEraseRequest(0, kBlockErase), _))
        .WillOnce(Return(LIBHOTH_OK));
    EXPECT_CALL(mock_, receive)
        .WillOnce(DoAll(CopyResp(&kDummy, 0), Return(LIBHOTH_OK)));

    // 4KB Sector Erase for [64KB, 68KB) rounded up from 64KB + 100B
    EXPECT_CALL(mock_, send(_, IsEraseRequest(kBlockErase, kSectorErase), _))
        .WillOnce(Return(LIBHOTH_OK));
    EXPECT_CALL(mock_, receive)
        .WillOnce(DoAll(CopyResp(&kDummy, 0), Return(LIBHOTH_OK)));

    // Flash payload data
    EXPECT_CALL(mock_, send(_, UsesCommand(kCmd), _))
        .WillOnce(Return(LIBHOTH_OK));
    EXPECT_CALL(mock_, receive)
        .WillOnce(DoAll(CopyResp(&kDummy, 0), Return(LIBHOTH_OK)));
  }

  EXPECT_EQ(libhoth_payload_update(&hoth_dev_, buffer, kUnalignedSize,
                                   /*skip_erase=*/false,
                                   /*binary_file=*/true),
            HOTH_SUCCESS);
}

TEST_F(LibHothTest, payload_update_unaligned_non_binary_fails) {
  constexpr size_t kUnalignedSize = kSectorErase + 100;
  uint8_t buffer[kUnalignedSize] = {0};

  struct image_descriptor desc = {};
  desc.descriptor_magic = TITAN_IMAGE_DESCRIPTOR_MAGIC;
  desc.descriptor_area_size = sizeof(desc);
  std::memcpy(buffer, &desc, sizeof(desc));

  EXPECT_EQ(libhoth_payload_update(&hoth_dev_, buffer, kUnalignedSize,
                                   /*skip_erase=*/false,
                                   /*binary_file=*/false),
            LIBHOTH_ERR_CONSTRUCT(HOTH_CTX_CMD_EXEC, HOTH_HOST_SPACE_LIBHOTH,
                                  LIBHOTH_ERR_IMAGE_NOT_SECTOR_ALIGNED));
}

TEST_F(LibHothTest, payload_update_unaligned_binary_erase_overflow_fails) {
  uint8_t dummy = 0;
  // Rounding 0xFFFFF001 up to the next 4 KiB boundary would overflow uint32_t.
  EXPECT_EQ(libhoth_payload_update(&hoth_dev_, &dummy, 0xFFFFF001u,
                                   /*skip_erase=*/false,
                                   /*binary_file=*/true),
            LIBHOTH_ERR_CONSTRUCT(HOTH_CTX_CMD_EXEC, HOTH_HOST_SPACE_LIBHOTH,
                                  LIBHOTH_ERR_INVALID_PARAMETER));
}

TEST_F(LibHothTest, payload_update_erase_cmd_test) {
  constexpr size_t kBlockErase = 64 * 1024;
  constexpr size_t kSectorErase = 4 * 1024;
  // Offset that is 1 sector before block boundary
  constexpr size_t kOffset = kBlockErase - kSectorErase;
  // Size to trigger 1 sector erase, 1 block erase, 1 sector erase
  constexpr size_t kSize = kSectorErase + kBlockErase + kSectorErase;

  {
    InSequence s;

    // Sector Erase to align to block boundary
    EXPECT_CALL(mock_, send(_, IsEraseRequest(kOffset, kSectorErase), _))
        .WillOnce(Return(LIBHOTH_OK));
    EXPECT_CALL(mock_, receive)
        .WillOnce(DoAll(CopyResp(&kDummy, 0), Return(LIBHOTH_OK)));

    // Block Erase exactly at block boundary
    EXPECT_CALL(mock_,
                send(_, IsEraseRequest(kOffset + kSectorErase, kBlockErase), _))
        .WillOnce(Return(LIBHOTH_OK));
    EXPECT_CALL(mock_, receive)
        .WillOnce(DoAll(CopyResp(&kDummy, 0), Return(LIBHOTH_OK)));

    // Sector Erase for the remaining tail
    EXPECT_CALL(mock_, send(_,
                            IsEraseRequest(kOffset + kSectorErase + kBlockErase,
                                           kSectorErase),
                            _))
        .WillOnce(Return(LIBHOTH_OK));
    EXPECT_CALL(mock_, receive)
        .WillOnce(DoAll(CopyResp(&kDummy, 0), Return(LIBHOTH_OK)));
  }

  EXPECT_EQ(libhoth_payload_update_erase(&hoth_dev_, kOffset, kSize),
            HOTH_SUCCESS);
}

TEST_F(LibHothTest, payload_update_erase_cmd_unaligned_offset_test) {
  constexpr size_t kSize = 4 * 1024;
  constexpr size_t kOffset = 1;

  EXPECT_EQ(libhoth_payload_update_erase(&hoth_dev_, kOffset, kSize),
            LIBHOTH_ERR_CONSTRUCT(HOTH_CTX_CMD_EXEC, HOTH_HOST_SPACE_LIBHOTH,
                                  LIBHOTH_ERR_IMAGE_NOT_SECTOR_ALIGNED));
}

TEST_F(LibHothTest, payload_update_erase_cmd_unaligned_size_test) {
  constexpr size_t kSize = 4 * 1024 + 1;
  constexpr size_t kOffset = 4 * 1024;

  EXPECT_EQ(libhoth_payload_update_erase(&hoth_dev_, kOffset, kSize),
            LIBHOTH_ERR_CONSTRUCT(HOTH_CTX_CMD_EXEC, HOTH_HOST_SPACE_LIBHOTH,
                                  LIBHOTH_ERR_IMAGE_NOT_SECTOR_ALIGNED));
}

TEST_F(LibHothTest, payload_update_erase_cmd_zero_size_test) {
  constexpr size_t kSize = 0;
  constexpr size_t kOffset = 0;

  EXPECT_EQ(libhoth_payload_update_erase(&hoth_dev_, kOffset, kSize),
            LIBHOTH_ERR_CONSTRUCT(HOTH_CTX_CMD_EXEC, HOTH_HOST_SPACE_LIBHOTH,
                                  LIBHOTH_ERR_IMAGE_NOT_SECTOR_ALIGNED));
}

TEST_F(LibHothTest, payload_update_erase_cmd_range_overflow_test) {
  constexpr uint32_t kSectorErase = 4 * 1024;
  // offset + size slightly exceeding UINT32_MAX
  constexpr uint32_t kOffset = 0xFFFFF000;
  constexpr uint32_t kSize = 2 * kSectorErase;

  EXPECT_EQ(libhoth_payload_update_erase(&hoth_dev_, kOffset, kSize),
            LIBHOTH_ERR_CONSTRUCT(HOTH_CTX_CMD_EXEC, HOTH_HOST_SPACE_LIBHOTH,
                                  LIBHOTH_ERR_INVALID_PARAMETER));
}

TEST_F(LibHothTest, payload_update_read_chunk_test) {
  uint8_t expected_data[] = {0x11, 0x22, 0x33, 0x44, 0x55};
  size_t offset = 0x100;
  size_t len = sizeof(expected_data);

  EXPECT_CALL(mock_, send(_, IsReadRequest(offset, len), _))
      .WillOnce(Return(LIBHOTH_OK));
  EXPECT_CALL(mock_, receive)
      .WillOnce(DoAll(CopyResp(expected_data, len), Return(LIBHOTH_OK)));

  std::string temp_path = testing::TempDir() + "libhoth_payload_read_XXXXXX";
  int fd = mkstemp(&temp_path[0]);
  ASSERT_GE(fd, 0);
  unlink(temp_path.c_str());
  struct FdGuard {
    int fd;
    ~FdGuard() { close(fd); }
  } guard = {fd};

  EXPECT_EQ(libhoth_payload_update_read_chunk(&hoth_dev_, fd, len, offset),
            HOTH_SUCCESS);

  ASSERT_EQ(lseek(fd, 0, SEEK_SET), 0);
  uint8_t actual_data[sizeof(expected_data)] = {0};
  ASSERT_EQ(read(fd, actual_data, len), static_cast<ssize_t>(len));
  EXPECT_THAT(actual_data, ::testing::ElementsAreArray(expected_data));
}

TEST_F(LibHothTest, payload_update_chunking_with_gaps_and_trailing_erased) {
  constexpr uint8_t kErasedByte = 0xFF;
  constexpr size_t kMaxChunkSize = LIBHOTH_MAILBOX_SIZE -
                                   sizeof(struct hoth_host_request) -
                                   sizeof(struct payload_update_packet);
  constexpr size_t kFirstRegionOffset = 0;
  constexpr size_t kFirstRegionLen = 16;
  constexpr size_t kGapLen = 3 * kMaxChunkSize;
  constexpr size_t kSecondRegionOffset =
      kFirstRegionOffset + kFirstRegionLen + kGapLen;
  constexpr size_t kSecondRegionTailLen = 20;
  constexpr size_t kSecondRegionDataLen = kMaxChunkSize + kSecondRegionTailLen;
  constexpr size_t kInteriorErasedOffset = kMaxChunkSize / 2;
  constexpr size_t kInteriorErasedLen = 8;
  constexpr size_t kTrailingErasedLen = 12;
  constexpr size_t kImageSize =
      kSecondRegionOffset + kSecondRegionDataLen + kTrailingErasedLen;

  std::vector<uint8_t> image(kImageSize, kErasedByte);
  for (size_t i = 0; i < kFirstRegionLen; ++i) {
    const size_t j = kFirstRegionOffset + i;
    image[j] = static_cast<uint8_t>(j % kErasedByte);
  }
  for (size_t i = 0; i < kSecondRegionDataLen; ++i) {
    const size_t j = kSecondRegionOffset + i;
    image[j] = static_cast<uint8_t>(j % kErasedByte);
  }
  for (size_t i = 0; i < kInteriorErasedLen; ++i) {
    image[kSecondRegionOffset + kInteriorErasedOffset + i] = kErasedByte;
  }

  {
    InSequence s;

    EXPECT_CALL(mock_,
                send(_,
                     IsContinueRequest(kFirstRegionOffset, kFirstRegionLen,
                                       image.data() + kFirstRegionOffset),
                     _))
        .WillOnce(Return(LIBHOTH_OK));
    EXPECT_CALL(mock_, receive)
        .WillOnce(DoAll(CopyResp(&kDummy, 0), Return(LIBHOTH_OK)));

    EXPECT_CALL(mock_,
                send(_,
                     IsContinueRequest(kSecondRegionOffset, kMaxChunkSize,
                                       image.data() + kSecondRegionOffset),
                     _))
        .WillOnce(Return(LIBHOTH_OK));
    EXPECT_CALL(mock_, receive)
        .WillOnce(DoAll(CopyResp(&kDummy, 0), Return(LIBHOTH_OK)));

    EXPECT_CALL(
        mock_,
        send(_,
             IsContinueRequest(
                 kSecondRegionOffset + kMaxChunkSize, kSecondRegionTailLen,
                 image.data() + kSecondRegionOffset + kMaxChunkSize),
             _))
        .WillOnce(Return(LIBHOTH_OK));
    EXPECT_CALL(mock_, receive)
        .WillOnce(DoAll(CopyResp(&kDummy, 0), Return(LIBHOTH_OK)));
  }

  EXPECT_EQ(libhoth_payload_update(&hoth_dev_, image.data(), image.size(),
                                   /*skip_erase=*/true,
                                   /*binary_file=*/true),
            HOTH_SUCCESS);
}

TEST_F(LibHothTest, payload_combined_status) {
  struct payload_status ps = {};
  ps.resp_hdr.version = 1;
  ps.resp_hdr.lockdown_state = 1;
  ps.resp_hdr.active_half = 0;
  ps.resp_hdr.region_count = 2;
  ps.region_state[0].validation_state = PAYLOAD_IMAGE_VALID;
  ps.region_state[0].version_major = 26;

  struct payload_update_status us = {};
  us.a_valid = 2;
  us.b_valid = 3;
  us.active_half = 0;
  us.next_half = 1;
  us.persistent_half = 0;

  {
    InSequence s;
    EXPECT_CALL(mock_, send(_,
                            UsesCommand(HOTH_CMD_BOARD_SPECIFIC_BASE +
                                        HOTH_PRV_CMD_HOTH_PAYLOAD_STATUS),
                            _))
        .WillOnce(Return(LIBHOTH_OK));
    EXPECT_CALL(mock_, receive)
        .WillOnce(DoAll(CopyResp(&ps, sizeof(ps)), Return(LIBHOTH_OK)));

    EXPECT_CALL(mock_, send(_, UsesCommand(kCmd), _))
        .WillOnce(Return(LIBHOTH_OK));
    EXPECT_CALL(mock_, receive)
        .WillOnce(DoAll(CopyResp(&us, sizeof(us)), Return(LIBHOTH_OK)));
  }

  struct payload_combined_status combined = {};
  EXPECT_EQ(libhoth_payload_combined_status(&hoth_dev_, &combined),
            HOTH_SUCCESS);
  EXPECT_EQ(combined.status.resp_hdr.active_half, 0);
  EXPECT_EQ(combined.update_status.next_half, 1);
}

TEST_F(LibHothTest, payload_update_get_size_power_of_two) {
  constexpr uint32_t kPartSize = 64u * 1024u * 1024u;
  uint32_t last_offset = 0;
  EXPECT_CALL(mock_, send(_, UsesCommand(kCmd), _))
      .WillRepeatedly([&last_offset](struct libhoth_device*, const void* req,
                                     size_t) {
        const auto* p = reinterpret_cast<const struct payload_update_packet*>(
            static_cast<const uint8_t*>(req) +
            sizeof(struct hoth_host_request));
        last_offset = p->offset;
        return HOTH_SUCCESS;
      });
  EXPECT_CALL(mock_, receive)
      .WillRepeatedly([&last_offset](struct libhoth_device*, void* resp, size_t,
                                     size_t* actual, int) {
        auto* hdr = static_cast<struct hoth_host_response*>(resp);
        std::memset(hdr, 0, sizeof(*hdr));
        hdr->struct_version = HOTH_HOST_RESPONSE_VERSION;
        if (last_offset < kPartSize) {
          hdr->result = HOTH_RES_SUCCESS;
          hdr->data_len = 1;
          uint8_t* payload = static_cast<uint8_t*>(resp) + sizeof(*hdr);
          payload[0] = 0xAB;
          hdr->checksum =
              libhoth_calculate_checksum(hdr, sizeof(*hdr), payload, 1);
          *actual = sizeof(*hdr) + 1;
        } else {
          hdr->result = HOTH_RES_INVALID_PARAM;
          hdr->data_len = 0;
          hdr->checksum =
              libhoth_calculate_checksum(hdr, sizeof(*hdr), nullptr, 0);
          *actual = sizeof(*hdr);
        }
        return HOTH_SUCCESS;
      });

  uint32_t size = 0;
  EXPECT_EQ(libhoth_payload_update_get_size(&hoth_dev_, &size), HOTH_SUCCESS);
  EXPECT_EQ(size, kPartSize);
}

TEST_F(LibHothTest, payload_update_erase_chunked_large_chunks) {
  constexpr uint32_t kTwoMiB = 2 * 1024 * 1024;
  constexpr uint32_t kTotal = kTwoMiB + kBlockErase + kSectorErase;
  {
    InSequence s;
    EXPECT_CALL(mock_, send(_, IsEraseRequest(0, kTwoMiB), _))
        .WillOnce(Return(LIBHOTH_OK));
    EXPECT_CALL(mock_, receive)
        .WillOnce(DoAll(CopyResp(&kDummy, 0), Return(LIBHOTH_OK)));

    EXPECT_CALL(mock_, send(_, IsEraseRequest(kTwoMiB, kBlockErase), _))
        .WillOnce(Return(LIBHOTH_OK));
    EXPECT_CALL(mock_, receive)
        .WillOnce(DoAll(CopyResp(&kDummy, 0), Return(LIBHOTH_OK)));

    EXPECT_CALL(mock_,
                send(_, IsEraseRequest(kTwoMiB + kBlockErase, kSectorErase), _))
        .WillOnce(Return(LIBHOTH_OK));
    EXPECT_CALL(mock_, receive)
        .WillOnce(DoAll(CopyResp(&kDummy, 0), Return(LIBHOTH_OK)));
  }

  EXPECT_EQ(
      libhoth_payload_update_erase_chunked(&hoth_dev_, 0, kTotal, kTwoMiB),
      HOTH_SUCCESS);
}

TEST_F(LibHothTest, payload_deactivate_activates_active_half) {
  struct payload_update_status us = {};
  us.active_half = 1;
  us.next_half = 0;
  static constexpr uint32_t kVersionMask = 0x1;

  {
    InSequence s;
    EXPECT_CALL(mock_, send(_, UsesCommand(kCmd), _))
        .WillOnce(Return(LIBHOTH_OK));
    EXPECT_CALL(mock_, receive)
        .WillOnce(DoAll(CopyResp(&us, sizeof(us)), Return(LIBHOTH_OK)));

    EXPECT_CALL(mock_, send(_, UsesCommand(HOTH_CMD_GET_CMD_VERSIONS), _))
        .WillOnce(Return(LIBHOTH_OK));
    EXPECT_CALL(mock_, receive)
        .WillOnce(DoAll(CopyResp(&kVersionMask, sizeof(kVersionMask)),
                        Return(LIBHOTH_OK)));

    auto is_activate_half1 = [](const void* reqdata) {
      const auto* req =
          static_cast<const struct payload_update_activate_request*>(reqdata);
      return req->header.type == PAYLOAD_UPDATE_ACTIVATE &&
             req->activate.half == 1 && req->activate.make_persistent == 1;
    };
    EXPECT_CALL(mock_, send(_, UsesCommandWithData(kCmd, is_activate_half1), _))
        .WillOnce(Return(LIBHOTH_OK));
    EXPECT_CALL(mock_, receive)
        .WillOnce(DoAll(CopyResp(&kDummy, 0), Return(LIBHOTH_OK)));
  }

  uint8_t pld_reinit = 0xFF;
  EXPECT_EQ(libhoth_payload_update_deactivate(&hoth_dev_, &pld_reinit),
            HOTH_SUCCESS);
  EXPECT_EQ(pld_reinit, 0);
}

TEST_F(LibHothTest, payload_verify_auto_fallback) {
  auto is_verify_type = [](uint8_t expected_type) {
    return [expected_type](const void* reqdata) {
      const auto* pkt =
          static_cast<const struct payload_update_packet*>(reqdata);
      return pkt->type == expected_type;
    };
  };
  {
    InSequence s;
    EXPECT_CALL(
        mock_, send(_,
                    UsesCommandWithData(
                        kCmd, is_verify_type(PAYLOAD_UPDATE_VERIFY_DESCRIPTOR)),
                    _))
        .WillOnce(Return(LIBHOTH_OK));
    EXPECT_CALL(mock_, receive)
        .WillOnce([](struct libhoth_device*, void* resp, size_t, size_t* actual,
                     int) {
          auto* hdr = static_cast<struct hoth_host_response*>(resp);
          std::memset(hdr, 0, sizeof(*hdr));
          hdr->struct_version = HOTH_HOST_RESPONSE_VERSION;
          hdr->result = HOTH_RES_INVALID_PARAM;
          hdr->checksum =
              libhoth_calculate_checksum(hdr, sizeof(*hdr), nullptr, 0);
          *actual = sizeof(*hdr);
          return HOTH_SUCCESS;
        });

    EXPECT_CALL(mock_, send(_,
                            UsesCommandWithData(
                                kCmd, is_verify_type(PAYLOAD_UPDATE_VERIFY)),
                            _))
        .WillOnce(Return(LIBHOTH_OK));
    EXPECT_CALL(mock_, receive)
        .WillOnce(DoAll(CopyResp(&kDummy, 0), Return(LIBHOTH_OK)));
  }

  bool used_desc = true;
  EXPECT_EQ(libhoth_payload_update_verify_auto(&hoth_dev_, &used_desc),
            HOTH_SUCCESS);
  EXPECT_FALSE(used_desc);
}

TEST_F(LibHothTest, payload_confirm_ex_ignores_0xd004) {
  EXPECT_CALL(mock_, send(_, UsesCommand(kCmd), _))
      .WillOnce(Return(LIBHOTH_OK));
  EXPECT_CALL(mock_, receive)
      .WillOnce(
          [](struct libhoth_device*, void* resp, size_t, size_t* actual, int) {
            auto* hdr = static_cast<struct hoth_host_response*>(resp);
            std::memset(hdr, 0, sizeof(*hdr));
            hdr->struct_version = HOTH_HOST_RESPONSE_VERSION;
            hdr->result = HOTH_RES_PAYLOAD_UPDATE_CONFIRM_NO_PENDING_PAYLOAD;
            hdr->data_len = 0;
            hdr->checksum =
                libhoth_calculate_checksum(hdr, sizeof(*hdr), nullptr, 0);
            *actual = sizeof(*hdr);
            return HOTH_SUCCESS;
          });

  EXPECT_EQ(libhoth_payload_update_confirm_ex(&hoth_dev_, /*cookie=*/42,
                                              /*ignore_no_pending=*/true),
            HOTH_SUCCESS);
}

namespace {

// Minimal in-memory SPI NOR staging flash simulator enforcing real NOR bit
// rules (writes can only clear 1->0 bits; erase restores 0xFF).
struct FakeStagingFlash {
  std::vector<uint8_t> mem;
  struct payload_status ps = {};
  bool finalize_called = false;
  bool verify_desc_called = false;
  bool verify_full_called = false;
  bool verify_desc_unsupported = false;
  uint32_t erase_calls = 0;
  uint32_t write_calls = 0;
  uint32_t read_calls = 0;
  std::vector<uint8_t> pending_resp;

  explicit FakeStagingFlash(size_t size, uint8_t init_byte = 0xFF)
      : mem(size, init_byte) {
    ps.resp_hdr.version = 1;
    ps.resp_hdr.lockdown_state = 1;
    ps.resp_hdr.active_half = 0;
    ps.resp_hdr.region_count = 2;
    ps.region_state[0].validation_state = PAYLOAD_IMAGE_VALID;
    ps.region_state[1].validation_state = PAYLOAD_IMAGE_INVALID;
    ps.region_state[1].failure_reason =
        PAYLOAD_VALIDATION_ERROR_INVALID_DESCRIPTOR;
  }

  void MakeResp(uint16_t result, const void* payload, size_t len) {
    pending_resp.resize(sizeof(struct hoth_host_response) + len);
    auto* hdr =
        reinterpret_cast<struct hoth_host_response*>(pending_resp.data());
    std::memset(hdr, 0, sizeof(*hdr));
    hdr->struct_version = HOTH_HOST_RESPONSE_VERSION;
    hdr->result = result;
    hdr->data_len = static_cast<uint16_t>(len);
    if (len > 0 && payload != nullptr) {
      std::memcpy(pending_resp.data() + sizeof(*hdr), payload, len);
    }
    hdr->checksum = libhoth_calculate_checksum(
        hdr, sizeof(*hdr),
        len > 0 ? pending_resp.data() + sizeof(*hdr) : nullptr, len);
  }

  libhoth_error HandleSend(const void* req, size_t) {
    const auto* hdr = static_cast<const struct hoth_host_request*>(req);
    const uint8_t* body =
        static_cast<const uint8_t*>(req) + sizeof(struct hoth_host_request);
    if (hdr->command ==
        HOTH_CMD_BOARD_SPECIFIC_BASE + HOTH_PRV_CMD_HOTH_PAYLOAD_STATUS) {
      MakeResp(HOTH_RES_SUCCESS, &ps, sizeof(ps));
      return HOTH_SUCCESS;
    }
    if (hdr->command == kCmd) {
      const auto* pkt =
          reinterpret_cast<const struct payload_update_packet*>(body);
      const uint8_t* data = body + sizeof(*pkt);
      switch (pkt->type) {
        case PAYLOAD_UPDATE_READ: {
          read_calls++;
          if (pkt->offset >= mem.size() ||
              pkt->len > mem.size() - pkt->offset) {
            MakeResp(HOTH_RES_INVALID_PARAM, nullptr, 0);
          } else {
            MakeResp(HOTH_RES_SUCCESS, mem.data() + pkt->offset, pkt->len);
          }
          return HOTH_SUCCESS;
        }
        case PAYLOAD_UPDATE_ERASE: {
          erase_calls++;
          if (pkt->offset >= mem.size() ||
              pkt->len > mem.size() - pkt->offset ||
              (pkt->offset % kSectorErase) != 0 ||
              (pkt->len % kSectorErase) != 0) {
            MakeResp(HOTH_RES_INVALID_PARAM, nullptr, 0);
          } else {
            std::memset(mem.data() + pkt->offset, 0xFF, pkt->len);
            MakeResp(HOTH_RES_SUCCESS, nullptr, 0);
          }
          return HOTH_SUCCESS;
        }
        case PAYLOAD_UPDATE_CONTINUE: {
          write_calls++;
          if (pkt->offset >= mem.size() ||
              pkt->len > mem.size() - pkt->offset) {
            MakeResp(HOTH_RES_INVALID_PARAM, nullptr, 0);
          } else {
            for (uint32_t i = 0; i < pkt->len; ++i) {
              mem[pkt->offset + i] &= data[i];
            }
            MakeResp(HOTH_RES_SUCCESS, nullptr, 0);
          }
          return HOTH_SUCCESS;
        }
        case PAYLOAD_UPDATE_VERIFY_DESCRIPTOR: {
          verify_desc_called = true;
          if (verify_desc_unsupported) {
            MakeResp(HOTH_RES_INVALID_PARAM, nullptr, 0);
          } else {
            MakeResp(HOTH_RES_SUCCESS, nullptr, 0);
          }
          return HOTH_SUCCESS;
        }
        case PAYLOAD_UPDATE_VERIFY: {
          verify_full_called = true;
          MakeResp(HOTH_RES_SUCCESS, nullptr, 0);
          return HOTH_SUCCESS;
        }
        case PAYLOAD_UPDATE_FINALIZE: {
          finalize_called = true;
          MakeResp(HOTH_RES_ACCESS_DENIED, nullptr, 0);
          return HOTH_SUCCESS;
        }
        default:
          MakeResp(HOTH_RES_INVALID_PARAM, nullptr, 0);
          return HOTH_SUCCESS;
      }
    }
    MakeResp(HOTH_RES_INVALID_COMMAND, nullptr, 0);
    return HOTH_SUCCESS;
  }

  libhoth_error HandleReceive(void* resp, size_t max_len, size_t* actual) {
    if (pending_resp.size() > max_len) {
      return LIBHOTH_ERR_CONSTRUCT(HOTH_CTX_CMD_EXEC, HOTH_HOST_SPACE_LIBHOTH,
                                   LIBHOTH_ERR_RESPONSE_BUFFER_OVERFLOW);
    }
    std::memcpy(resp, pending_resp.data(), pending_resp.size());
    *actual = pending_resp.size();
    return HOTH_SUCCESS;
  }
};

std::vector<uint8_t> MakeTestCr51Image(size_t total_size, uint8_t fill_byte) {
  // Layout: [0..64K) STATIC, [64K..128K) STATIC descriptor, [128K..end) rwfs
  // (PERSISTENT, all 0xFF).
  std::vector<uint8_t> img(total_size, 0xFF);
  std::memset(img.data(), fill_byte, kBlockErase);

  struct image_descriptor descr = {};
  descr.descriptor_magic = TITAN_IMAGE_DESCRIPTOR_MAGIC;
  descr.descriptor_major = 1;
  descr.descriptor_offset = kBlockErase;
  descr.descriptor_area_size = 4096;
  descr.hash_type = HASH_SHA2_256;
  descr.region_count = 3;
  descr.image_size = static_cast<uint32_t>(total_size);
  std::memcpy(img.data() + kBlockErase, &descr, sizeof(descr));

  struct image_region regions[3] = {};
  regions[0].region_offset = 0;
  regions[0].region_size = kBlockErase;
  regions[0].region_attributes = IMAGE_REGION_STATIC;
  regions[1].region_offset = kBlockErase;
  regions[1].region_size = kBlockErase;
  regions[1].region_attributes = IMAGE_REGION_STATIC;
  regions[2].region_offset = 2 * kBlockErase;
  regions[2].region_size = static_cast<uint32_t>(total_size - 2 * kBlockErase);
  regions[2].region_attributes = IMAGE_REGION_PERSISTENT;
  std::memcpy(img.data() + kBlockErase + sizeof(descr), regions,
              sizeof(regions));
  return img;
}

int WriteTempImage(const std::vector<uint8_t>& img) {
  std::string path = testing::TempDir() + "/libhoth_stage_XXXXXX";
  int fd = mkstemp(&path[0]);
  if (fd >= 0) {
    unlink(path.c_str());
    ssize_t n = write(fd, img.data(), img.size());
    if (n != static_cast<ssize_t>(img.size())) {
      close(fd);
      return -1;
    }
  }
  return fd;
}

}  // namespace

TEST_F(LibHothTest, payload_erase_static_skips_blank_persistent_region) {
  constexpr size_t kSize = 4 * kBlockErase;  // 256 KiB
  auto img = MakeTestCr51Image(kSize, 0x5A);
  int fd = WriteTempImage(img);
  ASSERT_GE(fd, 0);

  FakeStagingFlash flash(kSize, 0xCC);
  EXPECT_CALL(mock_, send)
      .WillRepeatedly(
          [&flash](struct libhoth_device*, const void* req, size_t len) {
            return flash.HandleSend(req, len);
          });
  EXPECT_CALL(mock_, receive)
      .WillRepeatedly([&flash](struct libhoth_device*, void* resp,
                               size_t max_len, size_t* actual, int) {
        return flash.HandleReceive(resp, max_len, actual);
      });

  struct libhoth_payload_stage_stats stats = {};
  EXPECT_EQ(libhoth_payload_update_erase_static_fd(&hoth_dev_, fd, img.size(),
                                                   0, &stats),
            HOTH_SUCCESS);
  close(fd);

  EXPECT_EQ(stats.used_full_erase_fallback, 0u);
  EXPECT_EQ(stats.erased_bytes, 2 * kBlockErase);
  EXPECT_EQ(flash.mem[0], 0xFF);
  EXPECT_EQ(flash.mem[2 * kBlockErase], 0xCC);
}

TEST_F(LibHothTest, payload_erase_static_falls_back_on_stale_descriptor) {
  constexpr size_t kSize = 4 * kBlockErase;
  auto img = MakeTestCr51Image(kSize, 0x33);
  int fd = WriteTempImage(img);
  ASSERT_GE(fd, 0);

  FakeStagingFlash flash(kSize, 0xCC);
  // Pretend staging flash has a stale descriptor at 0x30000 (inside rwfs).
  flash.ps.region_state[1].validation_state = PAYLOAD_DESCRIPTOR_VALID;
  flash.ps.region_state[1].failure_reason = PAYLOAD_VALIDATION_SUCCESS;
  flash.ps.region_state[1].descriptor_offset = 3 * kBlockErase;

  EXPECT_CALL(mock_, send)
      .WillRepeatedly(
          [&flash](struct libhoth_device*, const void* req, size_t len) {
            return flash.HandleSend(req, len);
          });
  EXPECT_CALL(mock_, receive)
      .WillRepeatedly([&flash](struct libhoth_device*, void* resp,
                               size_t max_len, size_t* actual, int) {
        return flash.HandleReceive(resp, max_len, actual);
      });

  struct libhoth_payload_stage_stats stats = {};
  EXPECT_EQ(libhoth_payload_update_erase_static_fd(&hoth_dev_, fd, img.size(),
                                                   0, &stats),
            HOTH_SUCCESS);
  close(fd);

  EXPECT_EQ(stats.used_full_erase_fallback, 1u);
  EXPECT_EQ(stats.erased_bytes, kSize);
  EXPECT_EQ(flash.mem[3 * kBlockErase], 0xFF);
}

TEST_F(LibHothTest, payload_stage_static_blind_and_no_finalize) {
  constexpr size_t kSize = 4 * kBlockErase;  // 256 KiB
  auto img = MakeTestCr51Image(kSize, 0x5A);
  int fd = WriteTempImage(img);
  ASSERT_GE(fd, 0);

  FakeStagingFlash flash(kSize, 0xCC);
  EXPECT_CALL(mock_, send)
      .WillRepeatedly(
          [&flash](struct libhoth_device*, const void* req, size_t len) {
            return flash.HandleSend(req, len);
          });
  EXPECT_CALL(mock_, receive)
      .WillRepeatedly([&flash](struct libhoth_device*, void* resp,
                               size_t max_len, size_t* actual, int) {
        return flash.HandleReceive(resp, max_len, actual);
      });

  struct libhoth_payload_stage_options opts = {};
  opts.erase_mode = LIBHOTH_PAYLOAD_ERASE_STATIC;
  opts.write_mode = LIBHOTH_PAYLOAD_WRITE_BLIND;
  opts.verify_mode = LIBHOTH_PAYLOAD_VERIFY_AUTO;
  struct libhoth_payload_stage_stats stats = {};

  EXPECT_EQ(libhoth_payload_update_stage_fd(&hoth_dev_, fd, img.size(), &opts,
                                            &stats),
            HOTH_SUCCESS);
  close(fd);

  // Only static [0..128 KiB) should have been erased (not rwfs [128K..256K)).
  EXPECT_EQ(stats.used_full_erase_fallback, 0u);
  EXPECT_EQ(stats.erased_bytes, 2 * kBlockErase);
  EXPECT_FALSE(flash.finalize_called);
  EXPECT_TRUE(flash.verify_desc_called);
  EXPECT_EQ(std::memcmp(flash.mem.data(), img.data(), 2 * kBlockErase), 0);
  // Non-static rwfs untouched (still 0xCC).
  EXPECT_EQ(flash.mem[2 * kBlockErase], 0xCC);
}

TEST_F(LibHothTest, payload_stage_static_falls_back_on_stale_descriptor) {
  constexpr size_t kSize = 4 * kBlockErase;
  auto img = MakeTestCr51Image(kSize, 0x33);
  int fd = WriteTempImage(img);
  ASSERT_GE(fd, 0);

  FakeStagingFlash flash(kSize, 0xCC);
  // Pretend staging flash has a stale descriptor at 0x30000 (inside rwfs).
  flash.ps.region_state[1].validation_state = PAYLOAD_DESCRIPTOR_VALID;
  flash.ps.region_state[1].failure_reason = PAYLOAD_VALIDATION_SUCCESS;
  flash.ps.region_state[1].descriptor_offset = 3 * kBlockErase;

  EXPECT_CALL(mock_, send)
      .WillRepeatedly(
          [&flash](struct libhoth_device*, const void* req, size_t len) {
            return flash.HandleSend(req, len);
          });
  EXPECT_CALL(mock_, receive)
      .WillRepeatedly([&flash](struct libhoth_device*, void* resp,
                               size_t max_len, size_t* actual, int) {
        return flash.HandleReceive(resp, max_len, actual);
      });

  struct libhoth_payload_stage_options opts = {};
  opts.erase_mode = LIBHOTH_PAYLOAD_ERASE_STATIC;
  opts.write_mode = LIBHOTH_PAYLOAD_WRITE_BLIND;
  opts.verify_mode = LIBHOTH_PAYLOAD_VERIFY_NONE;
  struct libhoth_payload_stage_stats stats = {};

  EXPECT_EQ(libhoth_payload_update_stage_fd(&hoth_dev_, fd, img.size(), &opts,
                                            &stats),
            HOTH_SUCCESS);
  close(fd);

  EXPECT_EQ(stats.used_full_erase_fallback, 1u);
  EXPECT_EQ(stats.erased_bytes, kSize);
  EXPECT_EQ(flash.mem[3 * kBlockErase], 0xFF);
}

namespace {
struct FakeSendPayloadHook {
  static libhoth_error next_result;
  static int calls;
  static size_t last_size;
  static std::vector<uint8_t>* target_mem;

  static libhoth_error SendFd(struct libhoth_device*, int fd, size_t image_size,
                              uint32_t) {
    calls++;
    last_size = image_size;
    if (next_result != HOTH_SUCCESS) {
      return next_result;
    }
    if (target_mem != nullptr) {
      std::vector<uint8_t> buf(image_size);
      if (pread(fd, buf.data(), image_size, 0) !=
          static_cast<ssize_t>(image_size)) {
        return LIBHOTH_ERR_CONSTRUCT(HOTH_CTX_CMD_EXEC, HOTH_HOST_SPACE_POSIX,
                                     EIO);
      }
      for (size_t i = 0; i < image_size && i < target_mem->size(); ++i) {
        if (buf[i] != 0xFF) {
          (*target_mem)[i] &= buf[i];
        }
      }
    }
    return HOTH_SUCCESS;
  }
};
libhoth_error FakeSendPayloadHook::next_result = HOTH_SUCCESS;
int FakeSendPayloadHook::calls = 0;
size_t FakeSendPayloadHook::last_size = 0;
std::vector<uint8_t>* FakeSendPayloadHook::target_mem = nullptr;
}  // namespace

TEST_F(LibHothTest, payload_stage_auto_uses_send_payload_fast_path) {
  auto img = MakeTestCr51Image(3 * kBlockErase, 0x33);
  FakeStagingFlash flash(img.size(), 0xAA);
  flash.ps.region_state[1].validation_state = PAYLOAD_IMAGE_VALID;
  flash.ps.region_state[1].descriptor_offset = kBlockErase;

  EXPECT_CALL(mock_, send)
      .WillRepeatedly(
          [&flash](struct libhoth_device*, const void* req, size_t len) {
            return flash.HandleSend(req, len);
          });
  EXPECT_CALL(mock_, receive)
      .WillRepeatedly([&flash](struct libhoth_device*, void* resp,
                               size_t max_len, size_t* actual, int) {
        return flash.HandleReceive(resp, max_len, actual);
      });

  FakeSendPayloadHook::next_result = HOTH_SUCCESS;
  FakeSendPayloadHook::calls = 0;
  FakeSendPayloadHook::last_size = 0;
  FakeSendPayloadHook::target_mem = &flash.mem;
  hoth_dev_.send_payload_fd = FakeSendPayloadHook::SendFd;

  int fd = WriteTempImage(img);
  ASSERT_GE(fd, 0);

  struct libhoth_payload_stage_options opts = {};
  opts.erase_mode = LIBHOTH_PAYLOAD_ERASE_STATIC;
  opts.write_mode = LIBHOTH_PAYLOAD_WRITE_AUTO;
  opts.verify_mode = LIBHOTH_PAYLOAD_VERIFY_AUTO;
  struct libhoth_payload_stage_stats stats = {};

  EXPECT_EQ(libhoth_payload_update_stage_fd(&hoth_dev_, fd, img.size(), &opts,
                                            &stats),
            HOTH_SUCCESS);
  close(fd);
  hoth_dev_.send_payload_fd = nullptr;

  EXPECT_EQ(FakeSendPayloadHook::calls, 1);
  EXPECT_EQ(FakeSendPayloadHook::last_size, img.size());
  EXPECT_EQ(stats.used_send_payload_fast_path, 1u);
  EXPECT_EQ(stats.write_rpcs, 1u);
  EXPECT_EQ(flash.write_calls, 0u);
  EXPECT_TRUE(flash.verify_desc_called);
  EXPECT_EQ(std::memcmp(flash.mem.data(), img.data(), 2 * kBlockErase), 0);
}

TEST_F(LibHothTest,
       payload_stage_auto_falls_back_on_notsup_and_aborts_on_fail) {
  auto img = MakeTestCr51Image(3 * kBlockErase, 0x55);
  FakeStagingFlash flash(img.size(), 0xAA);
  flash.ps.region_state[1].validation_state = PAYLOAD_IMAGE_VALID;
  flash.ps.region_state[1].descriptor_offset = kBlockErase;

  EXPECT_CALL(mock_, send)
      .WillRepeatedly(
          [&flash](struct libhoth_device*, const void* req, size_t len) {
            return flash.HandleSend(req, len);
          });
  EXPECT_CALL(mock_, receive)
      .WillRepeatedly([&flash](struct libhoth_device*, void* resp,
                               size_t max_len, size_t* actual, int) {
        return flash.HandleReceive(resp, max_len, actual);
      });

  int fd = WriteTempImage(img);
  ASSERT_GE(fd, 0);

  // Case 1: ENOTSUP falls back cleanly to chunked PAYLOAD_UPDATE_CONTINUE.
  FakeSendPayloadHook::next_result =
      LIBHOTH_ERR_CONSTRUCT(HOTH_CTX_CMD_EXEC, HOTH_HOST_SPACE_POSIX, ENOTSUP);
  FakeSendPayloadHook::calls = 0;
  hoth_dev_.send_payload_fd = FakeSendPayloadHook::SendFd;

  struct libhoth_payload_stage_options opts = {};
  opts.erase_mode = LIBHOTH_PAYLOAD_ERASE_STATIC;
  opts.write_mode = LIBHOTH_PAYLOAD_WRITE_AUTO;
  opts.verify_mode = LIBHOTH_PAYLOAD_VERIFY_AUTO;
  struct libhoth_payload_stage_stats stats = {};

  EXPECT_EQ(libhoth_payload_update_stage_fd(&hoth_dev_, fd, img.size(), &opts,
                                            &stats),
            HOTH_SUCCESS);
  EXPECT_EQ(FakeSendPayloadHook::calls, 1);
  EXPECT_EQ(stats.used_send_payload_fast_path, 0u);
  EXPECT_GT(flash.write_calls, 0u);
  EXPECT_EQ(std::memcmp(flash.mem.data(), img.data(), 2 * kBlockErase), 0);

  // Case 2: Mid-transfer failure aborts rather than writing over dirty flash.
  FakeSendPayloadHook::next_result = LIBHOTH_ERR_CONSTRUCT(
      HOTH_CTX_CMD_EXEC, HOTH_HOST_SPACE_LIBHOTH, LIBHOTH_ERR_FAIL);
  uint32_t writes_before = flash.write_calls;
  EXPECT_NE(libhoth_payload_update_stage_fd(&hoth_dev_, fd, img.size(), &opts,
                                            &stats),
            HOTH_SUCCESS);
  EXPECT_EQ(flash.write_calls, writes_before);

  // Case 3: Strict send-payload mode fails when hook is NULL.
  hoth_dev_.send_payload_fd = nullptr;
  opts.write_mode = LIBHOTH_PAYLOAD_WRITE_SEND_PAYLOAD;
  EXPECT_NE(libhoth_payload_update_stage_fd(&hoth_dev_, fd, img.size(), &opts,
                                            &stats),
            HOTH_SUCCESS);
  close(fd);
}
