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

#include "htool_mauv.h"

#include <errno.h>
#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include "protocol/host_cmd.h"
#include "protocol/mauv.h"
#include "protocol/opentitan_boot_svc.h"
#include "protocol/opentitan_version.h"
#include "protocol/status.h"
#include "protocol/test/libhoth_device_mock.h"
#include "tools/htool/test/test_util.h"
#include "transports/libhoth_device.h"

using ::testing::_;
using ::testing::DoAll;
using ::testing::HasSubstr;
using ::testing::InSequence;
using ::testing::Not;
using ::testing::Return;
using ::testing::SetArgPointee;

namespace {

HtoolInvocationMock* g_mauv_invocation_mock = nullptr;
struct libhoth_device* g_mock_dev = nullptr;
int g_device_open_calls = 0;

struct opentitan_boot_svc_msg MakeBootSvcMsg(uint32_t type, uint32_t word0,
                                             uint32_t word1) {
  struct opentitan_boot_svc_msg boot_svc_msg = {};
  boot_svc_msg.header.identifier = OPENTITAN_BOOT_SVC_IDENTIFIER;
  boot_svc_msg.header.type = type;
  boot_svc_msg.header.length =
      OPENTITAN_BOOT_SVC_HEADER_SIZE + 2 * sizeof(uint32_t);
  boot_svc_msg.data[0] = word0;
  boot_svc_msg.data[1] = word1;
  return boot_svc_msg;
}

struct opentitan_boot_svc_msg MakeMauvResultMsg(uint32_t floor,
                                                uint32_t status) {
  return MakeBootSvcMsg(OPENTITAN_BOOT_SVC_TYPE_MIN_BL0_SEC_VER_RES, floor,
                        status);
}

struct opentitan_get_version_resp MakeVersionResp(uint32_t bl0_min_sec_ver) {
  struct opentitan_get_version_resp version_resp = {};
  version_resp.bl0_min_sec_ver = bl0_min_sec_ver;
  return version_resp;
}

}  // namespace

extern "C" int htool_get_param_string(const struct htool_invocation* inv,
                                      const char* name, const char** value) {
  (void)inv;
  if (g_mauv_invocation_mock) {
    return g_mauv_invocation_mock->GetParamString(name, value);
  }
  return -1;
}

extern "C" struct libhoth_device* htool_libhoth_device(void) {
  g_device_open_calls++;
  return g_mock_dev;
}

extern "C" void htool_report_error(const char* cmd_name, libhoth_error err) {
  fprintf(stderr, "Error executing %s: 0x%08lx\n", cmd_name,
          static_cast<unsigned long>(err));
}

class HtoolMauvTest : public LibHothTest {
 protected:
  void SetUp() override {
    tmp_dir_path_.clear();
    g_mock_dev = &hoth_dev_;
    g_mauv_invocation_mock = &invocation_mock_;
    g_device_open_calls = 0;

    std::string build_root;
    const char* test_tmpdir = std::getenv("TEST_TMPDIR");
    const char* meson_root = std::getenv("MESON_BUILD_ROOT");
    if (test_tmpdir != nullptr) {
      build_root = test_tmpdir;
    } else if (meson_root != nullptr) {
      build_root = meson_root;
    } else {
      build_root = ".";
    }
    std::string tmpl = build_root + "/htool_mauv_test_dir.XXXXXX";
    ASSERT_NE(mkdtemp(&tmpl[0]), nullptr)
        << "mkdtemp failed: " << strerror(errno);
    tmp_dir_path_ = tmpl;
  }

  void TearDown() override {
    g_mauv_invocation_mock = nullptr;
    g_mock_dev = nullptr;
    if (!tmp_dir_path_.empty()) {
      std::filesystem::remove_all(tmp_dir_path_);
    }
  }

  std::string WriteTempFile(const std::string& name,
                            const std::vector<uint8_t>& data) {
    std::string path = tmp_dir_path_ + "/" + name;
    std::ofstream out(path, std::ios::binary);
    out.write(reinterpret_cast<const char*>(data.data()), data.size());
    out.close();
    return path;
  }

  void ExpectBootSvcAndVersion(
      const struct opentitan_boot_svc_msg& boot_svc_msg,
      const struct opentitan_get_version_resp& version_resp) {
    InSequence seq;
    EXPECT_CALL(mock_, send(_, UsesCommand(HOTH_OPENTITAN_GET_BOOT_SVC_MSG), _))
        .WillOnce(Return(LIBHOTH_OK));
    EXPECT_CALL(mock_, receive)
        .WillOnce(DoAll(CopyResp(&boot_svc_msg, sizeof(boot_svc_msg)),
                        Return(LIBHOTH_OK)));
    EXPECT_CALL(mock_, send(_, UsesCommand(HOTH_OPENTITAN_GET_VERSION), _))
        .WillOnce(Return(LIBHOTH_OK));
    EXPECT_CALL(mock_, receive)
        .WillOnce(DoAll(CopyResp(&version_resp, sizeof(version_resp)),
                        Return(LIBHOTH_OK)));
  }

  HtoolInvocationMock invocation_mock_;
  std::string tmp_dir_path_;
};

TEST_F(HtoolMauvTest, ResultApplied) {
  struct opentitan_boot_svc_msg boot_svc_msg =
      MakeMauvResultMsg(2, OPENTITAN_ROM_ERROR_OK);
  struct opentitan_get_version_resp version_resp = MakeVersionResp(2);
  ExpectBootSvcAndVersion(boot_svc_msg, version_resp);

  struct htool_invocation inv = {};
  testing::internal::CaptureStdout();
  int rc = htool_mauv_result(&inv);
  std::string output = testing::internal::GetCapturedStdout();

  EXPECT_EQ(rc, 0);
  EXPECT_THAT(output, HasSubstr("MAUV update result: applied\n"));
  EXPECT_THAT(output, HasSubstr("  floor: 2\n"));
  EXPECT_THAT(output, HasSubstr("  status: 0x00000739 (OK)\n"));
  EXPECT_THAT(output, HasSubstr("Current BL0 min_sec_ver: 2\n"));
}

TEST_F(HtoolMauvTest, ResultRefused) {
  struct opentitan_boot_svc_msg boot_svc_msg =
      MakeMauvResultMsg(1, OPENTITAN_ROM_ERROR_BOOT_SVC_BAD_SEC_VER);
  struct opentitan_get_version_resp version_resp = MakeVersionResp(1);
  ExpectBootSvcAndVersion(boot_svc_msg, version_resp);

  struct htool_invocation inv = {};
  testing::internal::CaptureStdout();
  int rc = htool_mauv_result(&inv);
  std::string output = testing::internal::GetCapturedStdout();

  EXPECT_EQ(rc, 0);
  EXPECT_THAT(output, HasSubstr("MAUV update result: refused\n"));
  EXPECT_THAT(output, HasSubstr("  floor: 1\n"));
  EXPECT_THAT(output, HasSubstr("  status: 0x03424303 (BAD_SEC_VER)\n"));
  EXPECT_THAT(output, HasSubstr("Current BL0 min_sec_ver: 1\n"));
}

TEST_F(HtoolMauvTest, ResultUnknownStatus) {
  struct opentitan_boot_svc_msg boot_svc_msg = MakeMauvResultMsg(1, 0x12345678);
  struct opentitan_get_version_resp version_resp = MakeVersionResp(1);
  ExpectBootSvcAndVersion(boot_svc_msg, version_resp);

  struct htool_invocation inv = {};
  testing::internal::CaptureStdout();
  int rc = htool_mauv_result(&inv);
  std::string output = testing::internal::GetCapturedStdout();

  EXPECT_EQ(rc, 0);
  EXPECT_THAT(output, HasSubstr("MAUV update result: failed\n"));
  EXPECT_THAT(output, HasSubstr("  floor: 1\n"));
  EXPECT_THAT(output, HasSubstr("  status: 0x12345678\n"));
  EXPECT_THAT(output, HasSubstr("Current BL0 min_sec_ver: 1\n"));
}

TEST_F(HtoolMauvTest, ResultPendingRequest) {
  struct opentitan_boot_svc_msg boot_svc_msg = {};
  boot_svc_msg.header.identifier = OPENTITAN_BOOT_SVC_IDENTIFIER;
  boot_svc_msg.header.type = OPENTITAN_BOOT_SVC_TYPE_MIN_BL0_SEC_VER_REQ;
  boot_svc_msg.header.length =
      OPENTITAN_BOOT_SVC_HEADER_SIZE + sizeof(uint32_t);
  boot_svc_msg.data[0] = 3;
  struct opentitan_get_version_resp version_resp = MakeVersionResp(1);
  ExpectBootSvcAndVersion(boot_svc_msg, version_resp);

  struct htool_invocation inv = {};
  testing::internal::CaptureStdout();
  int rc = htool_mauv_result(&inv);
  std::string output = testing::internal::GetCapturedStdout();

  EXPECT_EQ(rc, 0);
  EXPECT_THAT(
      output,
      HasSubstr("MAUV update result: pending (not handled by ROM_EXT yet)\n"));
  EXPECT_THAT(output, HasSubstr("  requested_floor: 3\n"));
  EXPECT_THAT(output, HasSubstr("Current BL0 min_sec_ver: 1\n"));
}

TEST_F(HtoolMauvTest, ResultOtherBootSvcMessage) {
  struct opentitan_boot_svc_msg boot_svc_msg = MakeBootSvcMsg(0x454e5854, 0, 0);
  struct opentitan_get_version_resp version_resp = MakeVersionResp(1);
  ExpectBootSvcAndVersion(boot_svc_msg, version_resp);

  struct htool_invocation inv = {};
  testing::internal::CaptureStdout();
  int rc = htool_mauv_result(&inv);
  std::string output = testing::internal::GetCapturedStdout();

  EXPECT_EQ(rc, 0);
  EXPECT_THAT(output, HasSubstr("MAUV update result: unavailable"));
  EXPECT_THAT(output, HasSubstr("0x454e5854"));
  EXPECT_THAT(output, HasSubstr("Current BL0 min_sec_ver: 1\n"));
}

TEST_F(HtoolMauvTest, ResultEmptySlot) {
  struct opentitan_boot_svc_msg boot_svc_msg = {};
  struct opentitan_get_version_resp version_resp = MakeVersionResp(0);
  ExpectBootSvcAndVersion(boot_svc_msg, version_resp);

  struct htool_invocation inv = {};
  testing::internal::CaptureStdout();
  int rc = htool_mauv_result(&inv);
  std::string output = testing::internal::GetCapturedStdout();

  EXPECT_EQ(rc, 0);
  EXPECT_THAT(output, HasSubstr("MAUV update result: none"));
  EXPECT_THAT(output, HasSubstr("Current BL0 min_sec_ver: 0\n"));
}

TEST_F(HtoolMauvTest, ResultNoDevice) {
  g_mock_dev = nullptr;

  struct htool_invocation inv = {};
  EXPECT_EQ(htool_mauv_result(&inv), -1);
}

TEST_F(HtoolMauvTest, ResultBootSvcReadError) {
  EXPECT_CALL(mock_, send(_, UsesCommand(HOTH_OPENTITAN_GET_BOOT_SVC_MSG), _))
      .WillOnce(Return(LIBHOTH_ERR_FAIL));

  struct htool_invocation inv = {};
  testing::internal::CaptureStdout();
  int rc = htool_mauv_result(&inv);
  std::string output = testing::internal::GetCapturedStdout();

  EXPECT_EQ(rc, -1);
  EXPECT_TRUE(output.empty());
}

TEST_F(HtoolMauvTest, ResultVersionReadError) {
  struct opentitan_boot_svc_msg boot_svc_msg =
      MakeMauvResultMsg(2, OPENTITAN_ROM_ERROR_OK);
  {
    InSequence seq;
    EXPECT_CALL(mock_, send(_, UsesCommand(HOTH_OPENTITAN_GET_BOOT_SVC_MSG), _))
        .WillOnce(Return(LIBHOTH_OK));
    EXPECT_CALL(mock_, receive)
        .WillOnce(DoAll(CopyResp(&boot_svc_msg, sizeof(boot_svc_msg)),
                        Return(LIBHOTH_OK)));
    EXPECT_CALL(mock_, send(_, UsesCommand(HOTH_OPENTITAN_GET_VERSION), _))
        .WillOnce(Return(LIBHOTH_ERR_FAIL));
  }

  struct htool_invocation inv = {};
  testing::internal::CaptureStdout();
  int rc = htool_mauv_result(&inv);
  std::string output = testing::internal::GetCapturedStdout();

  EXPECT_EQ(rc, -1);
  EXPECT_TRUE(output.empty());
}

TEST_F(HtoolMauvTest, UpdateRejectsFileOverMaxMailboxWithoutOpeningDevice) {
  std::vector<uint8_t> oversized(LIBHOTH_MAX_MAILBOX_SIZE + 1, 0);
  std::memcpy(oversized.data(), MAUV_SIGNED_RECORD_MAGIC, 4);
  std::string path = WriteTempFile("oversized.bin", oversized);

  struct htool_invocation inv = {};
  EXPECT_CALL(invocation_mock_, GetParamString("record-file", _))
      .WillOnce(DoAll(SetArgPointee<1>(path.c_str()), Return(0)));

  EXPECT_EQ(htool_mauv_update(&inv), -1);
  EXPECT_EQ(g_device_open_calls, 0);
}

TEST_F(HtoolMauvTest, UpdateSignedRecordPrintsResetAndResultHint) {
  std::vector<uint8_t> record(4096, 0xaa);
  std::memcpy(record.data(), MAUV_SIGNED_RECORD_MAGIC, 4);
  std::string path = WriteTempFile("signed.mvsd", record);

  struct htool_invocation inv = {};
  EXPECT_CALL(invocation_mock_, GetParamString("record-file", _))
      .WillOnce(DoAll(SetArgPointee<1>(path.c_str()), Return(0)));

  uint32_t dummy = 0;
  EXPECT_CALL(mock_, send(_,
                          UsesCommand(HOTH_CMD_BOARD_SPECIFIC_BASE +
                                      EC_PRV_CMD_UPDATE_MAUV),
                          _))
      .WillOnce(Return(LIBHOTH_OK));
  EXPECT_CALL(mock_, receive)
      .WillOnce(DoAll(CopyResp(&dummy, 0), Return(LIBHOTH_OK)));

  testing::internal::CaptureStdout();
  int rc = htool_mauv_update(&inv);
  std::string output = testing::internal::GetCapturedStdout();

  EXPECT_EQ(rc, 0);
  EXPECT_EQ(g_device_open_calls, 1);
  EXPECT_THAT(output, HasSubstr("MAUV update record accepted.\n"));
  EXPECT_THAT(output, HasSubstr("The RoT will reset so ROM_EXT can apply"));
  EXPECT_THAT(output, HasSubstr("htool mauv result"));
}

TEST_F(HtoolMauvTest, UpdateLegacyRecordDoesNotPrintResetHint) {
  struct haven_mauv legacy = {};
  legacy.struct_version = HAVEN_MAUV_STRUCT_VERSION;
  std::vector<uint8_t> record(sizeof(legacy));
  std::memcpy(record.data(), &legacy, sizeof(legacy));
  std::string path = WriteTempFile("legacy.bin", record);

  struct htool_invocation inv = {};
  EXPECT_CALL(invocation_mock_, GetParamString("record-file", _))
      .WillOnce(DoAll(SetArgPointee<1>(path.c_str()), Return(0)));

  uint32_t dummy = 0;
  EXPECT_CALL(mock_, send(_,
                          UsesCommand(HOTH_CMD_BOARD_SPECIFIC_BASE +
                                      EC_PRV_CMD_UPDATE_MAUV),
                          _))
      .WillOnce(Return(LIBHOTH_OK));
  EXPECT_CALL(mock_, receive)
      .WillOnce(DoAll(CopyResp(&dummy, 0), Return(LIBHOTH_OK)));

  testing::internal::CaptureStdout();
  int rc = htool_mauv_update(&inv);
  std::string output = testing::internal::GetCapturedStdout();

  EXPECT_EQ(rc, 0);
  EXPECT_EQ(g_device_open_calls, 1);
  EXPECT_THAT(output, HasSubstr("MAUV update record accepted.\n"));
  EXPECT_THAT(output, Not(HasSubstr("ROM_EXT")));
  EXPECT_THAT(output, Not(HasSubstr("htool mauv result")));
}
