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

#include "tools/htool/htool_authz_command.h"

#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "protocol/chipinfo.h"
#include "tools/htool/host_commands.h"
#include "transports/libhoth_device.h"

namespace {

constexpr uint32_t kTagPKEY = 0x59454b50u;  // "PKEY"
constexpr uint32_t kTagSIGN = 0x4e474953u;  // "SIGN"
constexpr uint32_t kTagM4P2 = 0x3250344du;  // "M4P2"
constexpr uint32_t kKeyDomainAuthzCmd = 0x444d4341u;
constexpr size_t kHybridPubMatSize = 32 + 32 + 1312;  // 1376 bytes
constexpr size_t kHybridSigMatSize = 32 + 32 + 2420;  // 2484 bytes
constexpr size_t kExpectedSignedSacrSize = 4004;

std::string BytesToHex(const uint8_t* data, size_t len) {
  std::string hex;
  hex.reserve(len * 2);
  char buf[3];
  for (size_t i = 0; i < len; ++i) {
    std::snprintf(buf, sizeof(buf), "%02x", data[i]);
    hex.append(buf, 2);
  }
  return hex;
}

void AppendLe16(std::vector<uint8_t>& out, uint16_t v) {
  out.push_back(static_cast<uint8_t>(v & 0xffu));
  out.push_back(static_cast<uint8_t>((v >> 8) & 0xffu));
}

void AppendLe32(std::vector<uint8_t>& out, uint32_t v) {
  out.push_back(static_cast<uint8_t>(v & 0xffu));
  out.push_back(static_cast<uint8_t>((v >> 8) & 0xffu));
  out.push_back(static_cast<uint8_t>((v >> 16) & 0xffu));
  out.push_back(static_cast<uint8_t>((v >> 24) & 0xffu));
}

std::vector<uint8_t> MakeTlv(uint32_t tag,
                             const std::vector<uint8_t>& payload) {
  std::vector<uint8_t> out;
  uint16_t word_len = HOTH_TLV_WORD_LEN(payload.size());
  uint8_t pad = HOTH_TLV_PADDING_BYTES(payload.size());
  AppendLe32(out, tag);
  AppendLe16(out, word_len);
  out.push_back(0);
  out.push_back(pad);
  out.insert(out.end(), payload.begin(), payload.end());
  out.insert(out.end(), pad, 0);
  return out;
}

std::vector<uint8_t> MakeSignedSacr(const std::vector<uint8_t>& acmd) {
  std::vector<uint8_t> pub_mat(kHybridPubMatSize, 0xaa);
  std::vector<uint8_t> pub_m4p2 = MakeTlv(kTagM4P2, pub_mat);

  std::vector<uint8_t> pkey_payload;
  AppendLe32(pkey_payload, kKeyDomainAuthzCmd);
  pkey_payload.insert(pkey_payload.end(), pub_m4p2.begin(), pub_m4p2.end());
  std::vector<uint8_t> pkey = MakeTlv(kTagPKEY, pkey_payload);

  std::vector<uint8_t> sig_mat(kHybridSigMatSize, 0xbb);
  std::vector<uint8_t> sig_m4p2 = MakeTlv(kTagM4P2, sig_mat);
  std::vector<uint8_t> sign = MakeTlv(kTagSIGN, sig_m4p2);

  std::vector<uint8_t> sigc_payload;
  sigc_payload.insert(sigc_payload.end(), pkey.begin(), pkey.end());
  sigc_payload.insert(sigc_payload.end(), sign.begin(), sign.end());
  std::vector<uint8_t> sigc = MakeTlv(HOTH_TLV_TAG_SIGC, sigc_payload);

  std::vector<uint8_t> sacr_payload;
  sacr_payload.insert(sacr_payload.end(), acmd.begin(), acmd.end());
  sacr_payload.insert(sacr_payload.end(), sigc.begin(), sigc.end());
  return MakeTlv(HOTH_TLV_TAG_SACR, sacr_payload);
}

TEST(HtoolAuthzCommandTest, BuildAndRoundTripLegacyV1) {
  struct hoth_response_chip_info chipinfo = {};
  chipinfo.version = 0;
  chipinfo.data.hoth_device_id.hardware_identity = 0x1122334455667788ULL;

  const uint32_t nonce[8] = {0x01020304, 0x05060708, 0x090a0b0c, 0x0d0e0f10,
                             0x11121314, 0x15161718, 0x191a1b1c, 0x1d1e1f20};
  uint8_t built[256] = {};
  size_t built_len = 0;
  ASSERT_EQ(authz_command_build_request(&chipinfo, /*opcode=*/5,
                                        /*key_info=*/0xdeadbeefu, nonce, built,
                                        sizeof(built), &built_len),
            0);
  ASSERT_EQ(built_len, sizeof(struct hoth_authorized_command_request));

  struct hoth_authorized_command_request req = {};
  std::memcpy(&req, built, sizeof(req));
  EXPECT_EQ(req.version, AUTHORIZED_COMMAND_VERSION);
  EXPECT_EQ(req.size, sizeof(req));
  EXPECT_EQ(req.key_info, 0xdeadbeefu);
  EXPECT_EQ(req.dev_id_0, 0x55667788u);
  EXPECT_EQ(req.dev_id_1, 0x11223344u);
  EXPECT_EQ(req.opcode, 5u);
  EXPECT_EQ(std::memcmp(req.nonce, nonce, sizeof(nonce)), 0);

  // Simulate signature bytes that happen to collide with "ACMD" or "SACR".
  built[0] = 'A';
  built[1] = 'C';
  built[2] = 'M';
  built[3] = 'D';
  std::string hex = BytesToHex(built, built_len);

  uint8_t decoded[256] = {};
  size_t decoded_len = 0;
  uint8_t cmd_version = 0xff;
  ASSERT_EQ(authz_command_hex_to_struct(hex.c_str(), decoded, sizeof(decoded),
                                        &decoded_len, &cmd_version),
            0);
  EXPECT_EQ(cmd_version, 0);
  EXPECT_EQ(decoded_len, built_len);
  EXPECT_EQ(std::memcmp(decoded, built, built_len), 0);
}

TEST(HtoolAuthzCommandTest, LegacyV1RejectsDeclaredPayload) {
  struct hoth_authorized_command_request req = {};
  req.version = AUTHORIZED_COMMAND_VERSION;
  req.size = sizeof(req) + 16;
  std::string hex =
      BytesToHex(reinterpret_cast<const uint8_t*>(&req), sizeof(req));

  uint8_t out[256] = {};
  size_t out_len = 0;
  EXPECT_NE(authz_command_hex_to_struct(hex.c_str(), out, sizeof(out), &out_len,
                                        nullptr),
            0);
}

TEST(HtoolAuthzCommandTest, BuildV2TlvExactLayoutAndChipInfoReversal) {
  // Canonical unreversed OpenTitan device ID bytes (32 bytes: 0x00..0x1f).
  std::array<uint8_t, OPENTITAN_DEVICE_ID_LEN> canonical_id;
  for (size_t i = 0; i < canonical_id.size(); ++i) {
    canonical_id[i] = static_cast<uint8_t>(i);
  }
  const uint32_t nonce[8] = {0x04030201, 0x08070605, 0x0c0b0a09, 0x100f0e0d,
                             0x14131211, 0x18171615, 0x1c1b1a19, 0x201f1e1d};

  uint8_t tlv_direct[256] = {};
  size_t tlv_direct_len = 0;
  ASSERT_EQ(
      authz_command_build_request_tlv(
          HOTH_CHIP_FAMILY_OPENTITAN, canonical_id.data(), canonical_id.size(),
          /*opcode=*/1, nonce, tlv_direct, sizeof(tlv_direct), &tlv_direct_len),
      0);
  ASSERT_EQ(tlv_direct_len, 92u);

  // Verify exact canonical byte layout matching pie-rot & Portcullis:
  //   ACMD header: "ACMD" (41 43 4d 44), word_len=21 (15 00), reserved=0,
  //   flags=0 version=2 (02 00 00 00), opcode=1 (01 00 00 00), nonce[32]
  //   (01..20) C_ID header: "C_ID" (43 5f 49 44), word_len=9 (09 00),
  //   reserved=0, flags=0 chip_family=2 (02 00 00 00), chip_id[32] (00..1f)
  const std::string expected_hex =
      "41434d4415000000"
      "0200000001000000"
      "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
      "435f494409000000"
      "02000000"
      "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
  EXPECT_EQ(BytesToHex(tlv_direct, tlv_direct_len), expected_hex);

  // Building from deprecated CHIP_INFO (which returns reversed_bytes) must
  // produce the exact same canonical ACMD TLV.
  struct hoth_response_chip_info chipinfo = {};
  chipinfo.version = 1;
  for (size_t i = 0; i < OPENTITAN_DEVICE_ID_LEN; ++i) {
    chipinfo.data.open_titan_device_id[i] =
        canonical_id[OPENTITAN_DEVICE_ID_LEN - 1 - i];
  }
  uint8_t tlv_from_chipinfo[256] = {};
  size_t tlv_from_chipinfo_len = 0;
  ASSERT_EQ(authz_command_build_request(&chipinfo, /*opcode=*/1, /*key_info=*/0,
                                        nonce, tlv_from_chipinfo,
                                        sizeof(tlv_from_chipinfo),
                                        &tlv_from_chipinfo_len),
            0);
  EXPECT_EQ(tlv_from_chipinfo_len, tlv_direct_len);
  EXPECT_EQ(std::memcmp(tlv_from_chipinfo, tlv_direct, tlv_direct_len), 0);
}

TEST(HtoolAuthzCommandTest, ParseChipIdTlv) {
  std::vector<uint8_t> cid_payload;
  AppendLe32(cid_payload, HOTH_CHIP_FAMILY_OPENTITAN);
  for (uint8_t i = 0; i < OPENTITAN_DEVICE_ID_LEN; ++i) {
    cid_payload.push_back(i);
  }
  std::vector<uint8_t> cid_tlv = MakeTlv(HOTH_TLV_TAG_C_ID, cid_payload);
  ASSERT_EQ(cid_tlv.size(), 44u);

  uint32_t family = 0;
  const uint8_t* chip_id = nullptr;
  size_t chip_id_len = 0;
  ASSERT_EQ(authz_command_parse_chip_id_tlv(cid_tlv.data(), cid_tlv.size(),
                                            &family, &chip_id, &chip_id_len),
            0);
  EXPECT_EQ(family, HOTH_CHIP_FAMILY_OPENTITAN);
  ASSERT_EQ(chip_id_len, OPENTITAN_DEVICE_ID_LEN);
  for (size_t i = 0; i < OPENTITAN_DEVICE_ID_LEN; ++i) {
    EXPECT_EQ(chip_id[i], i);
  }

  // Also test unaligned chip_id length (5 bytes -> 3 padding bytes).
  std::vector<uint8_t> short_payload;
  AppendLe32(short_payload, HOTH_CHIP_FAMILY_OPENTITAN);
  short_payload.insert(short_payload.end(), {0xaa, 0xbb, 0xcc, 0xdd, 0xee});
  std::vector<uint8_t> short_tlv = MakeTlv(HOTH_TLV_TAG_C_ID, short_payload);
  ASSERT_EQ(authz_command_parse_chip_id_tlv(short_tlv.data(), short_tlv.size(),
                                            &family, &chip_id, &chip_id_len),
            0);
  EXPECT_EQ(chip_id_len, 5u);
  EXPECT_EQ(chip_id[4], 0xee);

  // Reject non-zero trailing padding byte.
  short_tlv.back() = 0x01;
  EXPECT_NE(authz_command_parse_chip_id_tlv(short_tlv.data(), short_tlv.size(),
                                            &family, &chip_id, &chip_id_len),
            0);

  // Reject wrong tag.
  cid_tlv[0] = 'X';
  EXPECT_NE(authz_command_parse_chip_id_tlv(cid_tlv.data(), cid_tlv.size(),
                                            &family, &chip_id, &chip_id_len),
            0);
}

TEST(HtoolAuthzCommandTest, HexToStructAutoWrapsUnsignedAcmdIntoSacr) {
  std::array<uint8_t, OPENTITAN_DEVICE_ID_LEN> chip_id = {};
  chip_id.fill(0x42);
  const uint32_t nonce[8] = {1, 2, 3, 4, 5, 6, 7, 8};

  uint8_t acmd[128] = {};
  size_t acmd_len = 0;
  ASSERT_EQ(authz_command_build_request_tlv(
                HOTH_CHIP_FAMILY_OPENTITAN, chip_id.data(), chip_id.size(),
                /*opcode=*/2, nonce, acmd, sizeof(acmd), &acmd_len),
            0);
  ASSERT_EQ(acmd_len, 92u);

  std::string acmd_hex = BytesToHex(acmd, acmd_len);
  uint8_t out[256] = {};
  size_t out_len = 0;
  uint8_t cmd_version = 0;
  ASSERT_EQ(authz_command_hex_to_struct(acmd_hex.c_str(), out, sizeof(out),
                                        &out_len, &cmd_version),
            0);
  EXPECT_EQ(cmd_version, AUTHORIZED_COMMAND_VERSION_2);
  ASSERT_EQ(out_len, acmd_len + sizeof(struct hoth_tlv_header));

  // Verify outer SACR header: "SACR", word_len=23 (92/4), reserved=0, flags=0.
  EXPECT_EQ(out[0], 'S');
  EXPECT_EQ(out[1], 'A');
  EXPECT_EQ(out[2], 'C');
  EXPECT_EQ(out[3], 'R');
  EXPECT_EQ(out[4], 23u);
  EXPECT_EQ(out[5], 0u);
  EXPECT_EQ(out[6], 0u);
  EXPECT_EQ(out[7], 0u);
  EXPECT_EQ(std::memcmp(out + 8, acmd, acmd_len), 0);

  // Buffer large enough for raw ACMD (92B) but too small for SACR wrap (100B)
  // must fail safely without buffer overflow.
  uint8_t tight_buf[96] = {};
  EXPECT_NE(
      authz_command_hex_to_struct(acmd_hex.c_str(), tight_buf,
                                  sizeof(tight_buf), &out_len, &cmd_version),
      0);
}

TEST(HtoolAuthzCommandTest, HexToStructAcceptsUnsignedAndSignedSacr) {
  std::array<uint8_t, OPENTITAN_DEVICE_ID_LEN> chip_id = {};
  chip_id.fill(0x77);
  const uint32_t nonce[8] = {10, 20, 30, 40, 50, 60, 70, 80};

  uint8_t acmd_buf[128] = {};
  size_t acmd_len = 0;
  ASSERT_EQ(authz_command_build_request_tlv(
                HOTH_CHIP_FAMILY_OPENTITAN, chip_id.data(), chip_id.size(),
                /*opcode=*/3, nonce, acmd_buf, sizeof(acmd_buf), &acmd_len),
            0);
  std::vector<uint8_t> acmd(acmd_buf, acmd_buf + acmd_len);

  // 1. Unsigned SACR { ACMD } (100 bytes) passes through unchanged.
  std::vector<uint8_t> unsigned_sacr = MakeTlv(HOTH_TLV_TAG_SACR, acmd);
  ASSERT_EQ(unsigned_sacr.size(), 100u);
  std::string unsigned_hex =
      BytesToHex(unsigned_sacr.data(), unsigned_sacr.size());

  uint8_t out[LIBHOTH_MAX_MAILBOX_SIZE] = {};
  size_t out_len = 0;
  uint8_t cmd_version = 0;
  ASSERT_EQ(authz_command_hex_to_struct(unsigned_hex.c_str(), out, sizeof(out),
                                        &out_len, &cmd_version),
            0);
  EXPECT_EQ(cmd_version, AUTHORIZED_COMMAND_VERSION_2);
  EXPECT_EQ(out_len, unsigned_sacr.size());
  EXPECT_EQ(std::memcmp(out, unsigned_sacr.data(), unsigned_sacr.size()), 0);

  // 2. Signed SACR { ACMD, SIGC { PKEY, SIGN } } (4,004 bytes) passes through.
  std::vector<uint8_t> signed_sacr = MakeSignedSacr(acmd);
  ASSERT_EQ(signed_sacr.size(), kExpectedSignedSacrSize);
  std::string signed_hex = BytesToHex(signed_sacr.data(), signed_sacr.size());

  out_len = 0;
  cmd_version = 0;
  ASSERT_EQ(authz_command_hex_to_struct(signed_hex.c_str(), out, sizeof(out),
                                        &out_len, &cmd_version),
            0);
  EXPECT_EQ(cmd_version, AUTHORIZED_COMMAND_VERSION_2);
  EXPECT_EQ(out_len, kExpectedSignedSacrSize);
  EXPECT_EQ(std::memcmp(out, signed_sacr.data(), kExpectedSignedSacrSize), 0);
}

TEST(HtoolAuthzCommandTest, HexToStructRejectsMalformedInputs) {
  std::array<uint8_t, OPENTITAN_DEVICE_ID_LEN> chip_id = {};
  chip_id.fill(0x55);
  const uint32_t nonce[8] = {1, 2, 3, 4, 5, 6, 7, 8};

  uint8_t acmd_buf[128] = {};
  size_t acmd_len = 0;
  ASSERT_EQ(authz_command_build_request_tlv(
                HOTH_CHIP_FAMILY_OPENTITAN, chip_id.data(), chip_id.size(),
                /*opcode=*/1, nonce, acmd_buf, sizeof(acmd_buf), &acmd_len),
            0);
  std::vector<uint8_t> acmd(acmd_buf, acmd_buf + acmd_len);

  uint8_t out[LIBHOTH_MAX_MAILBOX_SIZE] = {};
  size_t out_len = 0;

  // Empty / odd length / non-hex.
  EXPECT_NE(
      authz_command_hex_to_struct("", out, sizeof(out), &out_len, nullptr), 0);
  EXPECT_NE(
      authz_command_hex_to_struct("abc", out, sizeof(out), &out_len, nullptr),
      0);
  EXPECT_NE(
      authz_command_hex_to_struct("zzzz", out, sizeof(out), &out_len, nullptr),
      0);

  // Wrong ACMD version (version = 1 instead of 2).
  {
    std::vector<uint8_t> bad = acmd;
    bad[8] = 1;
    std::string hex = BytesToHex(bad.data(), bad.size());
    EXPECT_NE(authz_command_hex_to_struct(hex.c_str(), out, sizeof(out),
                                          &out_len, nullptr),
              0);
  }

  // Non-zero reserved byte in ACMD header.
  {
    std::vector<uint8_t> bad = acmd;
    bad[6] = 1;
    std::string hex = BytesToHex(bad.data(), bad.size());
    EXPECT_NE(authz_command_hex_to_struct(hex.c_str(), out, sizeof(out),
                                          &out_len, nullptr),
              0);
  }

  // Trailing garbage bytes after ACMD.
  {
    std::vector<uint8_t> bad = acmd;
    bad.insert(bad.end(), {0, 0, 0, 0});
    std::string hex = BytesToHex(bad.data(), bad.size());
    EXPECT_NE(authz_command_hex_to_struct(hex.c_str(), out, sizeof(out),
                                          &out_len, nullptr),
              0);
  }

  // ACMD missing C_ID child.
  {
    std::vector<uint8_t> fixed_only(40, 0);
    fixed_only[0] = AUTHORIZED_COMMAND_VERSION_2;
    fixed_only[4] = 1;
    std::vector<uint8_t> bad = MakeTlv(HOTH_TLV_TAG_ACMD, fixed_only);
    std::string hex = BytesToHex(bad.data(), bad.size());
    EXPECT_NE(authz_command_hex_to_struct(hex.c_str(), out, sizeof(out),
                                          &out_len, nullptr),
              0);
  }

  // SACR with unexpected second child tag (not SIGC).
  {
    std::vector<uint8_t> bogus = MakeTlv(0x41424344u, {1, 2, 3, 4});
    std::vector<uint8_t> sacr_payload = acmd;
    sacr_payload.insert(sacr_payload.end(), bogus.begin(), bogus.end());
    std::vector<uint8_t> bad = MakeTlv(HOTH_TLV_TAG_SACR, sacr_payload);
    std::string hex = BytesToHex(bad.data(), bad.size());
    EXPECT_NE(authz_command_hex_to_struct(hex.c_str(), out, sizeof(out),
                                          &out_len, nullptr),
              0);
  }

  // SACR with extra third child after SIGC.
  {
    std::vector<uint8_t> signed_sacr = MakeSignedSacr(acmd);
    // Rebuild SACR payload with an extra child after SIGC.
    std::vector<uint8_t> extra = MakeTlv(HOTH_TLV_TAG_ARGS, {1, 2, 3, 4});
    std::vector<uint8_t> inner(signed_sacr.begin() + 8, signed_sacr.end());
    inner.insert(inner.end(), extra.begin(), extra.end());
    std::vector<uint8_t> bad = MakeTlv(HOTH_TLV_TAG_SACR, inner);
    std::string hex = BytesToHex(bad.data(), bad.size());
    EXPECT_NE(authz_command_hex_to_struct(hex.c_str(), out, sizeof(out),
                                          &out_len, nullptr),
              0);
  }

  // Unsupported chipinfo version.
  {
    struct hoth_response_chip_info bad_chipinfo = {};
    bad_chipinfo.version = 99;
    EXPECT_NE(authz_command_build_request(&bad_chipinfo, 1, 0, nonce, out,
                                          sizeof(out), &out_len),
              0);
  }
}

}  // namespace
