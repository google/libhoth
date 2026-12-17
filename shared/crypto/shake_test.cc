// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#include "shared/crypto/shake.h"

#include <gtest/gtest.h>

namespace {

TEST(Shake256Test, EmptyInput) {
  OpenprotShake256Context shake;
  openprot_shake256_init(&shake);

  uint8_t output[64];
  openprot_shake256_squeeze(&shake, output, sizeof(output));
  openprot_shake256_free(&shake);

  static const uint8_t expected[64] = {
      0x46, 0xb9, 0xdd, 0x2b, 0x0b, 0xa8, 0x8d, 0x13, 0x23, 0x3b, 0x3f,
      0xeb, 0x74, 0x3e, 0xeb, 0x24, 0x3f, 0xcd, 0x52, 0xea, 0x62, 0xb8,
      0x1b, 0x82, 0xb5, 0x0c, 0x27, 0x64, 0x6e, 0xd5, 0x76, 0x2f, 0xd7,
      0x5d, 0xc4, 0xdd, 0xd8, 0xc0, 0xf2, 0x00, 0xcb, 0x05, 0x01, 0x9d,
      0x67, 0xb5, 0x92, 0xf6, 0xfc, 0x82, 0x1c, 0x49, 0x47, 0x9a, 0xb4,
      0x86, 0x40, 0x29, 0x2e, 0xac, 0xb3, 0xb7, 0xc4, 0xbe,
  };
  EXPECT_EQ(memcmp(output, expected, sizeof(output)), 0);
}

TEST(Shake256Test, OneByteInput) {
  OpenprotShake256Context shake;
  openprot_shake256_init(&shake);

  uint8_t one_byte = 0x00;
  openprot_shake256_absorb(&shake, &one_byte, 1);

  uint8_t output[32];
  openprot_shake256_squeeze(&shake, output, sizeof(output));
  openprot_shake256_free(&shake);

  static const uint8_t expected[32] = {
      0xb8, 0xd0, 0x1d, 0xf8, 0x55, 0xf7, 0x07, 0x58, 0x82, 0xc6, 0x36,
      0xf6, 0xdd, 0xea, 0xcf, 0x41, 0xe5, 0xde, 0x0b, 0xbf, 0x30, 0x04,
      0x2e, 0xf0, 0xa8, 0x6e, 0x36, 0xf4, 0xb8, 0x60, 0x0d, 0x54,
  };
  EXPECT_EQ(memcmp(output, expected, sizeof(output)), 0);
}

}  // namespace
