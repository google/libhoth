// Copyright 2023 The BoringSSL Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#ifndef THIRD_PARTY_EMBEDPQC_KECCAK_H_
#define THIRD_PARTY_EMBEDPQC_KECCAK_H_

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Supported SHAKE configurations.
#define CONFIG_SHAKE128 0
#define CONFIG_SHAKE256 1
#define CONFIG_SHA3_512 2
#define CONFIG_SHA3_256 3

struct keccak_st {
  uint64_t state[25];
  int config;
  int phase;
  size_t rate_bytes;
  size_t absorb_offset;
  size_t squeeze_offset;
};

void keccak_init(struct keccak_st* ctx, int config);
void keccak_absorb(struct keccak_st* ctx, const uint8_t* in, size_t in_len);
void keccak_squeeze(struct keccak_st* ctx, uint8_t* out, size_t out_len);
void keccak_free(struct keccak_st* ctx);

#ifdef __cplusplus
}
#endif

#endif  // THIRD_PARTY_EMBEDPQC_KECCAK_H_
