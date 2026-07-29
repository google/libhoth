// Copyright 2025 Google LLC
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

#ifndef THIRD_PARTY_EMBEDPQC_SHAKE_H_
#define THIRD_PARTY_EMBEDPQC_SHAKE_H_

#include <stddef.h>
#include <stdint.h>

#include "third_party/embedpqc/keccak.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct keccak_st shake128_ctxt_t;
typedef struct keccak_st shake256_ctxt_t;

void SHAKE128_init(shake128_ctxt_t* ctxt);
void SHAKE128_absorb(shake128_ctxt_t* ctxt, const uint8_t* in, size_t in_len);
void SHAKE128_squeeze(shake128_ctxt_t* ctxt, uint8_t* out, size_t out_len);
void SHAKE128_free(shake128_ctxt_t* ctxt);

void SHAKE256_init(shake256_ctxt_t* ctxt);
void SHAKE256_absorb(shake256_ctxt_t* ctxt, const uint8_t* in, size_t in_len);
void SHAKE256_squeeze(shake256_ctxt_t* ctxt, uint8_t* out, size_t out_len);
void SHAKE256_free(shake256_ctxt_t* ctxt);
void SHAKE256_buffer(uint8_t* out, size_t out_len, const uint8_t* in,
                     size_t in_len);

#ifdef __cplusplus
}
#endif

#endif  // THIRD_PARTY_EMBEDPQC_SHAKE_H_
