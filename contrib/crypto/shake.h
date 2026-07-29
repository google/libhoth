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

#ifndef CONTRIB_CRYPTO_SHAKE_H_
#define CONTRIB_CRYPTO_SHAKE_H_

#include <stddef.h>
#include <stdint.h>

#include "mutask/contrib/crypto/shake_rust_bindings.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Initializes a SHAKE256 context.
 */
void mutask_shake256_init(MutaskShake256Context* ctx);

/**
 * Absorbs input bytes incrementally into the SHAKE256 context.
 */
void mutask_shake256_absorb(MutaskShake256Context* ctx, const uint8_t* in,
                            size_t in_len);

/**
 * Squeezes output bytes from the SHAKE256 context.
 */
void mutask_shake256_squeeze(MutaskShake256Context* ctx, uint8_t* out,
                             size_t out_len);

/**
 * Frees any resources associated with the SHAKE256 context.
 */
void mutask_shake256_free(MutaskShake256Context* ctx);

#ifdef __cplusplus
}
#endif

#endif  // CONTRIB_CRYPTO_SHAKE_H_
