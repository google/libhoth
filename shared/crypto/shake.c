// Copyright 2026 Google LLC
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

#include "shared/crypto/shake.h"

#include "third_party/embedpqc/shake.h"

// Compile-time checks to guarantee that the Rust opaque
// OpenprotShake256Context definition is large enough to hold the C
// struct shake256_ctxt_t.
_Static_assert(sizeof(OpenprotShake256Context) >= sizeof(shake256_ctxt_t),
               "Rust OpenprotShake256Context is smaller than "
               "shake256_ctxt_t");

_Static_assert(_Alignof(OpenprotShake256Context) >= _Alignof(shake256_ctxt_t),
               "Rust OpenprotShake256Context alignment is smaller than "
               "shake256_ctxt_t");

void openprot_shake256_init(OpenprotShake256Context* ctx) {
  SHAKE256_init((shake256_ctxt_t*)ctx);
}

void openprot_shake256_absorb(OpenprotShake256Context* ctx, const uint8_t* in,
                              size_t in_len) {
  SHAKE256_absorb((shake256_ctxt_t*)ctx, in, in_len);
}

void openprot_shake256_squeeze(OpenprotShake256Context* ctx, uint8_t* out,
                               size_t out_len) {
  SHAKE256_squeeze((shake256_ctxt_t*)ctx, out, out_len);
}

void openprot_shake256_free(OpenprotShake256Context* ctx) {
  SHAKE256_free((shake256_ctxt_t*)ctx);
}
