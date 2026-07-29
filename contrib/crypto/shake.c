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

#include "mutask/contrib/crypto/shake.h"

#ifdef __riscv
#include "mutask/userlib/src_c/lib.h"
#endif
#include "mutask/error/errors.h"
#include "third_party/embedpqc/shake.h"

#ifdef __riscv
__attribute__((weak)) void abort(void) {
  mutask_exit(MUTASK_ERR_USER_ERR_INVALID_ARGUMENT);
}
#endif

// Compile-time checks to guarantee that the Rust opaque
// MutaskShake256Context definition is large enough to hold the C
// struct shake256_ctxt_t.
_Static_assert(sizeof(MutaskShake256Context) >= sizeof(shake256_ctxt_t),
               "Rust MutaskShake256Context is smaller than "
               "shake256_ctxt_t");

_Static_assert(_Alignof(MutaskShake256Context) >= _Alignof(shake256_ctxt_t),
               "Rust MutaskShake256Context alignment is smaller than "
               "shake256_ctxt_t");

void mutask_shake256_init(MutaskShake256Context* ctx) {
  SHAKE256_init((shake256_ctxt_t*)ctx);
}

void mutask_shake256_absorb(MutaskShake256Context* ctx, const uint8_t* in,
                            size_t in_len) {
  SHAKE256_absorb((shake256_ctxt_t*)ctx, in, in_len);
}

void mutask_shake256_squeeze(MutaskShake256Context* ctx, uint8_t* out,
                             size_t out_len) {
  SHAKE256_squeeze((shake256_ctxt_t*)ctx, out, out_len);
}

void mutask_shake256_free(MutaskShake256Context* ctx) {
  SHAKE256_free((shake256_ctxt_t*)ctx);
}
