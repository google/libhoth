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

#include "third_party/embedpqc/shake.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "third_party/embedpqc/keccak.h"

void SHAKE128_init(shake128_ctxt_t* ctxt) {
  keccak_init(ctxt, CONFIG_SHAKE128);
}

void SHAKE128_absorb(shake128_ctxt_t* ctxt, const uint8_t* in, size_t in_len) {
  keccak_absorb(ctxt, in, in_len);
}

void SHAKE128_squeeze(shake128_ctxt_t* ctxt, uint8_t* out, size_t out_len) {
  keccak_squeeze(ctxt, out, out_len);
}

void SHAKE128_free(shake128_ctxt_t* ctxt) { keccak_free(ctxt); }

void SHAKE256_init(shake256_ctxt_t* ctxt) {
  keccak_init(ctxt, CONFIG_SHAKE256);
}

void SHAKE256_absorb(shake256_ctxt_t* ctxt, const uint8_t* in, size_t in_len) {
  keccak_absorb(ctxt, in, in_len);
}

void SHAKE256_squeeze(shake256_ctxt_t* ctxt, uint8_t* out, size_t out_len) {
  keccak_squeeze(ctxt, out, out_len);
}

void SHAKE256_free(shake256_ctxt_t* ctxt) { keccak_free(ctxt); }

void SHAKE256_buffer(uint8_t* out, size_t out_len, const uint8_t* in,
                     size_t in_len) {
  shake256_ctxt_t ctxt;
  SHAKE256_init(&ctxt);
  SHAKE256_absorb(&ctxt, in, in_len);
  SHAKE256_squeeze(&ctxt, out, out_len);
  SHAKE256_free(&ctxt);
}
