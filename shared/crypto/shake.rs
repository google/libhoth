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

#![no_std]

pub trait Shake256 {
    /// Absorbs a slice of input bytes incrementally.
    fn absorb(&mut self, data: &[u8]);

    /// Squeezes out the requested length of output bytes into `out` and consumes the instance.
    ///
    /// Returns the populated output slice `out`.
    fn squeeze(self, out: &mut [u8]) -> &mut [u8];
}
