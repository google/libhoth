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

//! Opcodes, register layouts, and polling budgets shared across supported SPI NOR flash families.

/// Status Register (`RDSR 0x05`) and Write In Progress (`WIP`) bit used in unit test expectations.
#[cfg(test)]
pub(crate) const OP_RDSR: u8 = 0x05;
#[cfg(test)]
pub(crate) const SR_WIP: u8 = 1 << 0;
