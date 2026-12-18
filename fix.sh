#!/bin/bash
# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"

# Regenerate checked-in TLV bindings.
for target in $(bazel query 'attr(tags, "tlv_update", //...)' 2>/dev/null); do
  bazel run "$target"
done

# Format and lint-fix Bazel/Starlark files.
bazel run @buildifier_prebuilt//:buildifier -- -mode=fix -lint=fix \
  $(git ls-files ':(glob)**/BUILD' ':(glob)**/BUILD.bazel' ':(glob)**/*.bzl' ':(glob)**/*.BUILD' MODULE.bazel)

# Format Rust sources.
bazel run @rules_rust//:rustfmt

# Note: C/C++/Protobuf formatting is checked in CI using clang-format 21
# (.github/workflows/clang-format.yaml) rather than a Bazel toolchain.
