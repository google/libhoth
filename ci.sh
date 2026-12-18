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

# Build with -Werror on Linux (matching .github/workflows/main.yml).
if [ "$(uname -s)" = "Linux" ]; then
  bazel build --copt="-Werror" //...
else
  bazel build //...
fi

bazel test --test_output=errors //...

bazel run @buildifier_prebuilt//:buildifier -- -mode=diff -lint=warn \
  $(git ls-files ':(glob)**/BUILD' ':(glob)**/BUILD.bazel' ':(glob)**/*.bzl' ':(glob)**/*.BUILD' MODULE.bazel) \
  || { echo "Buildifier check failed; run ./fix.sh" >&2; exit 1; }

bazel build --aspects=@rules_rust//rust:defs.bzl%rustfmt_aspect --output_groups=rustfmt_checks //... \
  || { echo "Rustfmt check failed; run ./fix.sh" >&2; exit 1; }

bazel build --output_groups=+clippy_checks //...

# C/C++/Protobuf formatting is checked separately in CI using clang-format 21
# (.github/workflows/clang-format.yaml).
bazel test --config=asan --test_output=errors //host/... //tools/htool/...
