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

mod diff;
mod fmt;
mod parse;

pub use diff::HexDiff;
pub use diff::assert_eq;
pub use fmt::HexDump;
pub use fmt::format;
pub use parse::parse;
pub use parse::parse_bytes;

#[cfg(test)]
mod test {
    use openprot_golden::assert_eq_golden;
    use std::array;

    use crate as openprot_hexdump;

    #[test]
    pub fn all_bytes() {
        let bytes: [u8; 256] = array::from_fn(|i| u8::try_from(i).unwrap());
        let hex = openprot_hexdump::format(&bytes);
        assert_eq_golden!(&hex, "testdata/all_bytes.golden");
        assert_eq!(&bytes, openprot_hexdump::parse(&hex).unwrap().as_slice())
    }
}
