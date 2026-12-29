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

use core::fmt::Write;

pub(crate) fn ascii(byte: u8) -> u8 {
    match byte {
        b' '..=b'~' => byte,
        _ => b'.',
    }
}

/// A byte-slice wrapper that implements Display by writing out a `hexdump -C`
/// style hexdump.
pub struct HexDump<'a>(&'a [u8]);
impl core::fmt::Display for HexDump<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.0.is_empty() {
            return Ok(());
        }
        for (index, chunk) in self.0.chunks(16).enumerate() {
            let offset = index * 16;
            write_row(f, offset, chunk)?;
        }
        writeln!(f, "{:08x}", self.0.len())
    }
}

/// Writes a single line of a `hexdump -C` style hexdump, holding the (up to 16)
/// bytes in `chunk` which start at `offset`.
pub(crate) fn write_row(f: &mut impl Write, offset: usize, chunk: &[u8]) -> std::fmt::Result {
    write!(f, "{offset:08x}  ")?;
    for i in 0..8 {
        if let Some(byte) = chunk.get(i) {
            write!(f, "{byte:02x} ")?;
        } else {
            f.write_str("   ")?;
        }
    }
    f.write_str(" ")?;
    for i in 8..16 {
        if let Some(byte) = chunk.get(i) {
            write!(f, "{byte:02x} ")?;
        } else {
            f.write_str("   ")?;
        }
    }
    f.write_str(" |")?;
    for byte in chunk {
        // TODO: This is pretty inefficient; fix once core::ascii::AsciiChar is stable...
        f.write_char(ascii(*byte) as char)?;
    }
    f.write_str("|\n")
}

pub fn format(bytes: &[u8]) -> String {
    format!("{}", HexDump(bytes))
}

#[cfg(test)]
mod test {
    use crate as openprot_hexdump;

    #[test]
    pub fn test_format() {
        assert_eq!(openprot_hexdump::format(b""), "");
        assert_eq!(
            openprot_hexdump::format(b"H"),
            "00000000  48                                                |H|\n\
                   00000001\n"
        );
        assert_eq!(
            openprot_hexdump::format(b"Hello\n "),
            "00000000  48 65 6c 6c 6f 0a 20                              |Hello. |\n\
             00000007\n",
        );
        assert_eq!(
            openprot_hexdump::format(b"Hello\n w"),
            "00000000  48 65 6c 6c 6f 0a 20 77                           |Hello. w|\n\
             00000008\n",
        );
        assert_eq!(
            openprot_hexdump::format(b"Hello\n wo"),
            "00000000  48 65 6c 6c 6f 0a 20 77  6f                       |Hello. wo|\n\
             00000009\n",
        );
        assert_eq!(
            openprot_hexdump::format(b"abcdefghijklmnop"),
            "00000000  61 62 63 64 65 66 67 68  69 6a 6b 6c 6d 6e 6f 70  |abcdefghijklmnop|\n\
             00000010\n",
        );
        assert_eq!(
            openprot_hexdump::format(b"abcdefghijklmnopq"),
            "00000000  61 62 63 64 65 66 67 68  69 6a 6b 6c 6d 6e 6f 70  |abcdefghijklmnop|\n\
             00000010  71                                                |q|\n\
             00000011\n",
        );
        assert_eq!(
            openprot_hexdump::format(&[
                0x5b, 0x6f, 0xb3, 0x40, 0xf4, 0xea, 0x5d, 0x76, 0x74, 0xe9, 0xeb, 0xc5, 0xcb, 0x40,
                0x97, 0x35, 0x7f, 0xc9, 0xd0, 0xb2, 0x8c, 0x24, 0xca, 0x24, 0x9e, 0x4c, 0x09, 0x72,
                0x8c, 0x42, 0xfa, 0xb3, 0x98, 0x7e, 0xc6, 0xd9, 0xb5,
            ]),
            "00000000  5b 6f b3 40 f4 ea 5d 76  74 e9 eb c5 cb 40 97 35  |[o.@..]vt....@.5|\n\
             00000010  7f c9 d0 b2 8c 24 ca 24  9e 4c 09 72 8c 42 fa b3  |.....$.$.L.r.B..|\n\
             00000020  98 7e c6 d9 b5                                    |.~...|\n\
             00000025\n",
        );
    }
}
