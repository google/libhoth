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

use crate::fmt::write_row;

const ROW_LEN: usize = 16;

/// The number of unchanged rows shown on either side of a differing row.
const CONTEXT_ROWS: usize = 1;

/// The line written in place of the rest of a diff that exceeds the limit set
/// with [`HexDiff::with_max_lines`].
const TRUNCATION_NOTICE: &str = "<remaining diff truncated due to exceeding line limit>\n";

/// The line limit [`assert_eq`] puts on its diff, so that comparing two large,
/// unrelated buffers doesn't produce a huge panic message.
const ASSERT_EQ_MAX_LINES: usize = 1000;

/// A pair of byte slices that implements Display by writing a line-by-line diff
/// of their `hexdump -C` style hexdumps.
///
/// Only rows that differ (and one unchanged row of context on either side) are
/// written. Rows from `a` are prefixed with `-`, rows from `b` with `+`, and
/// unchanged rows with a space; a run of skipped rows is replaced by a blank
/// line.
pub struct HexDiff<'a> {
    a: &'a [u8],
    b: &'a [u8],
    max_lines: Option<usize>,
}

impl<'a> HexDiff<'a> {
    /// Creates a diff of `a` against `b`, with no line limit.
    pub fn new(a: &'a [u8], b: &'a [u8]) -> Self {
        Self {
            a,
            b,
            max_lines: None,
        }
    }

    /// Limits the diff to `max_lines` lines. If the diff is any longer, its
    /// first `max_lines` lines are followed by
    /// `<remaining diff truncated due to exceeding line limit>` instead of the
    /// rest.
    pub fn with_max_lines(self, max_lines: usize) -> Self {
        Self {
            max_lines: Some(max_lines),
            ..self
        }
    }

    fn row_differs(&self, index: usize) -> bool {
        row(self.a, index) != row(self.b, index)
    }

    fn write_diff(&self, f: &mut impl Write) -> core::fmt::Result {
        let row_count = self.a.len().max(self.b.len()).div_ceil(ROW_LEN);
        // The first row that has been neither written nor skipped.
        let mut next_row = 0;
        for index in 0..row_count {
            let first_nearby = index.saturating_sub(CONTEXT_ROWS);
            if !(first_nearby..=index + CONTEXT_ROWS).any(|i| self.row_differs(i)) {
                continue;
            }
            self.write_gap(f, next_row, index)?;
            next_row = index + 1;

            let offset = index * ROW_LEN;
            if self.row_differs(index) {
                let (a, b) = (row(self.a, index), row(self.b, index));
                if !a.is_empty() {
                    f.write_str("-")?;
                    write_row(f, offset, a)?;
                }
                if !b.is_empty() {
                    f.write_str("+")?;
                    write_row(f, offset, b)?;
                }
            } else {
                f.write_str(" ")?;
                write_row(f, offset, row(self.a, index))?;
            }
        }
        self.write_gap(f, next_row, row_count)?;
        if self.a.len() == self.b.len() {
            writeln!(f, " {:08x}", self.a.len())
        } else {
            writeln!(f, "-{:08x}", self.a.len())?;
            writeln!(f, "+{:08x}", self.b.len())
        }
    }

    /// Writes the unchanged rows `start..end`, which are not near any
    /// differing row, as a blank line. A single row is written out instead, as
    /// it takes no more space than the blank line would.
    fn write_gap(&self, f: &mut impl Write, start: usize, end: usize) -> core::fmt::Result {
        match end.saturating_sub(start) {
            0 => Ok(()),
            1 => {
                f.write_str(" ")?;
                write_row(f, start * ROW_LEN, row(self.a, start))
            }
            _ => f.write_str("\n"),
        }
    }
}

/// Returns the bytes in row `index` of `bytes`, which is empty if `bytes` is
/// too short to have that row.
fn row(bytes: &[u8], index: usize) -> &[u8] {
    let rest = bytes.get(index * ROW_LEN..).unwrap_or_default();
    rest.get(..ROW_LEN).unwrap_or(rest)
}

impl core::fmt::Display for HexDiff<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut f = LineLimiter {
            inner: f,
            lines_left: self.max_lines,
            truncated: false,
        };
        match self.write_diff(&mut f) {
            Err(core::fmt::Error) if f.truncated => Ok(()),
            result => result,
        }
    }
}

/// A [`Write`] adapter that passes through at most `lines_left` lines. Writing
/// past them writes [`TRUNCATION_NOTICE`] instead and returns an error, which
/// stops the caller from writing anything more.
struct LineLimiter<W> {
    inner: W,
    lines_left: Option<usize>,
    truncated: bool,
}

impl<W: Write> Write for LineLimiter<W> {
    fn write_str(&mut self, mut s: &str) -> core::fmt::Result {
        while !s.is_empty() {
            if self.lines_left == Some(0) {
                self.inner.write_str(TRUNCATION_NOTICE)?;
                self.truncated = true;
                return Err(core::fmt::Error);
            }
            let (line, rest) = s.split_at(s.find('\n').map_or(s.len(), |i| i + 1));
            self.inner.write_str(line)?;
            if line.ends_with('\n')
                && let Some(lines_left) = &mut self.lines_left
            {
                *lines_left -= 1;
            }
            s = rest;
        }
        Ok(())
    }
}

/// Asserts that two byte slices are equal.
///
/// On failure, the panic message contains a hexdump diff of the two slices
/// (see [`HexDiff`]) rather than both slices in full, truncated after 1000
/// lines.
#[track_caller]
pub fn assert_eq(a: &[u8], b: &[u8]) {
    if a != b {
        panic!(
            "assertion `a == b` failed\n--- a\n+++ b\n{}",
            HexDiff::new(a, b).with_max_lines(ASSERT_EQ_MAX_LINES)
        );
    }
}

#[cfg(test)]
mod test {
    use std::array;

    use crate as openprot_hexdump;
    use openprot_hexdump::HexDiff;

    #[test]
    pub fn test_diff_one_byte() {
        let a: [u8; 0x40] = array::from_fn(|i| u8::try_from(i).unwrap());
        let b: [u8; 0x40] = array::from_fn(|i| {
            if i == 0x25 {
                0xff
            } else {
                u8::try_from(i).unwrap()
            }
        });
        assert_eq!(
            HexDiff::new(&a, &b).to_string(),
            concat!(
                " 00000000  00 01 02 03 04 05 06 07  08 09 0a 0b 0c 0d 0e 0f  |................|\n",
                " 00000010  10 11 12 13 14 15 16 17  18 19 1a 1b 1c 1d 1e 1f  |................|\n",
                "-00000020  20 21 22 23 24 25 26 27  28 29 2a 2b 2c 2d 2e 2f  | !\"#$%&'()*+,-./|\n",
                "+00000020  20 21 22 23 24 ff 26 27  28 29 2a 2b 2c 2d 2e 2f  | !\"#$.&'()*+,-./|\n",
                " 00000030  30 31 32 33 34 35 36 37  38 39 3a 3b 3c 3d 3e 3f  |0123456789:;<=>?|\n",
                " 00000040\n",
            )
        );
    }

    #[test]
    pub fn test_diff_skips_unchanged_rows() {
        let a: [u8; 0x80] = array::from_fn(|i| u8::try_from(i).unwrap());
        let b: [u8; 0x80] = array::from_fn(|i| {
            if i == 0x00 || i == 0x55 {
                b'X'
            } else {
                u8::try_from(i).unwrap()
            }
        });
        assert_eq!(
            HexDiff::new(&a, &b).to_string(),
            concat!(
                "-00000000  00 01 02 03 04 05 06 07  08 09 0a 0b 0c 0d 0e 0f  |................|\n",
                "+00000000  58 01 02 03 04 05 06 07  08 09 0a 0b 0c 0d 0e 0f  |X...............|\n",
                " 00000010  10 11 12 13 14 15 16 17  18 19 1a 1b 1c 1d 1e 1f  |................|\n",
                "\n",
                " 00000040  40 41 42 43 44 45 46 47  48 49 4a 4b 4c 4d 4e 4f  |@ABCDEFGHIJKLMNO|\n",
                "-00000050  50 51 52 53 54 55 56 57  58 59 5a 5b 5c 5d 5e 5f  |PQRSTUVWXYZ[\\]^_|\n",
                "+00000050  50 51 52 53 54 58 56 57  58 59 5a 5b 5c 5d 5e 5f  |PQRSTXVWXYZ[\\]^_|\n",
                " 00000060  60 61 62 63 64 65 66 67  68 69 6a 6b 6c 6d 6e 6f  |`abcdefghijklmno|\n",
                " 00000070  70 71 72 73 74 75 76 77  78 79 7a 7b 7c 7d 7e 7f  |pqrstuvwxyz{|}~.|\n",
                " 00000080\n",
            )
        );
    }

    #[test]
    pub fn test_diff_lengths() {
        assert_eq!(
            HexDiff::new(b"Hello world!", b"Hello world!!").to_string(),
            concat!(
                "-00000000  48 65 6c 6c 6f 20 77 6f  72 6c 64 21              |Hello world!|\n",
                "+00000000  48 65 6c 6c 6f 20 77 6f  72 6c 64 21 21           |Hello world!!|\n",
                "-0000000c\n",
                "+0000000d\n",
            )
        );
        assert_eq!(
            HexDiff::new(b"", b"Hi").to_string(),
            concat!(
                "+00000000  48 69                                             |Hi|\n",
                "-00000000\n",
                "+00000002\n",
            )
        );
        assert_eq!(
            HexDiff::new(b"0123456789abcdefHi", b"0123456789abcdef").to_string(),
            concat!(
                " 00000000  30 31 32 33 34 35 36 37  38 39 61 62 63 64 65 66  |0123456789abcdef|\n",
                "-00000010  48 69                                             |Hi|\n",
                "-00000012\n",
                "+00000010\n",
            )
        );
    }

    #[test]
    pub fn test_diff_unlimited_by_default() {
        assert_eq!(
            HexDiff::new(&[0; 0x40], &[1; 0x40]).to_string(),
            concat!(
                "-00000000  00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00  |................|\n",
                "+00000000  01 01 01 01 01 01 01 01  01 01 01 01 01 01 01 01  |................|\n",
                "-00000010  00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00  |................|\n",
                "+00000010  01 01 01 01 01 01 01 01  01 01 01 01 01 01 01 01  |................|\n",
                "-00000020  00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00  |................|\n",
                "+00000020  01 01 01 01 01 01 01 01  01 01 01 01 01 01 01 01  |................|\n",
                "-00000030  00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00  |................|\n",
                "+00000030  01 01 01 01 01 01 01 01  01 01 01 01 01 01 01 01  |................|\n",
                " 00000040\n",
            )
        );
    }

    #[test]
    pub fn test_diff_max_lines() {
        let diff = || HexDiff::new(b"Hello world!", b"Hello world!!");
        assert_eq!(
            diff().with_max_lines(4).to_string(),
            concat!(
                "-00000000  48 65 6c 6c 6f 20 77 6f  72 6c 64 21              |Hello world!|\n",
                "+00000000  48 65 6c 6c 6f 20 77 6f  72 6c 64 21 21           |Hello world!!|\n",
                "-0000000c\n",
                "+0000000d\n",
            )
        );
        assert_eq!(
            diff().with_max_lines(3).to_string(),
            concat!(
                "-00000000  48 65 6c 6c 6f 20 77 6f  72 6c 64 21              |Hello world!|\n",
                "+00000000  48 65 6c 6c 6f 20 77 6f  72 6c 64 21 21           |Hello world!!|\n",
                "-0000000c\n",
                "<remaining diff truncated due to exceeding line limit>\n",
            )
        );
        assert_eq!(
            diff().with_max_lines(0).to_string(),
            "<remaining diff truncated due to exceeding line limit>\n"
        );
    }

    #[test]
    pub fn test_assert_eq_passes() {
        openprot_hexdump::assert_eq(b"", b"");
        openprot_hexdump::assert_eq(b"Hello", b"Hello");
    }

    #[test]
    #[should_panic(expected = "assertion `a == b` failed\n\
                               --- a\n\
                               +++ b\n\
                               -00000000  48 65 6c 6c 6f")]
    pub fn test_assert_eq_fails() {
        openprot_hexdump::assert_eq(b"Hello", b"Hellp");
    }

    #[test]
    #[should_panic(expected = "\n\
        +00001f30  01 01 01 01 01 01 01 01  01 01 01 01 01 01 01 01  |................|\n\
        <remaining diff truncated due to exceeding line limit>\n")]
    pub fn test_assert_eq_truncates() {
        openprot_hexdump::assert_eq(&[0; 0x2000], &[1; 0x2000]);
    }

    #[test]
    pub fn test_diff_propagates_write_errors() {
        use core::fmt::Write;

        struct FailingWriter;
        impl Write for FailingWriter {
            fn write_str(&mut self, _: &str) -> core::fmt::Result {
                Err(core::fmt::Error)
            }
        }
        let diff = HexDiff::new(b"a", b"b").with_max_lines(0);
        assert_eq!(write!(FailingWriter, "{diff}"), Err(core::fmt::Error));
    }
}
