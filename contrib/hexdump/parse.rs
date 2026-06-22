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

#[derive(Debug, Eq, PartialEq)]
pub enum ErrorKind {
    TruncatedLine,
    InvalidHexChar,
    UnexpectedEof,
    UnexpectedLineLength,
    AsciiColumnDoesntMatchHex,
    InvalidPadding,
    OffsetNonContiguous,
    UnexpectedLine,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Error {
    pub kind: ErrorKind,
    pub line: usize,
}
impl Error {
    fn new(kind: ErrorKind, line: usize) -> Self {
        Self { kind, line }
    }
}
impl core::error::Error for Error {}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "On line {}, ", self.line)?;
        f.write_str(match self.kind {
            ErrorKind::AsciiColumnDoesntMatchHex => {
                "the ascii column doesn't match the hex column."
            }
            ErrorKind::InvalidHexChar => "there is an invalid hex character.",
            ErrorKind::InvalidPadding => "there is invalid padding.",
            ErrorKind::OffsetNonContiguous => "the offset is non-contiguous.",
            ErrorKind::TruncatedLine => "the line is truncated.",
            ErrorKind::UnexpectedEof => "the end-of-file was hit unexpectedly.",
            ErrorKind::UnexpectedLine => "an unexpected line was found.",
            ErrorKind::UnexpectedLineLength => "the line length was not the expected size.",
        })
    }
}

/// Parse a `hexdump -C` style hexdump.
pub fn parse(s: &str) -> Result<Vec<u8>, Error> {
    parse_bytes(s.as_bytes())
}

/// Parse a `hexdump -C` style hexdump.
pub fn parse_bytes(s: &[u8]) -> Result<Vec<u8>, Error> {
    let mut result = vec![];
    let mut last_line_result = None;
    for (line_index, line) in s.split(|b| *b == b'\n').enumerate() {
        let line_index = line_index + 1;
        let line_result =
            parse_line(line, &mut result).map_err(|kind| Error::new(kind, line_index))?;
        match (last_line_result, line_result) {
            (None, _) => {}
            (Some(LineResult::Full), LineResult::Full) => {}
            (Some(LineResult::Full), LineResult::Short) => {}
            (Some(LineResult::Full), LineResult::NoData) => {}
            (Some(LineResult::Short), LineResult::NoData) => {}
            (Some(LineResult::NoData), LineResult::Blank) => {}
            _ => return Err(Error::new(ErrorKind::UnexpectedLine, line_index)),
        }
        last_line_result = Some(line_result);
    }
    Ok(result)
}

fn parse_nibble(ch: u8) -> Result<usize, ErrorKind> {
    match ch {
        b'0'..=b'9' => Ok(usize::from(ch - b'0')),
        b'a'..=b'f' => Ok(0xa + usize::from(ch - b'a')),
        _ => Err(ErrorKind::InvalidHexChar),
    }
}

#[derive(Clone, Copy)]
enum LineResult {
    Blank,
    NoData,
    Short,
    Full,
}
fn parse_line(line: &[u8], result: &mut Vec<u8>) -> Result<LineResult, ErrorKind> {
    const BYTE_OFFSETS: [u8; 16] = [
        10, 13, 16, 19, 22, 25, 28, 31, 35, 38, 41, 44, 47, 50, 53, 56,
    ];
    if line.is_empty() {
        return Ok(LineResult::Blank);
    }
    let start_offset = result.len();
    let offset = parse_hex_fixed::<8>(
        line.get(..8)
            .ok_or(ErrorKind::UnexpectedEof)?
            .try_into()
            .unwrap(),
    )?;
    if offset != start_offset {
        return Err(ErrorKind::OffsetNonContiguous);
    }
    if line.len() == 8 {
        return Ok(LineResult::NoData);
    }

    let left: [u8; 61] = line
        .get(..61)
        .ok_or(ErrorKind::UnexpectedEof)?
        .try_into()
        .unwrap();
    if &left[8..10] != b"  " {
        return Err(ErrorKind::InvalidPadding);
    }
    let mut line_result = LineResult::Full;
    for i in 0..16 {
        let byte_chars = &left[BYTE_OFFSETS[i].into()..][..3];
        if byte_chars[2] != b' ' {
            return Err(ErrorKind::InvalidPadding);
        }
        let byte_chars: [u8; 2] = byte_chars[..2].try_into().unwrap();
        if matches!(line_result, LineResult::Short) {
            if byte_chars != *b"  " {
                return Err(ErrorKind::InvalidPadding);
            }
            continue;
        }
        if byte_chars == *b"  " {
            line_result = LineResult::Short;
            continue;
        }
        result.push(u8::try_from(parse_hex_fixed::<2>(byte_chars)?).unwrap());
    }
    if left[34] != b' ' || left[59] != b' ' {
        return Err(ErrorKind::InvalidPadding);
    }
    let bytes = &result[start_offset..];
    let right = &line[60..];
    if right.len() != bytes.len() + 2 {
        return Err(ErrorKind::TruncatedLine);
    }
    if right.first() != Some(&b'|') || right.last() != Some(&b'|') {
        return Err(ErrorKind::InvalidPadding);
    }
    for (byte, ascii_ch) in bytes.iter().zip(&right[1..][..bytes.len()]) {
        if crate::fmt::ascii(*byte) != *ascii_ch {
            return Err(ErrorKind::AsciiColumnDoesntMatchHex);
        }
    }
    Ok(line_result)
}

/// Parses `N`` hex chars into a number.
fn parse_hex_fixed<const N: usize>(s: [u8; N]) -> Result<usize, ErrorKind> {
    assert!(N.is_multiple_of(2));
    assert!(N / 2 <= size_of::<usize>());

    let mut result = 0_usize;
    for chunk in s.chunks_exact(2) {
        let chunk: [u8; 2] = chunk.try_into().unwrap();
        result <<= 8;
        result |= (parse_nibble(chunk[0])? << 4) | parse_nibble(chunk[1])?
    }
    Ok(result)
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    pub fn test_parse_success() {
        assert_eq!(parse("").unwrap(), vec![]);
        assert_eq!(parse("00000000\n").unwrap(), vec![]);
        assert_eq!(
            parse(
                "00000000  48                                                |H|\n\
                 00000001\n"
            )
            .unwrap(),
            vec![0x48]
        );
        assert_eq!(
            &parse(
                "00000000  48 65 6c 6c 6f 0a 20                              |Hello. |\n\
                 00000007"
            )
            .unwrap(),
            b"Hello\n ",
        );
        assert_eq!(
            &parse(
                "00000000  48 65 6c 6c 6f 0a 20 77                           |Hello. w|\n\
                 00000008\n"
            )
            .unwrap(),
            b"Hello\n w",
        );
        assert_eq!(
            &parse(
                "00000000  48 65 6c 6c 6f 0a 20 77  6f                       |Hello. wo|\n\
                 00000009\n"
            )
            .unwrap(),
            b"Hello\n wo",
        );
        assert_eq!(
            &parse(
                "00000000  61 62 63 64 65 66 67 68  69 6a 6b 6c 6d 6e 6f 70  |abcdefghijklmnop|\n\
                   00000010\n"
            )
            .unwrap(),
            b"abcdefghijklmnop",
        );
        assert_eq!(
            &parse(
                "00000000  61 62 63 64 65 66 67 68  69 6a 6b 6c 6d 6e 6f 70  |abcdefghijklmnop|\n\
                 00000010  71                                                |q|\n\
                 00000011\n"
            )
            .unwrap(),
            b"abcdefghijklmnopq",
        );
        assert_eq!(
            parse(
                "00000000  5b 6f b3 40 f4 ea 5d 76  74 e9 eb c5 cb 40 97 35  |[o.@..]vt....@.5|\n\
                 00000010  7f c9 d0 b2 8c 24 ca 24  9e 4c 09 72 8c 42 fa b3  |.....$.$.L.r.B..|\n\
                 00000020  98 7e c6 d9 b5                                    |.~...|\n\
                 00000025\n"
            )
            .unwrap(),
            vec![
                0x5b, 0x6f, 0xb3, 0x40, 0xf4, 0xea, 0x5d, 0x76, 0x74, 0xe9, 0xeb, 0xc5, 0xcb, 0x40,
                0x97, 0x35, 0x7f, 0xc9, 0xd0, 0xb2, 0x8c, 0x24, 0xca, 0x24, 0x9e, 0x4c, 0x09, 0x72,
                0x8c, 0x42, 0xfa, 0xb3, 0x98, 0x7e, 0xc6, 0xd9, 0xb5,
            ]
        );
    }

    #[test]
    pub fn test_parse_failure() {
        assert_eq!(parse("0"), Err(Error::new(ErrorKind::UnexpectedEof, 1)));
        assert_eq!(
            parse("0000000"),
            Err(Error::new(ErrorKind::UnexpectedEof, 1))
        );
        assert_eq!(
            parse("00000001"),
            Err(Error::new(ErrorKind::OffsetNonContiguous, 1))
        );
        assert_eq!(
            parse("00000000  a"),
            Err(Error::new(ErrorKind::UnexpectedEof, 1))
        );
        assert_eq!(
            parse("00000000  aa"),
            Err(Error::new(ErrorKind::UnexpectedEof, 1))
        );
        assert_eq!(
            parse("00000000  aa                                                ||"),
            Err(Error::new(ErrorKind::TruncatedLine, 1))
        );
        assert_eq!(
            parse("00000000  aa                                                /.|"),
            Err(Error::new(ErrorKind::InvalidPadding, 1))
        );
        assert_eq!(
            parse("00000000  aa                                                |./"),
            Err(Error::new(ErrorKind::InvalidPadding, 1))
        );
        assert_eq!(
            parse("00000000  aa%                                               |.|"),
            Err(Error::new(ErrorKind::InvalidPadding, 1))
        );
        assert_eq!(
            parse("00000000  ga                                                |.|"),
            Err(Error::new(ErrorKind::InvalidHexChar, 1))
        );
        assert_eq!(
            parse("00000000  5b 6f b3 40 f4 ea 5d 76 $74 e9 eb c5 cb 40 97 35  |[o.@..]vt....@.5|"),
            Err(Error::new(ErrorKind::InvalidPadding, 1))
        );
        assert_eq!(
            parse("00000000  5b 6f b3 40 f4 ea 5d 76$ 74 e9 eb c5 cb 40 97 35  |[o.@..]vt....@.5|"),
            Err(Error::new(ErrorKind::InvalidPadding, 1))
        );
        assert_eq!(
            parse("00000000  5b 6f b3 40 f4 ea 5d 76  74 e9 eb c5 cb 40 97 35$ |[o.@..]vt....@.5|"),
            Err(Error::new(ErrorKind::InvalidPadding, 1))
        );
        assert_eq!(
            parse("00000000  5b 6f b3 40 f4 ea 5d 76  74 e9 eb c5 cb 40 97 35 $|[o.@..]vt....@.5|"),
            Err(Error::new(ErrorKind::InvalidPadding, 1))
        );
        assert_eq!(
            parse(
                "00000000  5b 6f b3 40 f4 ea 5d 76  74 e9 eb c5 cb 40 97 35  |[o.@..]vt....@.5|\n\
                 00000011  98 7e c6 d9 b5                                    |.~...|"
            ),
            Err(Error::new(ErrorKind::OffsetNonContiguous, 2))
        );
        assert_eq!(
            parse("00000000  5b 6f b3 40 f4 ea 5d 76  74 e9 eb c5 cb 40 97 35  |[o.@..]vt....@.6|"),
            Err(Error::new(ErrorKind::AsciiColumnDoesntMatchHex, 1))
        );

        assert_eq!(
            parse(
                "00000000  5b 6f b3 40 f4 ea 5d 76  74 e9 eb c5 cb 40 97 35  |[o.@..]vt....@.5|\n\n"
            ),
            Err(Error::new(ErrorKind::UnexpectedLine, 2))
        );

        assert_eq!(
            parse(
                "00000000  48 65 6c 6c 6f 0a 20                              |Hello. |\n\
                 00000007  48                                                |H|\n"
            ),
            Err(Error::new(ErrorKind::UnexpectedLine, 2))
        );
    }
}
