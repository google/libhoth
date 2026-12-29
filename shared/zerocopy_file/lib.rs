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

//! This crate provides convenience functions for reading and writing
//! zerocopy-compatible structs to and from files.

use std::fs::File;
use std::io::Read;
use std::io::{self};
use std::mem::size_of;
use std::path::Path;

use zerocopy::FromBytes;
use zerocopy::Immutable;
use zerocopy::IntoBytes;

/// Reads a zerocopy-compatible struct from a file.
///
/// This function opens the file at the given `path`, and reads the contents
/// into the result.
///
/// # Errors
///
/// This function will return an error if:
/// - The file cannot be opened or read.
/// - The file's content is smaller than the size of `S`.
/// - The file's content is larger than the size of `S`.
/// - The data read from the file cannot be interpreted as a valid `S`.
pub fn zerocopy_read_file<S: FromBytes + IntoBytes>(path: &Path) -> io::Result<S> {
    let wrap_err = |e: io::Error| {
        io::Error::new(
            e.kind(),
            format!(
                "while reading {} from file {:?}: {}",
                std::any::type_name::<S>(),
                path,
                e
            ),
        )
    };
    let mut result = S::new_zeroed();
    let mut file = File::open(path).map_err(wrap_err)?;
    file.read_exact(result.as_mut_bytes()).map_err(wrap_err)?;
    let mut last = 0_u8;
    if file.read(last.as_mut_bytes()).map_err(wrap_err)? != 0 {
        return Err(wrap_err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "file is larger than expected (expected {} bytes)",
                size_of::<S>(),
            ),
        )));
    }
    Ok(result)
}

/// Writes a zerocopy-compatible struct to a file.
///
/// This function creates or truncates the file at the given `path`, and writes
/// the contents of `value` into it.
///
/// # Errors
///
/// This function will return an error if the file cannot be created or written
pub fn zerocopy_write_file<S: Immutable + IntoBytes>(path: &Path, value: &S) -> io::Result<()> {
    std::fs::write(path, value.as_bytes()).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!(
                "while writing {} to file {:?}: {}",
                std::any::type_name::<S>(),
                path,
                e
            ),
        )
    })
}

#[cfg(test)]
mod test {
    use openprot_temp_dir::TempDir;

    use super::*;

    #[test]
    fn test() {
        use zerocopy_derive::FromBytes;
        use zerocopy_derive::Immutable;
        use zerocopy_derive::IntoBytes;

        #[derive(Debug, Eq, PartialEq, FromBytes, Immutable, IntoBytes)]
        struct TestStruct {
            a: u32,
            b: u32,
        }

        let temp_dir = TempDir::new("test_read_struct").unwrap();
        let file_path = temp_dir.path().join("test_struct.bin");

        let original_struct = TestStruct {
            a: 0x12345678,
            b: 0xabcd,
        };
        zerocopy_write_file(&file_path, &original_struct).unwrap();
        let read_struct: TestStruct = zerocopy_read_file(&file_path).unwrap();
        assert_eq!(read_struct, original_struct);

        assert_eq!(
            std::fs::read(&file_path).unwrap(),
            vec![0x78, 0x56, 0x34, 0x12, 0xcd, 0xab, 0x00, 0x00]
        );

        // Test with a file that's too small
        std::fs::write(&file_path, [0x01, 0x02, 0x03, 0x04]).unwrap();
        temp_dir.assert_error(
            zerocopy_read_file::<TestStruct>(&file_path),
            "while reading openprot_zerocopy_file::test::test::TestStruct from file \"$TEMP/test_struct.bin\": failed to fill whole buffer",
        );

        // Test with a file that's too large
        std::fs::write(
            &file_path,
            [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09],
        )
        .unwrap();
        temp_dir.assert_error(
            zerocopy_read_file::<TestStruct>(&file_path),
            "while reading openprot_zerocopy_file::test::test::TestStruct from file \"$TEMP/test_struct.bin\": file is larger than expected (expected 8 bytes)",
        );
    }
}
