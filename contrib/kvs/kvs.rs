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

#![no_std]

use core::ops::Deref;
use mutask_types::error::ErrorCode;
use mutask_types::error::{self};

/// A wrapper for a KVS key that enforces length constraints.
///
/// Keys must be between 1 and 8 bytes, inclusive.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct KvsKey<'a> {
    key: &'a [u8],
}

impl<'a> KvsKey<'a> {
    pub const MAX_KEY_LEN_BYTES: usize = 8;

    /// Creates a new `KvsKey` from a byte slice.
    ///
    /// Returns an error if the key length is invalid.
    pub const fn new(key: &'a [u8]) -> Result<Self, ErrorCode> {
        if !key.is_empty() && key.len() <= Self::MAX_KEY_LEN_BYTES {
            Ok(Self { key })
        } else {
            Err(error::KVS_INVALID_KEY_LENGTH)
        }
    }
}

impl<'a> Deref for KvsKey<'a> {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.key
    }
}

/// Maximum size in bytes of a KVS data object.
pub const MAX_OBJECT_BYTES: usize = 1024;

/// Common trait for Key-Value Store backends.
pub trait Kvs {
    /// Reads the value associated with `key` into `value_buffer`, returning the populated slice.
    fn read<'b>(&mut self, key: KvsKey, value_buffer: &'b mut [u8]) -> Result<&'b [u8], ErrorCode>;

    /// Reads a chunk of the value associated with `key` starting at `offset` into `value_buffer`.
    /// Returns the populated slice of `value_buffer` (which may be shorter than `value_buffer.len()`
    /// if the end of the stored value is reached).
    fn read_chunk<'b>(
        &mut self,
        key: KvsKey,
        offset: usize,
        value_buffer: &'b mut [u8],
    ) -> Result<&'b [u8], ErrorCode>;

    /// Writes `value` (up to `MAX_OBJECT_BYTES`) under `key`, creating or updating the entire entry.
    fn write(&mut self, key: KvsKey, value: &[u8]) -> Result<(), ErrorCode>;

    /// Updates a slice of the object associated with `key` starting at `offset` with `value`
    /// via a read-modify-write operation.
    ///
    /// The write may extend the object (or create it if it does not exist) up to
    /// `MAX_OBJECT_BYTES`. Any gap between the previous end of the object and `offset` is filled
    /// with `0xFF`. Returns `KVS_OFFSET_OUT_OF_BOUNDS` if `offset + value.len()` exceeds
    /// `MAX_OBJECT_BYTES`.
    fn write_chunk(&mut self, key: KvsKey, offset: usize, value: &[u8]) -> Result<(), ErrorCode>;

    /// Deletes the entry for `key`.
    fn delete(&mut self, key: KvsKey) -> Result<(), ErrorCode>;
}

impl<T: Kvs + ?Sized> Kvs for &mut T {
    fn read<'b>(&mut self, key: KvsKey, value_buffer: &'b mut [u8]) -> Result<&'b [u8], ErrorCode> {
        (**self).read(key, value_buffer)
    }

    fn read_chunk<'b>(
        &mut self,
        key: KvsKey,
        offset: usize,
        value_buffer: &'b mut [u8],
    ) -> Result<&'b [u8], ErrorCode> {
        (**self).read_chunk(key, offset, value_buffer)
    }

    fn write(&mut self, key: KvsKey, value: &[u8]) -> Result<(), ErrorCode> {
        (**self).write(key, value)
    }

    fn write_chunk(&mut self, key: KvsKey, offset: usize, value: &[u8]) -> Result<(), ErrorCode> {
        (**self).write_chunk(key, offset, value)
    }

    fn delete(&mut self, key: KvsKey) -> Result<(), ErrorCode> {
        (**self).delete(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_kvs_key_validation() {
        // Valid keys
        assert!(KvsKey::new(b"a").is_ok());
        assert!(KvsKey::new(b"12345678").is_ok());

        // Invalid keys
        assert_eq!(KvsKey::new(b""), Err(error::KVS_INVALID_KEY_LENGTH));
        assert_eq!(
            KvsKey::new(b"123456789"),
            Err(error::KVS_INVALID_KEY_LENGTH)
        );
    }
}
