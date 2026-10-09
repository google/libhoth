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

/// Operations that a KVS client may be granted on a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KvsPerms(u8);

impl KvsPerms {
    pub const NONE: Self = Self(0);
    /// `read` and `read_chunk`.
    pub const READ: Self = Self(1 << 0);
    /// `write` and `write_chunk` (including truncating an object with an empty `write`).
    pub const WRITE: Self = Self(1 << 1);
    /// `delete`.
    pub const DELETE: Self = Self(1 << 2);
    pub const ALL: Self = Self(Self::READ.0 | Self::WRITE.0 | Self::DELETE.0);

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}

/// What a KVS client may do with one key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KvsKeyPolicy {
    pub perms: KvsPerms,
    /// Maximum size in bytes of the object stored under the key (at most `MAX_OBJECT_BYTES`).
    pub max_size: usize,
}

/// Decides which keys a KVS client may access.
///
/// Implementations only describe the policy; [`PolicyKvs`] enforces it.
pub trait KvsAcl {
    /// Returns the policy for `key`, or `None` if the client may not access it at all.
    fn policy(&self, key: KvsKey) -> Option<KvsKeyPolicy>;
}

/// A `Kvs` wrapper that enforces a [`KvsAcl`].
///
/// Every operation requires the corresponding [`KvsPerms`] for its key, and writes may not extend
/// an object beyond the key's `max_size`. Keys without a policy, and operations without the
/// required permission, fail with `KVS_KEY_NOT_ALLOWED`.
pub struct PolicyKvs<'a, K: Kvs, A: KvsAcl> {
    inner: &'a mut K,
    acl: A,
}

impl<'a, K: Kvs, A: KvsAcl> PolicyKvs<'a, K, A> {
    pub const fn new(inner: &'a mut K, acl: A) -> Self {
        Self { inner, acl }
    }

    /// Returns the policy for `key` if it grants `perms`.
    fn check(&self, key: KvsKey, perms: KvsPerms) -> Result<KvsKeyPolicy, ErrorCode> {
        match self.acl.policy(key) {
            Some(policy) if policy.perms.contains(perms) => Ok(policy),
            _ => Err(error::KVS_KEY_NOT_ALLOWED),
        }
    }
}

impl<'a, K: Kvs, A: KvsAcl> Kvs for PolicyKvs<'a, K, A> {
    fn read<'b>(&mut self, key: KvsKey, value_buffer: &'b mut [u8]) -> Result<&'b [u8], ErrorCode> {
        self.check(key, KvsPerms::READ)?;
        self.inner.read(key, value_buffer)
    }

    fn read_chunk<'b>(
        &mut self,
        key: KvsKey,
        offset: usize,
        value_buffer: &'b mut [u8],
    ) -> Result<&'b [u8], ErrorCode> {
        let policy = self.check(key, KvsPerms::READ)?;
        if offset > policy.max_size {
            return Err(error::KVS_OFFSET_OUT_OF_BOUNDS);
        }
        self.inner.read_chunk(key, offset, value_buffer)
    }

    fn write(&mut self, key: KvsKey, value: &[u8]) -> Result<(), ErrorCode> {
        let policy = self.check(key, KvsPerms::WRITE)?;
        if value.len() > policy.max_size {
            return Err(error::KVS_VALUE_TOO_LONG);
        }
        self.inner.write(key, value)
    }

    fn write_chunk(&mut self, key: KvsKey, offset: usize, value: &[u8]) -> Result<(), ErrorCode> {
        let policy = self.check(key, KvsPerms::WRITE)?;
        let end = offset
            .checked_add(value.len())
            .ok_or(error::KVS_OFFSET_OUT_OF_BOUNDS)?;
        if end > policy.max_size {
            return Err(error::KVS_OFFSET_OUT_OF_BOUNDS);
        }
        self.inner.write_chunk(key, offset, value)
    }

    fn delete(&mut self, key: KvsKey) -> Result<(), ErrorCode> {
        self.check(key, KvsPerms::DELETE)?;
        self.inner.delete(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    extern crate std;
    use std::collections::BTreeMap;
    use std::vec::Vec;

    /// A minimal in-memory `Kvs`.
    #[derive(Default)]
    struct MapKvs(BTreeMap<Vec<u8>, Vec<u8>>);

    impl Kvs for MapKvs {
        fn read<'b>(&mut self, key: KvsKey, buf: &'b mut [u8]) -> Result<&'b [u8], ErrorCode> {
            self.read_chunk(key, 0, buf)
        }

        fn read_chunk<'b>(
            &mut self,
            key: KvsKey,
            offset: usize,
            buf: &'b mut [u8],
        ) -> Result<&'b [u8], ErrorCode> {
            let value = self.0.get(&*key).ok_or(error::PIGWEED_STATUS_NOT_FOUND)?;
            let tail = value.get(offset..).ok_or(error::KVS_OFFSET_OUT_OF_BOUNDS)?;
            let len = tail.len().min(buf.len());
            buf[..len].copy_from_slice(&tail[..len]);
            Ok(&buf[..len])
        }

        fn write(&mut self, key: KvsKey, value: &[u8]) -> Result<(), ErrorCode> {
            self.0.insert(key.to_vec(), value.to_vec());
            Ok(())
        }

        fn write_chunk(
            &mut self,
            key: KvsKey,
            offset: usize,
            value: &[u8],
        ) -> Result<(), ErrorCode> {
            let entry = self.0.entry(key.to_vec()).or_default();
            if entry.len() < offset + value.len() {
                entry.resize(offset + value.len(), 0xFF);
            }
            entry[offset..offset + value.len()].copy_from_slice(value);
            Ok(())
        }

        fn delete(&mut self, key: KvsKey) -> Result<(), ErrorCode> {
            self.0
                .remove(&*key)
                .map(|_| ())
                .ok_or(error::PIGWEED_STATUS_NOT_FOUND)
        }
    }

    /// Grants `rw` (read/write/delete, 4 bytes), `ro` (read only, 4 bytes) and `wo` (write only).
    struct TestAcl;

    impl KvsAcl for TestAcl {
        fn policy(&self, key: KvsKey) -> Option<KvsKeyPolicy> {
            let perms = match &*key {
                b"rw" => KvsPerms::ALL,
                b"ro" => KvsPerms::READ,
                b"wo" => KvsPerms::WRITE,
                _ => return None,
            };
            Some(KvsKeyPolicy { perms, max_size: 4 })
        }
    }

    fn key(k: &[u8]) -> KvsKey<'_> {
        KvsKey::new(k).unwrap()
    }

    #[test]
    fn test_kvs_perms() {
        assert!(KvsPerms::ALL.contains(KvsPerms::READ.union(KvsPerms::DELETE)));
        assert!(KvsPerms::READ.contains(KvsPerms::NONE));
        assert!(!KvsPerms::READ.contains(KvsPerms::WRITE));
    }

    #[test]
    fn test_policy_kvs_enforces_perms() {
        let mut inner = MapKvs::default();
        inner.write(key(b"ro"), b"abc").unwrap();
        let mut kvs = PolicyKvs::new(&mut inner, TestAcl);
        let mut buf = [0u8; 8];
        let denied = Err(error::KVS_KEY_NOT_ALLOWED);

        // Keys without a policy are denied for every operation.
        assert_eq!(kvs.read(key(b"other"), &mut buf), denied);
        assert_eq!(kvs.read_chunk(key(b"other"), 0, &mut buf), denied);
        assert_eq!(kvs.write(key(b"other"), b"x"), denied.map(|_| ()));
        assert_eq!(kvs.write_chunk(key(b"other"), 0, b"x"), denied.map(|_| ()));
        assert_eq!(kvs.delete(key(b"other")), denied.map(|_| ()));

        // A read-only key can be read but not modified.
        assert_eq!(kvs.read(key(b"ro"), &mut buf).unwrap(), b"abc");
        assert_eq!(kvs.read_chunk(key(b"ro"), 1, &mut buf).unwrap(), b"bc");
        assert_eq!(kvs.write(key(b"ro"), b"x"), denied.map(|_| ()));
        assert_eq!(kvs.write_chunk(key(b"ro"), 0, b"x"), denied.map(|_| ()));
        assert_eq!(kvs.delete(key(b"ro")), denied.map(|_| ()));

        // A write-only key can be written but not read or deleted.
        kvs.write(key(b"wo"), b"1234").unwrap();
        kvs.write_chunk(key(b"wo"), 0, b"5").unwrap();
        assert_eq!(kvs.read(key(b"wo"), &mut buf), denied);
        assert_eq!(kvs.read_chunk(key(b"wo"), 0, &mut buf), denied);
        assert_eq!(kvs.delete(key(b"wo")), denied.map(|_| ()));

        // A key with all permissions supports every operation.
        kvs.write(key(b"rw"), b"ab").unwrap();
        kvs.write_chunk(key(b"rw"), 2, b"cd").unwrap();
        assert_eq!(kvs.read(key(b"rw"), &mut buf).unwrap(), b"abcd");
        kvs.delete(key(b"rw")).unwrap();
        assert_eq!(
            kvs.read(key(b"rw"), &mut buf),
            Err(error::PIGWEED_STATUS_NOT_FOUND)
        );
    }

    #[test]
    fn test_policy_kvs_enforces_max_size() {
        let mut inner = MapKvs::default();
        let mut kvs = PolicyKvs::new(&mut inner, TestAcl);
        let mut buf = [0u8; 8];

        // Objects of exactly `max_size` bytes are allowed.
        kvs.write(key(b"rw"), b"1234").unwrap();
        kvs.write_chunk(key(b"rw"), 2, b"56").unwrap();
        assert_eq!(kvs.read_chunk(key(b"rw"), 4, &mut buf).unwrap(), b"");

        // Larger objects are rejected before reaching the backend.
        assert_eq!(
            kvs.write(key(b"rw"), b"12345"),
            Err(error::KVS_VALUE_TOO_LONG)
        );
        assert_eq!(
            kvs.write_chunk(key(b"rw"), 3, b"ab"),
            Err(error::KVS_OFFSET_OUT_OF_BOUNDS)
        );
        assert_eq!(
            kvs.write_chunk(key(b"rw"), usize::MAX, b"ab"),
            Err(error::KVS_OFFSET_OUT_OF_BOUNDS)
        );
        assert_eq!(
            kvs.read_chunk(key(b"rw"), 5, &mut buf),
            Err(error::KVS_OFFSET_OUT_OF_BOUNDS)
        );
        assert_eq!(kvs.read(key(b"rw"), &mut buf).unwrap(), b"1256");
    }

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
