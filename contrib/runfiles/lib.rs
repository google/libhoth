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

use std::path::PathBuf;
use std::sync::OnceLock;

use rules_rust_runfiles::Runfiles;
pub use runfiles as rules_rust_runfiles;

pub fn runfiles() -> &'static Runfiles {
    static RUNFILES: OnceLock<Runfiles> = OnceLock::new();
    RUNFILES.get_or_init(|| Runfiles::create().unwrap())
}

/// Resolves the absolute path to a runfile.
///  
/// For example, if `@mutask//app/example:example_dist` is a data dependency of your
/// crate, then `rlocation!("mutask/app/example/example_dist.elf")` will return
/// the path to this file.
#[macro_export]
macro_rules! rlocation {
    ($path:expr) => {
        $crate::unwrap_rlocation(
            $path,
            $crate::rules_rust_runfiles::rlocation!($crate::runfiles(), $path),
        )
    };
}

/// Reads the contents of a runfile into a `Vec<u8>`.
///
/// For example, if `@mutask//app/example:example_dist` is a data dependency of
/// your crate, then `runfile_bytes!("mutask/app/example/example_dist.elf")`
/// will return the contents of this file.
#[macro_export]
macro_rules! runfile_bytes {
    ($path:expr) => {
        $crate::read_runfile_bytes($crate::rlocation!($path))
    };
}

#[doc(hidden)]
pub fn unwrap_rlocation(path: &str, actual_path: Option<PathBuf>) -> PathBuf {
    let Some(actual_path) = actual_path else {
        panic!("Failed to read runfile: unable to find data dependency for {path:?}");
    };
    actual_path
}

#[doc(hidden)]
pub fn read_runfile_bytes(actual_path: PathBuf) -> Vec<u8> {
    std::fs::read(&actual_path)
        .unwrap_or_else(|e| panic!("Failed to read runfile at {}: {}", actual_path.display(), e))
}

#[cfg(test)]
mod tests {
    use super::rlocation;
    use super::runfile_bytes;

    #[test]
    fn test_rlocation() {
        let path = rlocation!("mutask/contrib/runfiles/lib.rs");
        assert!(path.exists());
    }

    #[test]
    fn test_runfile_bytes() {
        let bytes = runfile_bytes!("mutask/contrib/runfiles/lib.rs");
        assert!(!bytes.is_empty());
    }
}
