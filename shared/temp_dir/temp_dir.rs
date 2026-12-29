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

use anyhow::anyhow;
use std::io::ErrorKind;
use std::path::Path;
use std::path::PathBuf;
use std::time::SystemTime;
use std::time::UNIX_EPOCH;

pub struct TempDir {
    path: PathBuf,
}
impl TempDir {
    /// Creates a new temporary directory with a given prefix.
    ///
    /// The directory will be created inside `/tmp/` and will have a unique name
    /// generated using the prefix, current timestamp, and a counter.
    ///
    /// The directory and its contents will be deleted when the TempDir is
    /// dropped.
    pub fn new(prefix: &str) -> anyhow::Result<Self> {
        for i in 0..1000 {
            let name = format!(
                "{prefix}-{}-{i}",
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_micros()
            );
            let path = Path::new("/tmp/").join(name);
            match std::fs::create_dir(&path) {
                Ok(()) => return Ok(Self { path }),
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e.into()),
            }
        }
        Err(anyhow!(
            "received already exists error 1000 times while trying to create temp dir"
        ))
    }

    /// Path to the temporary directory.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Helper function for rewriting a path in an error message, replacing the
    /// temporary directory path with a placeholder "$TEMP". This is useful for
    /// making error messages that contain filenames deterministic in tests.
    pub fn rewrite_paths(&self, e: impl std::fmt::Display) -> String {
        let s = format!("{e:#}");
        s.replace(&*self.path().to_string_lossy(), "$TEMP")
    }

    /// Helper function for asserting that a `Result` is an `Err` and that its
    /// error message matches the expected string after path rewriting (see `rewrite_paths`)
    #[track_caller]
    pub fn assert_error<T, E: std::fmt::Display>(
        &self,
        result: Result<T, E>,
        expected_err_str: &str,
    ) {
        assert_eq!(
            self.rewrite_paths(result.map(|_| ()).unwrap_err()),
            expected_err_str,
        );
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.path).unwrap();
    }
}

#[cfg(test)]
mod test {
    use crate::TempDir;

    #[test]
    fn test_sigs() {
        let path;
        {
            let dir = TempDir::new("temp_dir_test").unwrap();
            path = dir.path().to_path_buf();
            std::fs::write(dir.path().join("my_file.txt"), "Hello world").unwrap();
            assert!(path.exists() && path.is_dir());
        }
        assert!(!path.exists());
    }

    #[test]
    fn test_rewrite_paths() {
        let temp_dir = TempDir::new("test_rewrite_paths").unwrap();
        let error_msg = format!(
            "Error: file not found at {}",
            temp_dir.path().join("non_existent_file.txt").display()
        );
        let rewritten_msg = temp_dir.rewrite_paths(error_msg);
        assert_eq!(
            rewritten_msg,
            "Error: file not found at $TEMP/non_existent_file.txt"
        );
    }

    #[test]
    fn test_assert_error() {
        let temp_dir = TempDir::new("test_assert_error").unwrap();

        // test if error matches
        let result: Result<(), anyhow::Error> = Err(anyhow::anyhow!(
            "File not found: {}",
            temp_dir.path().join("another_file.txt").display()
        ));
        temp_dir.assert_error(result, "File not found: $TEMP/another_file.txt");

        // test if error doesn't match
        let result: Result<(), anyhow::Error> = Err(anyhow::anyhow!(
            "Permission denied: {}",
            temp_dir.path().join("some_file.txt").display()
        ));
        // Ensure it panics...
        std::panic::catch_unwind(|| {
            temp_dir.assert_error(result, "File not found: $TEMP/some_file.txt");
        })
        .unwrap_err();

        // test if there was no error
        let result: Result<(), anyhow::Error> = Ok(());
        // Ensure it panics...
        std::panic::catch_unwind(|| {
            temp_dir.assert_error(result, "File not found: $TEMP/some_file.txt");
        })
        .unwrap_err();
    }
}
