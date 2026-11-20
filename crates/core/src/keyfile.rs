//! Secret keys stored on disk as a single line of lowercase hex, mode 0600, and other
//! private files.

use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use anyhow::{Context, Result, bail};
use iroh::SecretKey;

use crate::hex;

/// Writes `key` to a new file at `path`. Fails if the file already exists.
pub fn write_new(path: &Path, key: &SecretKey) -> Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("creating {}", path.display()))?;
    writeln!(file, "{}", hex::encode(&key.to_bytes()))?;
    file.sync_all()?;
    Ok(())
}

/// Reads a key written by [`write_new`]. Rejects files readable by group or others.
pub fn read(path: &Path) -> Result<SecretKey> {
    let mode = fs::metadata(path)
        .with_context(|| format!("reading {}", path.display()))?
        .permissions()
        .mode();
    if mode & 0o077 != 0 {
        bail!(
            "{} has mode {:o}, expected 0600 (run: chmod 600 {})",
            path.display(),
            mode & 0o777,
            path.display()
        );
    }
    let text = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    text.trim()
        .parse()
        .with_context(|| format!("parsing key in {}", path.display()))
}

/// Reads the key at `path`, generating and writing a new one if the file doesn't exist.
/// Returns the key and whether it was newly created.
pub fn load_or_create(path: &Path) -> Result<(SecretKey, bool)> {
    match fs::metadata(path) {
        Ok(_) => Ok((read(path)?, false)),
        Err(e) if e.kind() == ErrorKind::NotFound => {
            let key = SecretKey::generate();
            write_new(path, &key)?;
            Ok((key, true))
        }
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

/// Replaces the file at `path` with `bytes`, mode 0600, through a temporary file so a
/// crash leaves either the old contents or the new.
pub fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .with_context(|| format!("writing {}", tmp.display()))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::rename(&tmp, path).with_context(|| format!("writing {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_then_reload_gives_same_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub/identity.key");

        let (created, is_new) = load_or_create(&path).unwrap();
        assert!(is_new);
        let (loaded, is_new) = load_or_create(&path).unwrap();
        assert!(!is_new);
        assert_eq!(created.public(), loaded.public());
    }

    #[test]
    fn new_file_has_mode_0600() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("k");
        write_new(&path, &SecretKey::generate()).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn write_new_refuses_to_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("k");
        write_new(&path, &SecretKey::generate()).unwrap();
        assert!(write_new(&path, &SecretKey::generate()).is_err());
    }

    #[test]
    fn read_rejects_group_or_world_readable() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("k");
        write_new(&path, &SecretKey::generate()).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        let err = read(&path).unwrap_err().to_string();
        assert!(err.contains("640"), "{err}");
    }

    #[test]
    fn read_rejects_garbage() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("k");
        fs::write(&path, "not a key\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(read(&path).is_err());
    }

    #[test]
    fn read_missing_file_errors() {
        let dir = tempfile::tempdir().unwrap();
        assert!(read(&dir.path().join("nope")).is_err());
    }
}
