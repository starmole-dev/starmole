//! Secret keys stored on disk as a single line of lowercase hex, mode 0600, and other
//! private files.

use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result, anyhow, bail};
use argon2::Argon2;
use chacha20poly1305::ChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, KeyInit};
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

/// Fails with `missing` when there's no file at `path`. When `path` can't even be looked
/// for, as in a root daemon's 0700 directory, it says to use sudo instead, since the key
/// may well be there.
pub fn require(path: &Path, missing: impl FnOnce() -> String) -> Result<()> {
    match path.try_exists() {
        Ok(true) => Ok(()),
        Ok(false) => Err(anyhow!(missing())),
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {
            let dir = path.parent().unwrap_or(path);
            bail!("can't look in {}: {e}; run it with sudo", dir.display())
        }
        Err(e) => Err(e).with_context(|| format!("looking for {}", path.display())),
    }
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
    if text.starts_with(SEALED) {
        bail!("{} needs its passphrase", path.display());
    }
    text.trim()
        .parse()
        .with_context(|| format!("parsing key in {}", path.display()))
}

/// How a key sealed with a passphrase starts on disk.
const SEALED: &str = "starmole-sealed-key-v1";

/// Writes `key` to a new file at `path`, encrypted with `passphrase`. Fails if the file
/// already exists. Read it back with [`read_with`].
pub fn write_new_sealed(path: &Path, key: &SecretKey, passphrase: &str) -> Result<()> {
    let (mut salt, mut nonce) = ([0; 16], [0; 12]);
    getrandom::fill(&mut salt).map_err(|e| anyhow!("no randomness: {e}"))?;
    getrandom::fill(&mut nonce).map_err(|e| anyhow!("no randomness: {e}"))?;
    let sealed = cipher(passphrase, &salt)?
        .encrypt(&nonce.into(), key.to_bytes().as_slice())
        .map_err(|_| anyhow!("encrypting the key failed"))?;
    let line = format!(
        "{SEALED} {} {} {}\n",
        hex::encode(&salt),
        hex::encode(&nonce),
        hex::encode(&sealed)
    );
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("creating {}", path.display()))?;
    file.write_all(line.as_bytes())?;
    file.sync_all()?;
    Ok(())
}

/// Whether the key at `path` needs a passphrase.
pub fn is_sealed(path: &Path) -> bool {
    fs::read_to_string(path).is_ok_and(|text| text.starts_with(SEALED))
}

/// Reads a key written by [`write_new`] or [`write_new_sealed`], asking `passphrase` for
/// one only when the key is sealed.
pub fn read_with(path: &Path, passphrase: impl FnOnce() -> Result<String>) -> Result<SecretKey> {
    if !is_sealed(path) {
        return read(path);
    }
    let text = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let fields: Vec<Vec<u8>> = text
        .split_whitespace()
        .skip(1)
        .map(|field| hex::decode(field).context("not hex"))
        .collect::<Result<_>>()
        .with_context(|| format!("parsing key in {}", path.display()))?;
    let [salt, nonce, sealed] = &fields[..] else {
        bail!("parsing key in {}: expected three fields", path.display());
    };
    let nonce: [u8; 12] = nonce[..]
        .try_into()
        .with_context(|| format!("parsing key in {}: bad nonce", path.display()))?;
    let bytes = cipher(&passphrase()?, salt)?
        .decrypt(&nonce.into(), &sealed[..])
        .map_err(|_| anyhow!("wrong passphrase for {}", path.display()))?;
    let bytes: [u8; 32] = bytes[..]
        .try_into()
        .map_err(|_| anyhow!("the key in {} has the wrong length", path.display()))?;
    Ok(SecretKey::from_bytes(&bytes))
}

/// The cipher for a key sealed with `passphrase` and `salt`: Argon2id stretches the
/// passphrase, so guessing it takes real time and memory per try.
fn cipher(passphrase: &str, salt: &[u8]) -> Result<ChaCha20Poly1305> {
    let mut key = [0; 32];
    Argon2::default()
        .hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .map_err(|e| anyhow!("deriving a key from the passphrase: {e}"))?;
    Ok(ChaCha20Poly1305::new(&key.into()))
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
/// crash leaves either the old contents or the new. The temporary file is new each time, so
/// it never follows a link someone left there or keeps a looser mode.
pub fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    static WRITES: AtomicU64 = AtomicU64::new(0);
    let n = WRITES.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_extension(format!("tmp.{}.{n}", std::process::id()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .with_context(|| format!("writing {}", tmp.display()))?;
    let written = file
        .write_all(bytes)
        .and_then(|()| file.sync_all())
        .and_then(|()| fs::rename(&tmp, path));
    if written.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    written.with_context(|| format!("writing {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_in_a_directory_you_cant_look_in_says_sudo() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("network.key");
        let missing = || "missing".to_string();
        assert_eq!(require(&path, missing).unwrap_err().to_string(), "missing");
        write_new(&path, &SecretKey::generate()).unwrap();
        require(&path, missing).unwrap();

        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o000)).unwrap();
        let err = require(&path, missing).map_err(|e| e.to_string());
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        // Root looks in anyway.
        if err.is_ok() {
            return;
        }
        assert!(err.unwrap_err().contains("run it with sudo"));
    }

    #[test]
    fn a_sealed_key_opens_with_its_passphrase_only() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("network.key");
        let key = SecretKey::generate();
        write_new_sealed(&path, &key, "correct horse").unwrap();
        assert!(is_sealed(&path));
        let text = fs::read_to_string(&path).unwrap();
        assert!(!text.contains(&hex::encode(&key.to_bytes())));

        let opened = read_with(&path, || Ok("correct horse".into())).unwrap();
        assert_eq!(opened.to_bytes(), key.to_bytes());
        let wrong = read_with(&path, || Ok("battery staple".into())).unwrap_err();
        assert!(wrong.to_string().contains("wrong passphrase"), "{wrong}");
        let plain = read(&path).unwrap_err();
        assert!(
            plain.to_string().contains("needs its passphrase"),
            "{plain}"
        );

        // A key without one never asks.
        let open = dir.path().join("identity.key");
        write_new(&open, &key).unwrap();
        assert!(!is_sealed(&open));
        let opened = read_with(&open, || bail!("asked")).unwrap();
        assert_eq!(opened.to_bytes(), key.to_bytes());
    }

    #[test]
    fn write_private_replaces_the_file_and_ignores_planted_links() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("peers");
        let elsewhere = dir.path().join("elsewhere");
        fs::write(&elsewhere, "untouched").unwrap();
        std::os::unix::fs::symlink(&elsewhere, path.with_extension("tmp")).unwrap();
        fs::write(&path, "old").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();

        write_private(&path, b"new").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"new");
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(fs::read(&elsewhere).unwrap(), b"untouched");
    }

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
