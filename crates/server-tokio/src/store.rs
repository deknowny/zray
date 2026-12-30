//! Files with lists of users.

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::UNIX_EPOCH;

/// The file, if there is one.
pub fn read(path: &Path) -> io::Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(file) => Ok(Some(file)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// Puts the new file in place of the old one: after a crash there is one of them, whole. Only the
/// owner may read it. If the old one `is_damaged` it is kept under another name, once.
pub fn write(path: &Path, text: &str, is_damaged: &AtomicBool) -> io::Result<()> {
    let fresh = beside(path, ".new");
    match fs::remove_file(&fresh) {
        Err(error) if error.kind() != ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    let mut file = create(&fresh)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    if is_damaged.load(Ordering::Acquire) {
        keep_damaged(path)?;
    }
    fs::rename(&fresh, path)?;
    // Whatever happens next, this one is whole.
    is_damaged.store(false, Ordering::Release);
    // The new name has to reach the disk too.
    match File::open(folder(path))?.sync_all() {
        // Not every disk does that for a folder, and it would not the next time.
        Err(error) if is_one_of(&error, [ErrorKind::InvalidInput, ErrorKind::Unsupported]) => {
            Ok(())
        }
        synced => synced,
    }
}

/// A second name for a damaged file, for people to look at it after the first name is given to a new
/// one. Until then the file stays where it is, or a restart would not know that there was damage.
fn keep_damaged(path: &Path) -> io::Result<()> {
    // Its own time, so that another try does not make another file.
    let changed = match fs::metadata(path) {
        Ok(about) => about.modified()?.duration_since(UNIX_EPOCH),
        // Somebody has put the damaged file away.
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    let seconds = changed.map_or(0, |since| since.as_secs());
    let aside = beside(path, &format!(".damaged-{seconds}"));
    match fs::hard_link(path, &aside) {
        Ok(()) => Ok(()),
        // From an earlier try, or it was put away just now.
        Err(error) if is_one_of(&error, [ErrorKind::AlreadyExists, ErrorKind::NotFound]) => Ok(()),
        // Not every disk has second names.
        Err(_) => copy(path, &aside).inspect_err(|_| {
            // A part of it must not pass for the whole.
            let _ = fs::remove_file(&aside);
        }),
    }
}

fn copy(from: &Path, to: &Path) -> io::Result<()> {
    let mut old = File::open(from)?;
    let mut new = create(to)?;
    io::copy(&mut old, &mut new)?;
    new.sync_all()
}

/// A new file that only the owner may read.
fn create(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

fn is_one_of(error: &io::Error, kinds: [ErrorKind; 2]) -> bool {
    kinds.contains(&error.kind())
}

pub fn beside(path: &Path, suffix: &str) -> PathBuf {
    let mut name = OsString::from(path);
    name.push(suffix);
    name.into()
}

fn folder(path: &Path) -> &Path {
    match path.parent() {
        Some(folder) if !folder.as_os_str().is_empty() => folder,
        _ => Path::new("."),
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::time::Duration;

    use super::*;

    #[test]
    fn a_damaged_file_that_is_gone_or_cannot_have_two_names_does_not_stop_the_list() {
        let folder = std::env::temp_dir().join(format!("zray-store-{}", std::process::id()));
        fs::create_dir_all(&folder).unwrap();
        let path = folder.join("users");
        let is_damaged = AtomicBool::new(true);
        // Somebody has put it away.
        write(&path, "new", &is_damaged).unwrap();
        assert!(!is_damaged.load(Ordering::Acquire));
        assert_eq!(fs::read_to_string(&path).unwrap(), "new");

        let aside = folder.join("aside");
        copy(&path, &aside).unwrap();
        assert_eq!(fs::read_to_string(&aside).unwrap(), "new");
        assert_eq!(
            fs::metadata(&aside).unwrap().permissions().mode() & 0o777,
            0o600
        );

        // The list may fail to take its place many times, and there is one damaged file.
        let damaged = File::options().write(true).open(&path).unwrap();
        damaged
            .set_modified(UNIX_EPOCH + Duration::from_secs(1000))
            .unwrap();
        for _ in 0..2 {
            keep_damaged(&path).unwrap();
            assert!(beside(&path, ".damaged-1000").exists());
        }
        fs::remove_dir_all(&folder).unwrap();
    }
}
