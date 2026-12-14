//! Linux-only, single-record private runtime storage. No session schema or fallback.
//!
//! All access is descriptor-relative after walking an absolute, symlink-free runtime
//! path. The runtime directory and its `mitomein` child must be owned by the effective
//! user with mode 0700; files must be singly linked regular files with mode 0600.
//! Locks coordinate cooperating processes, not hostile code running as the same UID.
//! Never delete the persistent lock file. A failed write may have committed if the
//! final directory sync failed; callers must reread rather than infer absence.
use rustix::fs::{self, AtFlags, FileType, FlockOperation, Mode, OFlags, Stat};
use rustix::io::Errno;
use std::fmt;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path};
use zeroize::Zeroizing;

/// A storage bound, independent of any session serialization policy.
pub const MAX_BYTES: usize = 64 * 1024;
const RECORD: &str = "state";
const LOCK: &str = ".lock";
const DIRECTORY: &str = "mitomein";
const PRIVATE_DIR: Mode = Mode::from_bits_retain(0o700);
const PRIVATE_FILE: Mode = Mode::from_bits_retain(0o600);
const FILE_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC)
    .union(OFlags::NONBLOCK);

/// Errors intentionally contain no paths, operating-system messages, or record data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    MissingRuntimeDirectory,
    InvalidRuntimePath,
    UnsafeEntry,
    TooLarge,
    Busy,
    Io,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::MissingRuntimeDirectory => "XDG_RUNTIME_DIR is required",
            Self::InvalidRuntimePath => "invalid runtime directory path",
            Self::UnsafeEntry => "unsafe runtime store entry",
            Self::TooLarge => "runtime record exceeds storage bound",
            Self::Busy => "runtime store is locked",
            Self::Io => "runtime store operation failed",
        })
    }
}
impl std::error::Error for Error {}
impl From<Errno> for Error {
    fn from(_: Errno) -> Self {
        Self::Io
    }
}
impl From<std::io::Error> for Error {
    fn from(_: std::io::Error) -> Self {
        Self::Io
    }
}

pub struct RuntimeStore {
    runtime: OwnedFd,
    directory: OwnedFd,
}

/// Exclusive lock ownership lasts until this guard is dropped. Lock acquisition is
/// nonblocking so the caller, not storage, owns waiting and retry policy.
pub struct LockedStore<'a> {
    store: &'a RuntimeStore,
    lock: OwnedFd,
}

/// Opaque bytes plus a pinned file identity for conditional cleanup. Not Debug or
/// Clone; the bytes are zeroized on drop. Holding the fd prevents inode-reuse ABA.
pub struct Snapshot {
    file: File,
    bytes: Zeroizing<Vec<u8>>,
}
impl Snapshot {
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl RuntimeStore {
    pub fn from_env() -> Result<Self, Error> {
        let path = std::env::var_os("XDG_RUNTIME_DIR").ok_or(Error::MissingRuntimeDirectory)?;
        Self::open(Path::new(&path))
    }

    /// Explicit path entry point for isolated callers and tests. Does not create
    /// the runtime directory, repair existing permissions, or follow any symlink.
    pub fn open(path: &Path) -> Result<Self, Error> {
        if !path.is_absolute()
            || path
                .as_os_str()
                .as_bytes()
                .split(|byte| *byte == b'/')
                .any(|part| part == b"." || part == b"..")
        {
            return Err(Error::InvalidRuntimePath);
        }
        let mut runtime = fs::open("/", directory_flags(), Mode::empty())?;
        for component in path.components() {
            match component {
                Component::RootDir => {}
                Component::Normal(name) => {
                    runtime = open_directory(&runtime, name)?;
                }
                _ => return Err(Error::InvalidRuntimePath),
            }
        }
        validate(&fs::fstat(&runtime)?, true)?;
        // mkdir is atomic; concurrent creators must validate the winning entry.
        match fs::mkdirat(&runtime, DIRECTORY, PRIVATE_DIR) {
            Ok(()) => {}
            Err(Errno::EXIST) => {}
            Err(error) => return Err(error.into()),
        }
        let directory = open_directory(&runtime, DIRECTORY)?;
        validate(&fs::fstat(&directory)?, true)?;
        let store = Self { runtime, directory };
        store.validate_directory()?;
        Ok(store)
    }

    pub fn try_lock(&self) -> Result<LockedStore<'_>, Error> {
        self.validate_directory()?;
        let lock = match fs::openat(
            &self.directory,
            LOCK,
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            PRIVATE_FILE,
        ) {
            Ok(fd) => {
                fs::fchmod(&fd, PRIVATE_FILE)?;
                fd
            }
            Err(Errno::EXIST) => open_file(&self.directory, LOCK)?,
            Err(error) => return Err(error.into()),
        };
        validate(&fs::fstat(&lock)?, false)?;
        match fs::flock(&lock, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => {}
            Err(Errno::WOULDBLOCK) => return Err(Error::Busy),
            Err(error) => return Err(error.into()),
        }
        let guard = LockedStore { store: self, lock };
        guard.validate()?;
        Ok(guard)
    }

    fn validate_directory(&self) -> Result<(), Error> {
        validate(&fs::fstat(&self.runtime)?, true)?;
        let held = fs::fstat(&self.directory)?;
        validate(&held, true)?;
        let named = fs::statat(&self.runtime, DIRECTORY, AtFlags::SYMLINK_NOFOLLOW)?;
        if !same_file(&held, &named) {
            return Err(Error::UnsafeEntry);
        }
        validate(&named, true)
    }
}

impl LockedStore<'_> {
    pub fn read(&self) -> Result<Option<Snapshot>, Error> {
        self.validate()?;
        let mut file = match open_file(&self.store.directory, RECORD) {
            Ok(fd) => File::from(fd),
            Err(Error::Io) => {
                // Only an absent name means no record; other failures stay errors.
                match fs::statat(&self.store.directory, RECORD, AtFlags::SYMLINK_NOFOLLOW) {
                    Err(Errno::NOENT) => return Ok(None),
                    _ => return Err(Error::Io),
                }
            }
            Err(error) => return Err(error),
        };
        let stat = fs::fstat(&file)?;
        validate(&stat, false)?;
        if stat.st_size < 0 || stat.st_size as u64 > MAX_BYTES as u64 {
            return Err(Error::TooLarge);
        }
        let mut bytes = Zeroizing::new(Vec::new());
        (&mut file)
            .take((MAX_BYTES + 1) as u64)
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_BYTES {
            return Err(Error::TooLarge);
        }
        validate(&fs::fstat(&file)?, false)?;
        Ok(Some(Snapshot { file, bytes }))
    }

    /// Publish a complete replacement by rename, never truncate an existing file.
    pub fn replace(&self, bytes: &[u8]) -> Result<(), Error> {
        if bytes.len() > MAX_BYTES {
            return Err(Error::TooLarge);
        }
        self.validate()?;
        self.validate_record()?;
        let mut random = [0_u8; 16];
        getrandom::fill(&mut random).map_err(|_| Error::Io)?;
        let name = format!(".pending-{:032x}", u128::from_ne_bytes(random));
        let fd = fs::openat(
            &self.store.directory,
            &name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            PRIVATE_FILE,
        )?;
        let result = (|| {
            fs::fchmod(&fd, PRIVATE_FILE)?;
            let mut file = File::from(fd);
            file.write_all(bytes)?;
            file.sync_all()?;
            validate(&fs::fstat(&file)?, false)?;
            self.validate()?;
            self.validate_record()?;
            fs::renameat(&self.store.directory, &name, &self.store.directory, RECORD)?;
            fs::fsync(&self.store.directory)?;
            Ok(())
        })();
        // Also removes unpublished partial writes after ordinary failures. A crash
        // can leave a private orphan; never load or promote pending files.
        let _ = fs::unlinkat(&self.store.directory, &name, AtFlags::empty());
        result
    }

    /// Delete only the exact record read earlier, even across an unlocked network
    /// operation. A concurrently published replacement (including identical bytes)
    /// is retained. A snapshot from a different store never matches.
    pub fn remove_if_unchanged(&self, expected: &Snapshot) -> Result<bool, Error> {
        let Some(current) = self.read()? else {
            return Ok(false);
        };
        if !same_file(&fs::fstat(&current.file)?, &fs::fstat(&expected.file)?)
            || current.as_bytes() != expected.as_bytes()
        {
            return Ok(false);
        }
        self.validate()?;
        fs::unlinkat(&self.store.directory, RECORD, AtFlags::empty())?;
        fs::fsync(&self.store.directory)?;
        Ok(true)
    }

    fn validate_record(&self) -> Result<(), Error> {
        match fs::statat(&self.store.directory, RECORD, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => validate(&stat, false),
            Err(Errno::NOENT) => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    fn validate(&self) -> Result<(), Error> {
        self.store.validate_directory()?;
        let held = fs::fstat(&self.lock)?;
        let named = fs::statat(&self.store.directory, LOCK, AtFlags::SYMLINK_NOFOLLOW)?;
        validate(&held, false)?;
        validate(&named, false)?;
        if same_file(&held, &named) {
            Ok(())
        } else {
            Err(Error::UnsafeEntry)
        }
    }
}

fn directory_flags() -> OFlags {
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
}
fn open_directory(dir: &OwnedFd, name: impl rustix::path::Arg) -> Result<OwnedFd, Error> {
    fs::openat(dir, name, directory_flags(), Mode::empty()).map_err(|error| match error {
        Errno::LOOP | Errno::NOTDIR => Error::UnsafeEntry,
        _ => Error::Io,
    })
}
fn open_file(dir: &OwnedFd, name: &str) -> Result<OwnedFd, Error> {
    fs::openat(dir, name, FILE_FLAGS, Mode::empty()).map_err(|error| match error {
        Errno::LOOP => Error::UnsafeEntry,
        _ => Error::Io,
    })
}
fn validate(stat: &Stat, directory: bool) -> Result<(), Error> {
    let kind = FileType::from_raw_mode(stat.st_mode);
    let (expected_kind, mode) = if directory {
        (FileType::Directory, 0o700)
    } else {
        (FileType::RegularFile, 0o600)
    };
    if stat.st_uid != rustix::process::geteuid().as_raw()
        || kind != expected_kind
        || stat.st_mode & 0o7777 != mode
        || (!directory && stat.st_nlink != 1)
    {
        return Err(Error::UnsafeEntry);
    }
    Ok(())
}
fn same_file(left: &Stat, right: &Stat) -> bool {
    left.st_dev == right.st_dev && left.st_ino == right.st_ino
}
