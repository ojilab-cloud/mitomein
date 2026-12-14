#![cfg(target_os = "linux")]
use mitomein::runtime_store::{Error, MAX_BYTES, RuntimeStore};
use std::fs::{self, OpenOptions};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let mut random = [0; 16];
        getrandom::fill(&mut random).unwrap();
        let path = std::env::current_dir()
            .unwrap()
            .join("target/runtime-store-tests")
            .join(format!("{:032x}", u128::from_ne_bytes(random)));
        fs::create_dir_all(&path).unwrap();
        mode(&path, 0o700);
        Self(path)
    }
    fn store(&self) -> RuntimeStore {
        RuntimeStore::open(&self.0).unwrap()
    }
    fn entry(&self, name: &str) -> PathBuf {
        self.0.join("mitomein").join(name)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn mode(path: &Path, bits: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(bits)).unwrap();
}
fn private_file(path: &Path, data: &[u8]) {
    fs::write(path, data).unwrap();
    mode(path, 0o600);
}
fn child(mode: &str, path: &Path) -> Command {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args(["--exact", "subprocess_helper", "--nocapture"])
        .env("RUNTIME_STORE_TEST_MODE", mode)
        .env("RUNTIME_STORE_TEST_PATH", path)
        .stdout(Stdio::null());
    command
}

#[test]
fn subprocess_helper() {
    let Ok(action) = std::env::var("RUNTIME_STORE_TEST_MODE") else {
        return;
    };
    if action == "missing" {
        assert!(matches!(
            RuntimeStore::from_env(),
            Err(Error::MissingRuntimeDirectory)
        ));
        return;
    }
    let path = PathBuf::from(std::env::var_os("RUNTIME_STORE_TEST_PATH").unwrap());
    let store = RuntimeStore::open(&path).unwrap();
    if action == "busy" {
        assert!(matches!(store.try_lock(), Err(Error::Busy)));
    } else if action == "increment" {
        for _ in 0..20 {
            let guard = loop {
                match store.try_lock() {
                    Ok(guard) => break guard,
                    Err(Error::Busy) => std::thread::yield_now(),
                    Err(error) => panic!("{error}"),
                }
            };
            let value = guard
                .read()
                .unwrap()
                .map(|value| u64::from_ne_bytes(value.as_bytes().try_into().unwrap()))
                .unwrap_or(0);
            guard.replace(&(value + 1).to_ne_bytes()).unwrap();
        }
    } else {
        panic!("unknown helper action");
    }
}

#[test]
fn missing_environment_has_no_fallback() {
    assert!(
        child("missing", Path::new("/"))
            .env_remove("XDG_RUNTIME_DIR")
            .status()
            .unwrap()
            .success()
    );
}

#[test]
fn rejects_relative_missing_parent_and_symlink_paths() {
    let f = Fixture::new();
    for path in [Path::new(""), Path::new("relative"), Path::new("../escape")] {
        assert!(matches!(
            RuntimeStore::open(path),
            Err(Error::InvalidRuntimePath)
        ));
    }
    assert!(RuntimeStore::open(&f.0.join("absent")).is_err());
    assert!(matches!(
        RuntimeStore::open(&f.0.join("../escape")),
        Err(Error::InvalidRuntimePath) | Err(Error::Io)
    ));
    symlink(&f.0, f.0.join("link")).unwrap();
    assert!(matches!(
        RuntimeStore::open(&f.0.join("link")),
        Err(Error::UnsafeEntry)
    ));
    assert!(matches!(
        RuntimeStore::open(&f.0.join("link/sub")),
        Err(Error::UnsafeEntry)
    ));
    private_file(&f.0.join("regular"), b"synthetic");
    assert!(RuntimeStore::open(&f.0.join("regular")).is_err());
}

#[test]
fn rejects_unsafe_directories_without_repair() {
    let f = Fixture::new();
    for permissions in [0o755, 0o770, 0o1700] {
        mode(&f.0, permissions);
        assert!(matches!(RuntimeStore::open(&f.0), Err(Error::UnsafeEntry)));
        assert_eq!(
            fs::metadata(&f.0).unwrap().permissions().mode() & 0o7777,
            permissions
        );
    }
    mode(&f.0, 0o700);
    fs::create_dir(f.0.join("mitomein")).unwrap();
    for permissions in [0o755, 0o770, 0o1700] {
        mode(&f.0.join("mitomein"), permissions);
        assert!(matches!(RuntimeStore::open(&f.0), Err(Error::UnsafeEntry)));
    }
    fs::remove_dir(f.0.join("mitomein")).unwrap();
    symlink(&f.0, f.0.join("mitomein")).unwrap();
    assert!(matches!(RuntimeStore::open(&f.0), Err(Error::UnsafeEntry)));
}

#[test]
fn round_trip_bounds_modes_and_conditional_cleanup() {
    let f = Fixture::new();
    let store = f.store();
    let guard = store.try_lock().unwrap();
    assert!(guard.read().unwrap().is_none());
    let payload = vec![0xa5; MAX_BYTES];
    guard.replace(&payload).unwrap();
    let original = guard.read().unwrap().unwrap();
    assert_eq!(original.as_bytes(), payload);
    for (path, bits) in [
        (f.0.join("mitomein"), 0o700),
        (f.entry("state"), 0o600),
        (f.entry(".lock"), 0o600),
    ] {
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o7777,
            bits
        );
    }
    assert_eq!(guard.replace(&vec![0; MAX_BYTES + 1]), Err(Error::TooLarge));
    assert_eq!(guard.read().unwrap().unwrap().as_bytes(), payload);
    drop(guard);
    let guard = store.try_lock().unwrap();
    // Even an identical replacement is a distinct publication, not the old file.
    guard.replace(&payload).unwrap();
    assert!(!guard.remove_if_unchanged(&original).unwrap());
    let current = guard.read().unwrap().unwrap();
    assert!(guard.remove_if_unchanged(&current).unwrap());
    assert!(!guard.remove_if_unchanged(&current).unwrap());
    guard.replace(b"").unwrap();
    assert!(guard.read().unwrap().unwrap().as_bytes().is_empty());
    assert_eq!(fs::read_dir(f.0.join("mitomein")).unwrap().count(), 2);
}

#[test]
fn rejects_permissions_links_and_nonregular_records() {
    let f = Fixture::new();
    let store = f.store();
    let guard = store.try_lock().unwrap();
    for permissions in [0o644, 0o660, 0o700, 0o4600] {
        private_file(&f.entry("state"), b"synthetic");
        mode(&f.entry("state"), permissions);
        assert!(matches!(guard.read(), Err(Error::UnsafeEntry)));
        assert_eq!(guard.replace(b"new"), Err(Error::UnsafeEntry));
        fs::remove_file(f.entry("state")).unwrap();
    }
    private_file(&f.0.join("outside"), b"untouched");
    symlink(f.0.join("outside"), f.entry("state")).unwrap();
    assert!(matches!(guard.read(), Err(Error::UnsafeEntry)));
    assert_eq!(guard.replace(b"new"), Err(Error::UnsafeEntry));
    fs::remove_file(f.entry("state")).unwrap();
    fs::hard_link(f.0.join("outside"), f.entry("state")).unwrap();
    assert!(matches!(guard.read(), Err(Error::UnsafeEntry)));
    assert_eq!(guard.replace(b"new"), Err(Error::UnsafeEntry));
    fs::remove_file(f.entry("state")).unwrap();
    assert_eq!(fs::read(f.0.join("outside")).unwrap(), b"untouched");
    fs::create_dir(f.entry("state")).unwrap();
    mode(&f.entry("state"), 0o600);
    assert!(matches!(guard.read(), Err(Error::UnsafeEntry)));
    fs::remove_dir(f.entry("state")).unwrap();
    rustix::fs::mknodat(
        rustix::fs::CWD,
        f.entry("state"),
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_bits_retain(0o600),
        0,
    )
    .unwrap();
    assert!(matches!(guard.read(), Err(Error::UnsafeEntry)));
}

#[test]
fn oversized_disk_record_and_diagnostics_are_bounded() {
    let f = Fixture::new();
    let store = f.store();
    let guard = store.try_lock().unwrap();
    let file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(f.entry("state"))
        .unwrap();
    file.set_len((MAX_BYTES + 1) as u64).unwrap();
    assert!(matches!(guard.read(), Err(Error::TooLarge)));
    for error in [
        Error::Io,
        Error::UnsafeEntry,
        Error::TooLarge,
        Error::Busy,
        Error::MissingRuntimeDirectory,
        Error::InvalidRuntimePath,
    ] {
        assert!(!format!("{error:?}: {error}").contains(f.0.to_str().unwrap()));
    }
}

#[test]
fn rejects_lock_symlinks_hardlinks_permissions_and_replacement() {
    for kind in ["symlink", "hardlink", "permissions", "directory"] {
        let f = Fixture::new();
        let store = f.store();
        private_file(&f.0.join("outside"), b"synthetic");
        match kind {
            "symlink" => symlink(f.0.join("outside"), f.entry(".lock")).unwrap(),
            "hardlink" => fs::hard_link(f.0.join("outside"), f.entry(".lock")).unwrap(),
            "permissions" => {
                private_file(&f.entry(".lock"), b"");
                mode(&f.entry(".lock"), 0o644);
            }
            _ => fs::create_dir(f.entry(".lock")).unwrap(),
        }
        assert!(matches!(store.try_lock(), Err(Error::UnsafeEntry)));
    }
    let f = Fixture::new();
    let store = f.store();
    let guard = store.try_lock().unwrap();
    fs::rename(f.entry(".lock"), f.entry("old-lock")).unwrap();
    private_file(&f.entry(".lock"), b"");
    assert_eq!(guard.replace(b"synthetic"), Err(Error::UnsafeEntry));
    assert!(matches!(guard.read(), Err(Error::UnsafeEntry)));
}

#[test]
fn replaced_directory_and_changed_permissions_fail_closed() {
    let f = Fixture::new();
    let store = f.store();
    let guard = store.try_lock().unwrap();
    mode(&f.0, 0o755);
    assert!(matches!(guard.read(), Err(Error::UnsafeEntry)));
    mode(&f.0, 0o700);
    fs::rename(f.0.join("mitomein"), f.0.join("old")).unwrap();
    fs::create_dir(f.0.join("mitomein")).unwrap();
    mode(&f.0.join("mitomein"), 0o700);
    assert_eq!(guard.replace(b"synthetic"), Err(Error::UnsafeEntry));
    assert!(!f.entry("state").exists());
}

#[test]
fn independent_processes_lock_and_serialize_read_modify_write() {
    let f = Fixture::new();
    let store = f.store();
    let guard = store.try_lock().unwrap();
    assert!(child("busy", &f.0).status().unwrap().success());
    let second = f.store();
    assert!(matches!(second.try_lock(), Err(Error::Busy)));
    drop(guard);
    let mut children: Vec<_> = (0..4)
        .map(|_| child("increment", &f.0).spawn().unwrap())
        .collect();
    for process in &mut children {
        assert!(process.wait().unwrap().success());
    }
    let guard = store.try_lock().unwrap();
    assert_eq!(
        guard.read().unwrap().unwrap().as_bytes(),
        80_u64.to_ne_bytes()
    );
}

#[test]
fn replacement_is_atomic_for_unlocked_readers() {
    let f = Fixture::new();
    let store = f.store();
    let guard = store.try_lock().unwrap();
    guard.replace(&vec![1; MAX_BYTES]).unwrap();
    std::thread::scope(|scope| {
        let path = f.entry("state");
        let reader = scope.spawn(move || {
            for _ in 0..200 {
                let bytes = fs::read(&path).unwrap();
                assert_eq!(bytes.len(), MAX_BYTES);
                assert!(bytes.iter().all(|byte| *byte == bytes[0]));
            }
        });
        for byte in 2..30 {
            guard.replace(&vec![byte; MAX_BYTES]).unwrap();
        }
        reader.join().unwrap();
    });
}
