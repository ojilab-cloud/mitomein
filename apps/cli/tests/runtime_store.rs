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
fn child(action: &str, path: &Path) -> Command {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args(["--exact", "subprocess_helper", "--nocapture"])
        .env("RUNTIME_STORE_TEST_MODE", action)
        .env("RUNTIME_STORE_TEST_PATH", path)
        .stdout(Stdio::null());
    command
}

#[test]
fn create_only_preserves_existing_record() {
    let fixture = Fixture::new();
    let store = fixture.store();
    let lock = store.try_lock("identity").unwrap();
    lock.create(b"original").unwrap();
    assert!(lock.create(b"replacement").is_err());
    assert_eq!(lock.read().unwrap().unwrap().as_bytes(), b"original");
}

#[test]
fn subprocess_helper() {
    let Ok(action) = std::env::var("RUNTIME_STORE_TEST_MODE") else {
        return;
    };
    let path = PathBuf::from(std::env::var_os("RUNTIME_STORE_TEST_PATH").unwrap());
    if action == "umask-all" {
        rustix::process::umask(rustix::fs::Mode::from_bits_retain(0o777));
        match RuntimeStore::open(&path) {
            Ok(_) => assert_eq!(
                fs::metadata(path.join("mitomein"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o7777,
                0o700
            ),
            Err(Error::UnsafeEntry) => assert!(!path.join("mitomein").exists()),
            Err(error) => panic!("{error}"),
        }
        return;
    }
    if action == "umask" {
        rustix::process::umask(rustix::fs::Mode::from_bits_retain(0o277));
        let store = RuntimeStore::open(&path).unwrap();
        let guard = store.lock("state").unwrap();
        guard.replace(b"synthetic").unwrap();
        return;
    }
    let store = RuntimeStore::open(&path).unwrap();
    if action == "busy" {
        assert!(matches!(store.try_lock("state"), Err(Error::Busy)));
        assert!(store.read("state").unwrap().is_none());
        assert!(store.try_lock("other").is_ok());
    } else if action == "increment" {
        for _ in 0..20 {
            let guard = store.lock("state").unwrap();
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
fn rejects_relative_missing_parent_and_symlink_paths() {
    let f = Fixture::new();
    for path in [Path::new(""), Path::new("relative"), Path::new("../escape")] {
        assert!(matches!(
            RuntimeStore::open(path),
            Err(Error::InvalidRuntimePath)
        ));
    }
    assert!(RuntimeStore::open(&f.0.join("absent")).is_err());
    for path in [f.0.join("../escape"), f.0.join("./nested")] {
        assert!(matches!(
            RuntimeStore::open(&path),
            Err(Error::InvalidRuntimePath)
        ));
    }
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
    for permissions in [0o500, 0o755, 0o770, 0o1700] {
        mode(&f.0.join("mitomein"), permissions);
        assert!(matches!(RuntimeStore::open(&f.0), Err(Error::UnsafeEntry)));
        assert_eq!(
            fs::metadata(f.0.join("mitomein"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            permissions
        );
    }
    fs::remove_dir(f.0.join("mitomein")).unwrap();
    symlink(&f.0, f.0.join("mitomein")).unwrap();
    assert!(matches!(RuntimeStore::open(&f.0), Err(Error::UnsafeEntry)));
}

#[test]
fn restrictive_umask_is_corrected_only_for_new_directory() {
    let f = Fixture::new();
    assert!(child("umask", &f.0).status().unwrap().success());
    assert_eq!(
        fs::metadata(f.0.join("mitomein"))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777,
        0o700
    );
    assert_eq!(
        f.store().read("state").unwrap().unwrap().as_bytes(),
        b"synthetic"
    );
    assert_eq!(
        fs::metadata(f.entry("state")).unwrap().permissions().mode() & 0o7777,
        0o600
    );
}

#[test]
fn unreadable_new_directory_is_not_stranded_by_umask() {
    let f = Fixture::new();
    assert!(child("umask-all", &f.0).status().unwrap().success());
    // Opening again under the ordinary mask must not require manual repair.
    assert!(RuntimeStore::open(&f.0).is_ok());
}

#[test]
fn execute_only_ancestors_do_not_need_read_permission() {
    let f = Fixture::new();
    let parent = f.0.join("ancestor");
    let runtime = parent.join("runtime");
    fs::create_dir_all(&runtime).unwrap();
    mode(&runtime, 0o700);
    mode(&parent, 0o300);
    let result = RuntimeStore::open(&runtime);
    mode(&parent, 0o700);
    assert!(result.is_ok());
}

#[test]
fn names_are_validated_and_records_and_locks_are_independent() {
    let f = Fixture::new();
    let store = f.store();
    for name in [
        "",
        ".",
        "..",
        "../state",
        "a/b",
        "-work",
        "Work",
        "a_b",
        "é",
        "a\0b",
        ".pending-1",
        ".work.lock",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    ] {
        assert!(matches!(store.read(name), Err(Error::InvalidName)));
        assert!(matches!(store.try_lock(name), Err(Error::InvalidName)));
        assert!(matches!(store.lock(name), Err(Error::InvalidName)));
    }
    assert_eq!(fs::read_dir(f.0.join("mitomein")).unwrap().count(), 0);
    for name in ["a", "0", "a-", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"] {
        store.lock(name).unwrap().replace(b"valid").unwrap();
        assert_eq!(store.read(name).unwrap().unwrap().as_bytes(), b"valid");
    }
    let work = store.lock("work").unwrap();
    let ci = store.try_lock("ci").unwrap();
    work.replace(b"work").unwrap();
    ci.replace(b"ci").unwrap();
    assert!(matches!(store.try_lock("work"), Err(Error::Busy)));
    let before = store.read("work").unwrap().unwrap();
    assert_eq!(store.read("ci").unwrap().unwrap().as_bytes(), b"ci");
    work.replace(b"new work").unwrap();
    assert!(!work.remove_if_unchanged(&before).unwrap());
    assert!(!ci.remove_if_unchanged(&before).unwrap());
    assert!(
        work.remove_if_unchanged(&store.read("work").unwrap().unwrap())
            .unwrap()
    );
    assert_eq!(ci.read().unwrap().unwrap().as_bytes(), b"ci");
}

#[test]
fn round_trip_bounds_modes_and_conditional_cleanup() {
    let f = Fixture::new();
    let store = f.store();
    let guard = store.try_lock("state").unwrap();
    assert!(guard.read().unwrap().is_none());
    let payload = vec![0xa5; MAX_BYTES];
    guard.replace(&payload).unwrap();
    let original = store.read("state").unwrap().unwrap();
    assert_eq!(original.as_bytes(), payload);
    for (path, bits) in [
        (f.0.join("mitomein"), 0o700),
        (f.entry("state"), 0o600),
        (f.entry(".state.lock"), 0o600),
    ] {
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o7777,
            bits
        );
    }
    assert_eq!(guard.replace(&vec![0; MAX_BYTES + 1]), Err(Error::TooLarge));
    assert_eq!(guard.read().unwrap().unwrap().as_bytes(), payload);
    drop(guard);
    let guard = store.try_lock("state").unwrap();
    guard.replace(&payload).unwrap();
    assert!(!guard.remove_if_unchanged(&original).unwrap());
    let current = store.read("state").unwrap().unwrap();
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
    let guard = store.try_lock("state").unwrap();
    for permissions in [0o000, 0o644, 0o660, 0o700, 0o4600] {
        private_file(&f.entry("state"), b"synthetic");
        mode(&f.entry("state"), permissions);
        assert!(matches!(guard.read(), Err(Error::UnsafeEntry)));
        assert!(matches!(store.read("state"), Err(Error::UnsafeEntry)));
        assert_eq!(guard.replace(b"new"), Err(Error::UnsafeEntry));
        fs::remove_file(f.entry("state")).unwrap();
    }
    private_file(&f.0.join("outside"), b"untouched");
    symlink(f.0.join("outside"), f.entry("state")).unwrap();
    assert!(matches!(store.read("state"), Err(Error::UnsafeEntry)));
    assert_eq!(guard.replace(b"new"), Err(Error::UnsafeEntry));
    fs::remove_file(f.entry("state")).unwrap();
    fs::hard_link(f.0.join("outside"), f.entry("state")).unwrap();
    assert!(matches!(store.read("state"), Err(Error::UnsafeEntry)));
    assert_eq!(guard.replace(b"new"), Err(Error::UnsafeEntry));
    fs::remove_file(f.entry("state")).unwrap();
    assert_eq!(fs::read(f.0.join("outside")).unwrap(), b"untouched");
    fs::create_dir(f.entry("state")).unwrap();
    mode(&f.entry("state"), 0o600);
    assert!(matches!(store.read("state"), Err(Error::UnsafeEntry)));
    fs::remove_dir(f.entry("state")).unwrap();
    rustix::fs::mknodat(
        rustix::fs::CWD,
        f.entry("state"),
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_bits_retain(0o600),
        0,
    )
    .unwrap();
    assert!(matches!(store.read("state"), Err(Error::UnsafeEntry)));
}

#[test]
fn oversized_disk_record_and_diagnostics_are_bounded() {
    let f = Fixture::new();
    let store = f.store();
    let file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(f.entry("state"))
        .unwrap();
    file.set_len((MAX_BYTES + 1) as u64).unwrap();
    assert!(matches!(store.read("state"), Err(Error::TooLarge)));
    for error in [
        Error::Io,
        Error::UnsafeEntry,
        Error::TooLarge,
        Error::Busy,
        Error::InvalidName,
        Error::InvalidRuntimePath,
    ] {
        assert!(!format!("{error:?}: {error}").contains(f.0.to_str().unwrap()));
    }
    // An unlocked read never creates a lock file.
    assert!(!f.entry(".state.lock").exists());
}

#[test]
fn rejects_lock_symlinks_hardlinks_permissions_and_replacement() {
    for kind in ["symlink", "hardlink", "permissions", "directory"] {
        let f = Fixture::new();
        let store = f.store();
        private_file(&f.0.join("outside"), b"synthetic");
        match kind {
            "symlink" => symlink(f.0.join("outside"), f.entry(".state.lock")).unwrap(),
            "hardlink" => fs::hard_link(f.0.join("outside"), f.entry(".state.lock")).unwrap(),
            "permissions" => {
                private_file(&f.entry(".state.lock"), b"");
                mode(&f.entry(".state.lock"), 0o644);
            }
            _ => fs::create_dir(f.entry(".state.lock")).unwrap(),
        }
        assert!(matches!(store.try_lock("state"), Err(Error::UnsafeEntry)));
    }
    let f = Fixture::new();
    let store = f.store();
    let guard = store.try_lock("state").unwrap();
    fs::rename(f.entry(".state.lock"), f.entry("old-lock")).unwrap();
    private_file(&f.entry(".state.lock"), b"");
    assert_eq!(guard.replace(b"synthetic"), Err(Error::UnsafeEntry));
    assert!(matches!(guard.read(), Err(Error::UnsafeEntry)));
}

#[test]
fn replaced_directory_and_changed_permissions_fail_closed() {
    let f = Fixture::new();
    let store = f.store();
    let guard = store.try_lock("state").unwrap();
    mode(&f.0, 0o755);
    assert!(matches!(store.read("state"), Err(Error::UnsafeEntry)));
    mode(&f.0, 0o700);
    fs::rename(f.0.join("mitomein"), f.0.join("old")).unwrap();
    fs::create_dir(f.0.join("mitomein")).unwrap();
    mode(&f.0.join("mitomein"), 0o700);
    assert_eq!(guard.replace(b"synthetic"), Err(Error::UnsafeEntry));
    assert!(matches!(store.read("state"), Err(Error::UnsafeEntry)));
    assert!(!f.entry("state").exists());
}

#[test]
fn independent_processes_lock_and_serialize_read_modify_write() {
    let f = Fixture::new();
    let store = f.store();
    let guard = store.try_lock("state").unwrap();
    assert!(child("busy", &f.0).status().unwrap().success());
    assert!(matches!(f.store().try_lock("state"), Err(Error::Busy)));
    drop(guard);
    let mut children: Vec<_> = (0..4)
        .map(|_| child("increment", &f.0).spawn().unwrap())
        .collect();
    for process in &mut children {
        assert!(process.wait().unwrap().success());
    }
    assert_eq!(
        store.read("state").unwrap().unwrap().as_bytes(),
        80_u64.to_ne_bytes()
    );
}

#[test]
fn replacement_is_atomic_for_unlocked_api_readers() {
    let f = Fixture::new();
    let store = f.store();
    let guard = store.try_lock("state").unwrap();
    guard.replace(&vec![1; MAX_BYTES]).unwrap();
    std::thread::scope(|scope| {
        let readers: Vec<_> = (0..2)
            .map(|_| {
                scope.spawn(|| {
                    for _ in 0..500 {
                        let snapshot = store.read("state").unwrap().unwrap();
                        let bytes = snapshot.as_bytes();
                        assert_eq!(bytes.len(), MAX_BYTES);
                        assert!(bytes.iter().all(|byte| *byte == bytes[0]));
                    }
                })
            })
            .collect();
        for byte in 2..100 {
            guard.replace(&vec![byte; MAX_BYTES]).unwrap();
        }
        for reader in readers {
            reader.join().unwrap();
        }
    });
}

#[test]
fn unlocked_snapshot_supports_later_conditional_cleanup() {
    let f = Fixture::new();
    let store = f.store();
    store.lock("work").unwrap().replace(b"first").unwrap();
    let first = store.read("work").unwrap().unwrap();
    let other_handle = f.store();
    assert!(
        other_handle
            .lock("work")
            .unwrap()
            .remove_if_unchanged(&first)
            .unwrap()
    );
    store.lock("work").unwrap().replace(b"new").unwrap();
    assert!(
        !other_handle
            .lock("work")
            .unwrap()
            .remove_if_unchanged(&first)
            .unwrap()
    );
    assert_eq!(store.read("work").unwrap().unwrap().as_bytes(), b"new");
}
