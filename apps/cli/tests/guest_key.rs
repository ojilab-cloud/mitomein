#![cfg(target_os = "linux")]
use mitomein_httpsig::SessionKey;
use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Output},
};
use zeroize::Zeroizing;

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let mut random = [0; 16];
        getrandom::fill(&mut random).unwrap();
        let path = std::env::temp_dir().join(format!(
            "mitomein-guest-{:032x}",
            u128::from_ne_bytes(random)
        ));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }
    fn command(&self, action: &str) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_mitomein"));
        command
            .args(["guest-key", action, "--store-dir"])
            .arg(&self.0)
            .env_clear()
            .env("HOME", self.0.join("unused-home"))
            .env("XDG_RUNTIME_DIR", self.0.join("unused-runtime"));
        command
    }
    fn key(&self) -> PathBuf {
        self.0.join("mitomein-guest/identity")
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
fn public(output: &Output) -> serde_json::Value {
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value.as_object().unwrap().len(), 3);
    assert_eq!(value["publicJwk"].as_object().unwrap().len(), 3);
    value
}
fn rejected(output: Output) {
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(!output.stderr.is_empty());
}
fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().mode() & 0o7777
}

#[test]
fn real_process_persists_only_explicit_identity_and_never_replaces_it() {
    let fixture = Fixture::new();
    rejected(fixture.command("show").output().unwrap());
    assert!(!fixture.key().exists());
    let initialized = fixture.command("init").output().unwrap();
    let info = public(&initialized);
    assert_eq!(info["uid"], rustix::process::geteuid().as_raw());
    assert_eq!(mode(&fixture.0.join("mitomein-guest")), 0o700);
    assert_eq!(mode(&fixture.key()), 0o600);
    let bytes = Zeroizing::new(fs::read(fixture.key()).unwrap());
    let mut seed = Zeroizing::new([0; 32]);
    seed.copy_from_slice(&bytes[9..41]);
    // Exact public allowlist and matching persisted identity exclude secret fields.
    let key = SessionKey::from_seed(*seed);
    assert_eq!(info["thumbprint"], key.key_id());
    assert_eq!(
        info["publicJwk"],
        serde_json::from_str::<serde_json::Value>(&key.public_jwk()).unwrap()
    );
    let shown = fixture.command("show").output().unwrap();
    assert_eq!(info, public(&shown));
    for output in [&initialized, &shown] {
        assert!(!output.stdout.windows(32).any(|part| part == seed.as_ref()));
    }
    rejected(fixture.command("init").output().unwrap());
    assert!(fs::read(fixture.key()).unwrap().as_slice() == bytes.as_slice());
    assert!(!fixture.0.join("unused-home").exists());
    assert!(!fixture.0.join("unused-runtime").exists());
    assert!(!fixture.0.join("mitomein").exists());

    // Both valid-looking seed corruption and malformed records must fail closed.
    let mut damaged = Zeroizing::new(bytes.to_vec());
    damaged[9] ^= 1;
    fs::write(fixture.key(), damaged.as_slice()).unwrap();
    rejected(fixture.command("show").output().unwrap());
    rejected(fixture.command("init").output().unwrap());
    assert!(fs::read(fixture.key()).unwrap().as_slice() == damaged.as_slice());
    fs::write(fixture.key(), b"invalid").unwrap();
    rejected(fixture.command("show").output().unwrap());
    rejected(fixture.command("init").output().unwrap());
    assert_eq!(fs::read(fixture.key()).unwrap(), b"invalid");
}

#[test]
fn concurrent_initialization_has_one_winner_and_unsafe_read_never_repairs() {
    let fixture = Fixture::new();
    let a = fixture
        .command("init")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let b = fixture
        .command("init")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let a = a.wait_with_output().unwrap();
    let b = b.wait_with_output().unwrap();
    let (winner, loser) = if a.status.success() { (a, b) } else { (b, a) };
    assert_eq!(
        public(&winner),
        public(&fixture.command("show").output().unwrap())
    );
    rejected(loser);
    fs::set_permissions(fixture.key(), fs::Permissions::from_mode(0o644)).unwrap();
    rejected(fixture.command("show").output().unwrap());
    rejected(fixture.command("init").output().unwrap());
    assert_eq!(mode(&fixture.key()), 0o644);
}
