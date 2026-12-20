//! One-shot issuance orchestration. No storage adapters or recovery copies.
use super::{Loopback, Manifest, OrgLogin, output};
use crate::github_api::{AppKey, GithubApi};
use mitomein::broker::transport::{Sleep, Transport};
use std::{
    io::Write,
    sync::mpsc::Receiver,
    time::{Duration, Instant},
};

pub struct CreateSession<'a> {
    pub org: &'a OrgLogin,
    pub manifest: &'a Manifest,
    pub wait_seconds: u64,
    pub now: u64,
    /// False for terminal, unavailable, or /dev/null stdout, before binding or sending.
    pub output_available: bool,
    pub paste: Option<Receiver<String>>,
}
impl CreateSession<'_> {
    pub fn run<T: Transport, S: Sleep>(
        self,
        api: &mut GithubApi<T, S>,
        bind: impl FnOnce() -> Result<Loopback, super::WaitError>,
        stdout: &mut impl Write,
        stderr: &mut impl Write,
    ) -> u8 {
        if !self.output_available {
            return 2;
        }
        let Some(deadline) = Instant::now().checked_add(Duration::from_secs(self.wait_seconds))
        else {
            return 2;
        };
        let Some(expires) = self.now.checked_add(self.wait_seconds) else {
            return 2;
        };
        let Ok(listener) = bind() else {
            return 2;
        };
        let port = listener.local_port();
        if writeln!(
            stderr,
            "Forward: ssh -L {port}:127.0.0.1:{port} <this-terminal>\nOpen: {}\nExpires: {expires}",
            listener.start_url()
        )
        .is_err()
        {
            return 2;
        }
        let Ok(code) = listener.wait_for_code(self.org, self.manifest, deadline, self.paste) else {
            let _ = writeln!(stderr, "GitHub callback unavailable.");
            return 3;
        };
        let created = match api.convert_manifest(&code) {
            Ok(created) => created,
            Err(error) => {
                let _ = writeln!(stderr, "{error}");
                return 3;
            }
        };
        if !created
            .app
            .owner_login
            .eq_ignore_ascii_case(self.org.as_str())
        {
            let _ = writeln!(stderr, "Recover: {}", created.html_url);
            return 3;
        }
        let key = match AppKey::from_pem(created.private_key_pem.as_bytes()) {
            Ok(key) => key,
            Err(_) => {
                let _ = writeln!(stderr, "Recover: {}", created.html_url);
                return 3;
            }
        };
        let actual = created.permissions.as_object();
        let expected = self.manifest.default_permissions();
        let mut names = std::collections::BTreeSet::new();
        names.extend(expected.keys());
        if let Some(actual) = actual {
            names.extend(actual.keys());
        }
        let differing: Vec<_> = names
            .into_iter()
            .filter(|name| actual.and_then(|a| a.get(*name)) != expected.get(*name))
            .collect();
        if !differing.is_empty() {
            // JSON-escape untrusted names so they cannot create diagnostic lines.
            let _ = writeln!(
                stderr,
                "Permissions differ: {}",
                serde_json::to_string(&differing).expect("strings")
            );
        }
        let bytes = output::created_bytes(self.org.as_str(), &created, &key.pkcs8_pem());
        if stdout
            .write_all(&bytes)
            .and_then(|()| stdout.flush())
            .is_err()
        {
            let _ = writeln!(stderr, "Recover: {}", created.html_url);
            return 5;
        }
        let _ = writeln!(
            stderr,
            "Install: {}",
            output::install_url(&created.app.slug)
        );
        0
    }
}
