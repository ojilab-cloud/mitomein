//! Test-only #98 trial for scripts/check-guest-git-fetch.mjs: sign one request,
//! receive its synthetic issuance over the harness pipe, run one real git child
//! against a loopback fake GitHub, then ask that fake to revoke. Everything that
//! names a loopback destination lives here, so no product code can be redirected.
#[cfg(target_os = "linux")]
mod support;

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    linux::main()
}

#[cfg(not(target_os = "linux"))]
fn main() {}

#[cfg(target_os = "linux")]
mod linux {
    use super::support;
    use mitomein::{
        broker::{
            BrokerOrigin,
            https::{HttpsConfig, HttpsTransport, TrustAnchors},
            transport::{HttpRequest, HttpResponse, Transport, TransportError},
        },
        exec::{
            AcquireError, Acquired, CREDENTIAL_FD, Credential, Credentials, ProcessResult,
            Revocation, execute_with_pipe,
        },
        flow::ProviderRevoker,
        git::{isolated, settings},
        github::GithubRevoker,
    };
    use serde_json::{Value, json};
    use std::{
        fs::{self, DirBuilder},
        io::{IsTerminal, Write},
        os::unix::fs::DirBuilderExt,
        path::Path,
        process::{Command, ExitCode, Stdio},
    };
    use zeroize::Zeroizing;

    /// The one registered pair. The harness cannot pair the ID with another name.
    const REPOSITORY_ID: u64 = 31;
    const REPOSITORY: &str = "example/repo.git";
    const REVOCATION: &str = "https://api.github.com/installation/token";

    /// `localhost:<port>`; no other name can be resolved or contacted.
    fn authority(origin: &str) -> Option<&str> {
        let authority = origin.strip_prefix("https://")?;
        let port = authority.strip_prefix("localhost:")?.parse::<u16>().ok()?;
        (port != 0 && authority == format!("localhost:{port}")).then_some(authority)
    }

    fn helper(authority: &str) -> String {
        format!(
            r#"credential.helper=!f() {{ [ "$1" = get ] || exit 0; while IFS= read -r field; do case "$field" in protocol=https) p=1;; host={authority}) h=1;; path={REPOSITORY}) r=1;; esac; done; if [ "$p$h$r" = 111 ] && IFS= read -r t <"/proc/self/fd/${CREDENTIAL_FD}"; then printf 'username=x-access-token\npassword=%s\n' "$t"; else echo quit=true; fi; }}; f"#
        )
    }

    fn git(helper: &str, ca: &str, empty: &Path) -> Command {
        let mut command = isolated("git");
        for setting in settings(helper) {
            command.args(["-c", setting]);
        }
        // Trust only the test CA, not the certificates curl finds by default.
        for (key, value) in [
            ("http.sslVerify", "true"),
            ("http.sslCAInfo", ca),
            ("http.sslCAPath", empty.to_str().expect("UTF-8 path")),
            // A detached maintenance process would outlive the revocation.
            ("maintenance.auto", "false"),
            ("gc.auto", "0"),
        ] {
            command.args(["-c", &format!("{key}={value}")]);
        }
        command
    }

    /// Carries the product's fixed revocation request to the fake GitHub.
    struct LoopbackApi {
        inner: HttpsTransport,
        origin: String,
    }
    impl Transport for LoopbackApi {
        fn send(&mut self, request: &HttpRequest) -> Result<HttpResponse, TransportError> {
            assert!(request.url == REVOCATION, "unexpected Provider request");
            self.inner.send(&HttpRequest {
                method: request.method,
                url: format!("{}/installation/token", self.origin),
                headers: request.headers.clone(),
                body: None,
            })
        }
    }

    struct Trial<'a> {
        input: &'a Value,
        revoker: GithubRevoker<LoopbackApi>,
        issuance: &'static str,
    }
    impl Credentials for Trial<'_> {
        fn acquire(&mut self) -> Result<Acquired, AcquireError> {
            let signed = support::signed(self.input).ok_or(AcquireError)?;
            // Once written, the request may have been issued even if no answer returns.
            self.issuance = "unknown";
            let mut stdout = std::io::stdout();
            writeln!(stdout, "{signed}")
                .and_then(|()| stdout.flush())
                .map_err(|_| AcquireError)?;
            let mut line = Zeroizing::new(String::new());
            std::io::stdin()
                .read_line(&mut line)
                .map_err(|_| AcquireError)?;
            let result: Value = serde_json::from_str(&line).map_err(|_| AcquireError)?;
            match result["status"].as_str() {
                Some("delivered") => {}
                Some("rejected") => {
                    self.issuance = "rejected";
                    return Err(AcquireError);
                }
                _ => return Err(AcquireError),
            }
            let acquired = Acquired {
                credential: Credential::new(result["token"].as_str().ok_or(AcquireError)?)?,
                expires_at: result["expiresAt"].as_u64().ok_or(AcquireError)?,
            };
            self.issuance = "delivered";
            Ok(acquired)
        }
        fn revoke(&mut self, credential: &Credential) -> Revocation {
            self.revoker.revoke(credential)
        }
    }

    pub fn main() -> ExitCode {
        assert!(
            !std::io::stdout().is_terminal(),
            "output is only for the harness pipe"
        );
        let mut line = String::new();
        std::io::stdin()
            .read_line(&mut line)
            .expect("harness input");
        let input: Value = serde_json::from_str(&line).expect("harness JSON");
        let text = |name: &str| input[name].as_str().expect("harness text");
        let Some(authority) = authority(text("github")) else {
            return ExitCode::from(2);
        };
        if input["repositoryId"] != REPOSITORY_ID {
            return ExitCode::from(2);
        }
        let ca = text("ca");
        let transport = HttpsTransport::new(HttpsConfig {
            origin: BrokerOrigin::parse(text("github")).expect("loopback origin"),
            trust_anchors: TrustAnchors::from_pem(&fs::read(ca).expect("test CA"))
                .expect("test CA"),
            connect_timeout_seconds: 5,
            request_timeout_seconds: 5,
        })
        .expect("loopback transport");

        // Only a directory created here is used: an existing repository's own
        // configuration could rewrite the URL or add headers, proxies and helpers.
        // It is ready before issuance, so its failure cannot strand a credential.
        let work = Path::new(text("workDir"));
        let empty = work.join("no-ca");
        let checkout = work.join("checkout");
        for path in [work, &empty, &checkout] {
            if DirBuilder::new().mode(0o700).create(path).is_err() {
                return ExitCode::from(2);
            }
        }
        let helper = helper(authority);
        let init = git(&helper, ca, &empty)
            .args(["init", "--quiet", "--template=", "--initial-branch=main"])
            .current_dir(&checkout)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .status();
        if !init.is_ok_and(|status| status.success()) {
            return ExitCode::from(2);
        }

        let mut command = git(&helper, ca, &empty);
        command.current_dir(&checkout).stdout(Stdio::null());
        if let Some(question) = input["credentialQuestion"].as_str() {
            // Ask real git which targets the helper answers, by exit status only.
            let (reader, mut writer) = std::io::pipe().expect("question pipe");
            writer
                .write_all(question.as_bytes())
                .expect("question fits in the pipe");
            command.args(["credential", "fill"]).stdin(reader);
        } else {
            command
                .args([
                    "fetch",
                    "--no-tags",
                    "--no-recurse-submodules",
                    "--no-auto-maintenance",
                    &format!("https://{authority}/{REPOSITORY}"),
                    "+refs/heads/*:refs/remotes/origin/*",
                ])
                .stdin(Stdio::null());
        }
        let mut trial = Trial {
            input: &input,
            revoker: GithubRevoker::new(LoopbackApi {
                inner: transport,
                origin: text("github").to_owned(),
            }),
            issuance: "not-requested",
        };
        let execution = execute_with_pipe(command, &mut trial).ok();
        // Three separate facts: none may be inferred from another.
        println!(
            "{}",
            json!({
                "issuance": trial.issuance,
                "git": execution.as_ref().map(|e| match &e.process {
                    ProcessResult::Exited(status) => json!(status.code()),
                    _ => json!("not-run"),
                }),
                "revocation": execution.as_ref().map(|e| match e.revocation {
                    Revocation::Confirmed => "confirmed",
                    Revocation::Failed => "failed",
                    Revocation::Unknown => "unknown",
                }),
                "possiblyValidUntil": execution.as_ref()
                    .filter(|e| e.revocation != Revocation::Confirmed)
                    .map(|e| e.credential_expires_at),
            })
        );
        ExitCode::SUCCESS
    }
}
