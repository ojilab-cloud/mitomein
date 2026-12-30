//! Test-only #98 trial for scripts/check-guest-git-fetch.mjs: obtain one challenge
//! and one synthetic issuance from a loopback Broker over HTTPS, run one real git
//! child against a loopback fake GitHub, then ask that fake to revoke. The order and
//! the expiry check are the product's `exec::execute_with`. The credential hand-off and
//! every loopback destination live only here, so neither is evidence about the product.
#[cfg(target_os = "linux")]
#[path = "../src/git.rs"]
mod git;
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
    use super::{
        git::{isolated, settings},
        support,
    };
    use mitomein::{
        broker::{
            BrokerOrigin, MAX_RESPONSE_BYTES,
            https::{HttpsConfig, HttpsTransport, TrustAnchors},
            transport::{HttpRequest, HttpResponse, Transport, TransportError},
        },
        exec::{
            AcquireError, Acquired, Credential, Credentials, ProcessResult, Revocation,
            execute_with,
        },
        flow::ProviderRevoker,
        github::GithubRevoker,
    };
    use serde_json::{Value, json};
    use std::{
        fs::{self, DirBuilder},
        io::{self, ErrorKind, IsTerminal, PipeReader, Read, Write},
        os::{fd::AsRawFd, unix::fs::DirBuilderExt},
        path::Path,
        process::{Command, ExitCode, Stdio},
    };
    use zeroize::Zeroizing;

    /// The one registered pair. The harness cannot pair the ID with another name.
    const REPOSITORY_ID: u64 = 31;
    const REPOSITORY: &str = "example/repo.git";
    const REVOCATION: &str = "https://api.github.com/installation/token";
    /// Runs in the git child only: the pipe arrives as stdin, so the parent never owns
    /// an inheritable descriptor. $1 becomes stdin; the rest is executed as given.
    const TO_FD_9: &str = r#"exec 9<&0 <"$1" && shift && exec "$@""#;
    /// PIPE_BUF: always fits in an empty pipe, so writing before spawn cannot block.
    const MAX_LINE: usize = 4096;

    /// `localhost:<port>`; no other name can be resolved or contacted.
    fn authority(origin: &str) -> Option<&str> {
        let authority = origin.strip_prefix("https://")?;
        let port = authority.strip_prefix("localhost:")?.parse::<u16>().ok()?;
        (port != 0 && authority == format!("localhost:{port}")).then_some(authority)
    }

    fn helper(authority: &str) -> String {
        format!(
            r#"credential.helper=!f() {{ [ "$1" = get ] || exit 0; while IFS= read -r field; do case "$field" in protocol=https) p=1;; host={authority}) h=1;; path={REPOSITORY}) r=1;; esac; done; if [ "$p$h$r" = 111 ] && IFS= read -r t <&9; then printf 'username=x-access-token\npassword=%s\n' "$t"; else echo quit=true; fi; }}; f"#
        )
    }

    /// Fixed synthetic questions for the helper; the harness only picks one by name.
    fn question(name: &str, authority: &str) -> Option<String> {
        let (protocol, host, path) = match name {
            "exact" | "twice" => ("https", authority, REPOSITORY),
            "other-repository" => ("https", authority, "example/other.git"),
            "path-suffix" => ("https", authority, "example/repo.git/x"),
            "other-port" => ("https", "localhost:1", REPOSITORY),
            "other-host" => ("https", "github.com", REPOSITORY),
            "plain-http" => ("http", authority, REPOSITORY),
            _ => return None,
        };
        Some(format!("protocol={protocol}\nhost={host}\npath={path}\n\n"))
    }

    fn git_args(helper: &str, ca: &str, empty: &str) -> Vec<String> {
        let mut args = Vec::new();
        for setting in settings(helper) {
            args.extend(["-c".to_owned(), setting.to_owned()]);
        }
        // Trust only the test CA, not the certificates curl finds by default.
        for (key, value) in [
            ("http.sslVerify", "true"),
            ("http.sslCAInfo", ca),
            ("http.sslCAPath", empty),
            // A detached maintenance process would outlive the revocation.
            ("maintenance.auto", "false"),
            ("gc.auto", "0"),
        ] {
            args.extend(["-c".to_owned(), format!("{key}={value}")]);
        }
        args
    }

    /// Carries the product's fixed revocation request to the fake GitHub.
    struct LoopbackApi {
        inner: HttpsTransport,
        origin: String,
    }
    impl Transport for LoopbackApi {
        fn send(&mut self, request: &HttpRequest) -> Result<HttpResponse, TransportError> {
            if request.url != REVOCATION {
                return Err(TransportError::NotSent);
            }
            self.inner.send(&HttpRequest {
                method: request.method,
                url: format!("{}/installation/token", self.origin),
                headers: request.headers.clone(),
                body: None,
            })
        }
    }

    fn https(origin: &str, ca: &str) -> HttpsTransport {
        HttpsTransport::new(HttpsConfig {
            origin: BrokerOrigin::parse(origin).expect("loopback origin"),
            trust_anchors: TrustAnchors::from_pem(&fs::read(ca).expect("test CA"))
                .expect("test CA"),
            connect_timeout_seconds: 5,
            request_timeout_seconds: 5,
        })
        .expect("loopback transport")
    }

    /// One POST, never repeated. Every unexpected answer leaves the outcome unknown.
    fn post(broker: &mut HttpsTransport, request: &HttpRequest) -> Result<Value, TransportError> {
        let response = broker.send(request)?;
        if response.status != 200 || response.body.len() > MAX_RESPONSE_BYTES {
            return Err(TransportError::Lost);
        }
        serde_json::from_slice(&response.body).map_err(|_| TransportError::Lost)
    }

    fn unanswered(error: TransportError) -> &'static str {
        match error {
            TransportError::NotSent => "not-requested",
            TransportError::Lost => "unknown",
        }
    }

    /// Without a challenge there is nothing to sign, so issuance is never requested.
    fn obtain_challenge(
        broker: &mut HttpsTransport,
        claims: &Value,
    ) -> Result<(String, u64), &'static str> {
        let request = support::challenge_request(claims).ok_or("not-requested")?;
        let result = post(broker, &request).map_err(unanswered)?;
        if result.is_null() {
            return Err("rejected");
        }
        match (result["challenge"].as_str(), result["expiresAt"].as_u64()) {
            (Some(challenge), Some(expires_at)) => Ok((challenge.to_owned(), expires_at)),
            _ => Err("unknown"),
        }
    }

    /// A received token needs revocation even when its expiry is unusable.
    fn acquire(
        broker: &mut HttpsTransport,
        claims: &Value,
        (challenge, challenge_expires_at): &(String, u64),
    ) -> (&'static str, Option<Acquired>) {
        let Some(request) = support::fetch_request(claims, challenge, *challenge_expires_at) else {
            return ("not-requested", None);
        };
        // Once sent, the request may have been issued even if no answer returns.
        let result = match post(broker, &request) {
            Ok(result) => result,
            Err(error) => return (unanswered(error), None),
        };
        if result["status"] == "rejected" {
            return ("rejected", None);
        }
        let credential = result["token"]
            .as_str()
            .filter(|_| result["status"] == "delivered")
            .and_then(|token| Credential::new(token).ok());
        // Without a trial time every expiry counts as past.
        let now = claims["now"].as_u64().unwrap_or(u64::MAX);
        match credential {
            Some(token) => (
                "delivered",
                Some(Acquired::received(token, result["expiresAt"].as_u64(), now)),
            ),
            None => ("unknown", None),
        }
    }

    /// Connects the trial's single issuance and fake GitHub to the product's sequence.
    struct Recipient<'a> {
        broker: HttpsTransport,
        claims: &'a Value,
        challenge: Result<(String, u64), &'static str>,
        issuance: &'static str,
        revoker: GithubRevoker<LoopbackApi>,
    }
    impl Credentials for Recipient<'_> {
        fn acquire(&mut self) -> Result<Acquired, AcquireError> {
            let challenge = self.challenge.as_ref().map_err(|_| AcquireError)?;
            let (issuance, acquired) = acquire(&mut self.broker, self.claims, challenge);
            self.issuance = issuance;
            acquired.ok_or(AcquireError)
        }
        fn revoke(&mut self, credential: &Credential) -> Revocation {
            self.revoker.revoke(credential)
        }
    }

    /// One line in an anonymous pipe whose descriptors all stay close-on-exec here.
    fn credential_pipe(credential: &Credential) -> io::Result<PipeReader> {
        let value = credential.expose().as_encoded_bytes();
        // The value becomes one line of git's line-based credential protocol.
        if value.len() >= MAX_LINE || !value.iter().all(|b| (0x21..=0x7e).contains(b)) {
            return Err(ErrorKind::InvalidInput.into());
        }
        let (reader, mut writer) = io::pipe()?;
        writer.write_all(value)?;
        writer.write_all(b"\n")?;
        Ok(reader)
    }

    /// Whether an unrelated child spawned now would be denied the credential pipe.
    fn sibling_is_denied(pipe: &PipeReader) -> io::Result<bool> {
        const O_CLOEXEC: u32 = 0o2_000_000;
        let link = format!("/proc/self/fd/{}", pipe.as_raw_fd());
        let name = fs::read_link(link)?;
        let name = name.to_string_lossy();
        // Every descriptor of this pipe, not only the one passed in.
        for entry in fs::read_dir("/proc/self/fd")? {
            let entry = entry?;
            if !fs::read_link(entry.path()).is_ok_and(|link| link.to_string_lossy() == name) {
                continue;
            }
            let info = Path::new("/proc/self/fdinfo").join(entry.file_name());
            let info = fs::read_to_string(info)?;
            let flags = info.lines().find_map(|line| line.strip_prefix("flags:"));
            let flags = flags.and_then(|flags| u32::from_str_radix(flags.trim(), 8).ok());
            if flags.is_none_or(|flags| flags & O_CLOEXEC == 0) {
                return Ok(false);
            }
        }
        let sibling = Command::new("/bin/sh")
            .args(["-c", "exec ls -l /proc/self/fd"])
            .stdin(Stdio::null())
            .output()?;
        let listing = String::from_utf8_lossy(&sibling.stdout);
        // Its own output pipe proves that the listing shows inherited pipes.
        Ok(sibling.status.success() && listing.contains("pipe:[") && !listing.contains(&*name))
    }

    #[derive(Default)]
    struct Siblings {
        before: bool,
        /// None when git had already exited, so nothing was shown.
        during: Option<bool>,
    }
    /// Every outcome returns, so the shared sequence always reaches revocation.
    fn run(mut command: Command, credential: &Credential, seen: &mut Siblings) -> ProcessResult {
        let pipe = credential_pipe(credential).and_then(|pipe| Ok((pipe.try_clone()?, pipe)));
        let (mut rest, pipe) = match pipe {
            Ok(pipes) => pipes,
            Err(error) => return ProcessResult::SpawnFailed(error.kind()),
        };
        command.stdin(pipe);
        seen.before = sibling_is_denied(&rest).unwrap_or(false);
        let child = command.spawn();
        drop(command);
        let process = match child {
            Ok(mut child) => {
                let during = sibling_is_denied(&rest).unwrap_or(false);
                if matches!(child.try_wait(), Ok(None)) {
                    seen.during = Some(during);
                }
                match child.wait() {
                    Ok(status) => ProcessResult::Exited(status),
                    Err(error) => ProcessResult::WaitFailed(error.kind()),
                }
            }
            Err(error) => ProcessResult::SpawnFailed(error.kind()),
        };
        // A descendant may hold a writer open. Never wait for EOF before revocation.
        let mut unread = Zeroizing::new([0; MAX_LINE]);
        if rustix::fs::fcntl_setfl(&rest, rustix::fs::OFlags::NONBLOCK).is_ok() {
            let _ = rest.read(unread.as_mut_slice());
        }
        process
    }

    pub fn main() -> ExitCode {
        assert!(
            !io::stdout().is_terminal(),
            "output is only for the harness pipe"
        );
        let mut line = String::new();
        io::stdin().read_line(&mut line).expect("harness input");
        let input: Value = serde_json::from_str(&line).expect("harness JSON");
        // What is signed and how the trial behaves are separate inputs.
        let (claims, trial) = (&input["claims"], &input["trial"]);
        let text = |name: &str| trial[name].as_str().expect("harness text");
        let github = text("github");
        let Some(authority) = authority(github) else {
            return ExitCode::from(2);
        };
        let broker = claims["origin"].as_str().expect("harness text");
        if self::authority(broker).is_none() || claims["repositoryId"] != REPOSITORY_ID {
            return ExitCode::from(2);
        }
        let ca = text("ca");
        // The signed origin is also the only destination of the signed requests.
        let mut broker = https(broker, text("brokerCa"));
        let revoker = GithubRevoker::new(LoopbackApi {
            inner: https(github, ca),
            origin: github.to_owned(),
        });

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
        let args = git_args(&helper(authority), ca, empty.to_str().expect("UTF-8 path"));
        let init = isolated("git")
            .args(&args)
            .args(["init", "--quiet", "--template=", "--initial-branch=main"])
            .current_dir(&checkout)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .status();
        if !init.is_ok_and(|status| status.success()) {
            return ExitCode::from(2);
        }

        let shell = match trial["missingShell"].as_bool() {
            Some(true) => "/nonexistent/sh",
            _ => "/bin/sh",
        };
        let mut command = isolated(shell);
        command
            .current_dir(&checkout)
            .stdout(Stdio::null())
            .args(["-c", TO_FD_9, "sh"]);
        if let Some(name) = trial["question"].as_str() {
            // Ask real git which targets the helper answers, by exit status only.
            let Some(question) = question(name, authority) else {
                return ExitCode::from(2);
            };
            let file = work.join("question");
            fs::write(&file, question).expect("synthetic question");
            command.arg(&file);
            if name == "twice" {
                // Require success first, then ask again with the very same descriptor.
                command.args([
                    "/bin/sh",
                    "-c",
                    r#"file=$1; shift; "$@" || exit 1; exec "$@" <"$file""#,
                    "sh",
                ]);
                command.arg(&file);
            }
            command.arg("git").args(&args).args(["credential", "fill"]);
        } else {
            command.args(["/dev/null", "git"]).args(&args).args([
                "fetch",
                "--no-tags",
                "--no-recurse-submodules",
                "--no-auto-maintenance",
                &format!("https://{authority}/{REPOSITORY}"),
                "+refs/heads/*:refs/remotes/origin/*",
            ]);
        }

        let challenge = obtain_challenge(&mut broker, claims);
        let mut recipient = Recipient {
            broker,
            claims,
            challenge,
            issuance: "not-requested",
            revoker,
        };
        let mut siblings = None;
        let execution = execute_with(&mut recipient, |credential| {
            run(command, credential, siblings.insert(Siblings::default()))
        });
        // Separate facts: none may be inferred from another.
        let mut report = json!({
            "challenge": recipient.challenge.err().unwrap_or("received"),
            "issuance": recipient.issuance,
            "git": null,
            "revocation": null,
        });
        if let Some(seen) = siblings {
            report["siblingBefore"] = json!(seen.before);
            report["siblingDuring"] = json!(seen.during);
        }
        if let Ok(execution) = execution {
            report["git"] = match execution.process {
                ProcessResult::Exited(status) => json!(status.code()),
                ProcessResult::WaitFailed(_) => json!("wait-failed"),
                ProcessResult::SpawnFailed(_) | ProcessResult::UnusableExpiry => json!("not-run"),
            };
            report["revocation"] = json!(match execution.revocation {
                Revocation::Confirmed => "confirmed",
                Revocation::Failed => "failed",
                Revocation::Unknown => "unknown",
            });
            if execution.revocation != Revocation::Confirmed {
                report["possiblyValidUntil"] = json!(execution.credential_expires_at);
            }
        }
        println!("{report}");
        ExitCode::SUCCESS
    }
}
