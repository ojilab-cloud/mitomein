use mitomein::broker::{
    https::{HttpsConfig, HttpsTransport, SystemClock, ThreadSleep, TrustAnchors},
    transport::Clock,
};
use mitomein_github_app::command::{self, Command};
use std::{env, fs, process::ExitCode};

const HELP: &str = "Mitomein GitHub App administration tool

Usage: mitomein-github-app --help | --version
       mitomein-github-app create --org <org> --manifest <path> [--port <n>] [--wait-seconds <n>]
       mitomein-github-app install-url --app <slug>
       mitomein-github-app status --org <org> [--client-id <id>] < <PEM or create JSON>
       mitomein-github-app plan|apply|approval --org <org> --manifest <path> [--client-id <id>] < <PEM or create JSON>
       apply/approval: [--wait-seconds <n>]

Create/status/plan/apply/approval: [--trust-anchors <path>] [--github-api-origin <https origin> (testing only)]
Defaults: port 47823, wait 900 seconds, /etc/ssl/certs/ca-certificates.crt, https://api.github.com.
Create requires non-terminal stdout. Status/plan/apply/approval require non-terminal stdin.";

fn github_command(command: &Command) -> u8 {
    use mitomein::broker::BrokerOrigin;
    use mitomein_github_app::{
        github_api::GithubApi,
        github_app::{
            self, Loopback, Manifest, OrgLogin, create::CreateSession, status::StatusCredentials,
        },
    };
    use std::io::{IsTerminal, Read, Write};
    let stdout = std::io::stdout();
    let stdin = std::io::stdin();
    let mut stderr = std::io::stderr().lock();
    let fail = |stderr: &mut std::io::StderrLock<'_>| {
        let _ = writeln!(
            stderr,
            "Invalid or unavailable GitHub App input, output, or trust anchors."
        );
        2
    };
    if let Command::GithubInstall { app } = command {
        return if github_app::output::write_json(
            &mut stdout.lock(),
            &serde_json::json!({"version":1,"installUrl":github_app::output::install_url(app)}),
        )
        .is_ok()
        {
            0
        } else {
            3
        };
    }
    // Rust can reopen a closed stdout as /dev/null before main. Reject that
    // device too, before reading inputs, binding, or creating transport.
    if matches!(command, Command::GithubCreate(_)) {
        let output_available = || {
            if stdout.is_terminal() {
                return false;
            }
            let Ok(output) = rustix::fs::fstat(&stdout) else {
                return false;
            };
            let Ok(null) = fs::File::open("/dev/null")
                .and_then(|file| rustix::fs::fstat(&file).map_err(std::io::Error::from))
            else {
                return false;
            };
            !(rustix::fs::FileType::from_raw_mode(output.st_mode)
                == rustix::fs::FileType::CharacterDevice
                && output.st_rdev == null.st_rdev)
        };
        if !output_available() {
            return fail(&mut stderr);
        }
    }
    let (connection, org) = match command {
        Command::GithubCreate(options) => (&options.connection, &options.org),
        Command::GithubStatus(options) => (&options.connection, &options.org),
        Command::GithubAdmin(options) => (&options.status.connection, &options.status.org),
        _ => unreachable!("GitHub commands only"),
    };
    let Ok(org) = OrgLogin::parse(org) else {
        return fail(&mut stderr);
    };
    let manifest_path = match command {
        Command::GithubCreate(options) => Some(&options.manifest),
        Command::GithubAdmin(options) => Some(&options.manifest),
        _ => None,
    };
    let manifest = if let Some(path) = manifest_path {
        let read = || {
            let mut bytes = Vec::new();
            fs::File::open(path)
                .map_err(|_| ())?
                .take(65537)
                .read_to_end(&mut bytes)
                .map_err(|_| ())?;
            Manifest::parse(&bytes).map_err(|_| ())
        };
        match read() {
            Ok(value) => Some(value),
            Err(()) => return fail(&mut stderr),
        }
    } else {
        None
    };
    let status_options = match command {
        Command::GithubStatus(options) => Some(options),
        Command::GithubAdmin(options) => Some(&options.status),
        _ => None,
    };
    let credentials = if let Some(options) = status_options {
        match StatusCredentials::read(
            &mut stdin.lock(),
            stdin.is_terminal(),
            options.client_id.as_deref(),
        ) {
            Ok(value) => Some(value),
            Err(_) => return fail(&mut stderr),
        }
    } else {
        None
    };
    let prepare = || {
        let origin = BrokerOrigin::parse(&connection.api_origin).map_err(|_| ())?;
        let anchors = fs::read(&connection.trust_anchors).map_err(|_| ())?;
        let transport = HttpsTransport::new(HttpsConfig {
            origin: origin.clone(),
            trust_anchors: TrustAnchors::from_pem(&anchors).map_err(|_| ())?,
            connect_timeout_seconds: 10,
            request_timeout_seconds: 30,
        })
        .map_err(|_| ())?;
        Ok::<_, ()>(GithubApi::new(origin, transport, ThreadSleep))
    };
    let Ok(mut api) = prepare() else {
        return fail(&mut stderr);
    };
    match command {
        Command::GithubCreate(options) => {
            let paste = if stdin.is_terminal() {
                let (sender, receiver) = std::sync::mpsc::sync_channel(1);
                std::thread::spawn(move || {
                    use std::io::BufRead;
                    let mut stdin = std::io::stdin().lock();
                    loop {
                        let mut line = zeroize::Zeroizing::new(Vec::new());
                        if (&mut stdin)
                            .take(8193)
                            .read_until(b'\n', &mut line)
                            .ok()
                            .is_none_or(|n| n == 0 || n > 8192)
                        {
                            break;
                        }
                        let Ok(line) = String::from_utf8(std::mem::take(&mut *line)) else {
                            break;
                        };
                        if sender.send(line).is_err() {
                            break;
                        }
                    }
                });
                Some(receiver)
            } else {
                None
            };
            CreateSession {
                org: &org,
                manifest: manifest.as_ref().expect("validated"),
                wait_seconds: options.wait_seconds,
                now: SystemClock.now(),
                output_available: true,
                paste,
            }
            .run(
                &mut api,
                || Loopback::bind(options.port),
                &mut stdout.lock(),
                &mut stderr,
            )
        }
        Command::GithubAdmin(options) => github_app::admin::AdminSession {
            action: options.action,
            org: &org,
            manifest: manifest.as_ref().expect("validated"),
            credentials: credentials.as_ref().expect("validated"),
            wait_seconds: options.wait_seconds,
        }
        .run(
            &mut api,
            &SystemClock,
            &mut github_app::admin::SystemWait::default(),
            &mut stdout.lock(),
            &mut stderr,
        ),
        Command::GithubStatus(_) => credentials.expect("validated").run(
            &org,
            SystemClock.now(),
            &mut api,
            &mut stdout.lock(),
            &mut stderr,
        ),
        _ => unreachable!("GitHub commands only"),
    }
}

fn main() -> ExitCode {
    let command = match command::parse(env::args_os().skip(1)) {
        Ok(command) => command,
        Err(_) => {
            eprintln!("Unsupported invocation. See mitomein-github-app --help.");
            return ExitCode::from(2);
        }
    };
    match command {
        Command::Help => {
            println!("{HELP}");
            ExitCode::SUCCESS
        }
        Command::Version => {
            println!("mitomein-github-app {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        _ => ExitCode::from(github_command(&command)),
    }
}
