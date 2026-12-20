use mitomein::{
    broker::{
        https::{HttpsConfig, HttpsTransport, SystemClock, ThreadSleep, TrustAnchors},
        transport::{Clock, SystemEntropy},
    },
    command::{self, Command},
    config::{RunConfig, request_body},
    runtime_store::RuntimeStore,
    session,
};
use std::{env, fs, path::Path, process::ExitCode};

const HELP: &str = "Mitomein — Human-to-Workload delegation

Usage: mitomein --help | --version
       mitomein login --config <path> --session <name>
       mitomein run --config <path> --request <path> [--session <name>] -- <program> [args...]
       mitomein logout --config <path> --session <name>
       mitomein github app create --org <org> --manifest <path> [--port <n>] [--wait-seconds <n>]
       mitomein github app install --app <slug>
       mitomein github app status --org <org> [--client-id <id>] < <PEM or create JSON>

GitHub create/status: [--trust-anchors <path>] [--github-api-origin <https origin> (testing only)]
Defaults: port 47823, wait 900 seconds, /etc/ssl/certs/ca-certificates.crt, https://api.github.com.
Create requires non-terminal stdout. Status requires non-terminal stdin.

Without --session, run pairs a memory-only session and attempts logout.
Named sessions use only $XDG_RUNTIME_DIR/mitomein and require explicit names.
Broker connection and timing settings must be explicit.";

fn transport(config: &RunConfig) -> Result<HttpsTransport, ()> {
    HttpsTransport::new(HttpsConfig {
        origin: config.broker_origin.clone(),
        trust_anchors: TrustAnchors::from_pem(&config.trust_anchors).map_err(|_| ())?,
        connect_timeout_seconds: config.connect_timeout_seconds,
        request_timeout_seconds: config.request_timeout_seconds,
    })
    .map_err(|_| ())
}
fn store() -> Result<RuntimeStore, ()> {
    let path = env::var_os("XDG_RUNTIME_DIR").ok_or(())?;
    RuntimeStore::open(Path::new(&path)).map_err(|_| ())
}
fn github_command(command: &Command) -> u8 {
    use mitomein::{
        broker::BrokerOrigin,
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
        _ => unreachable!("GitHub commands only"),
    };
    let Ok(org) = OrgLogin::parse(org) else {
        return fail(&mut stderr);
    };
    let manifest = if let Command::GithubCreate(options) = command {
        let read = || {
            let mut bytes = Vec::new();
            fs::File::open(&options.manifest)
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
    let credentials = if let Command::GithubStatus(options) = command {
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
            eprintln!("Unsupported invocation. See mitomein --help.");
            return ExitCode::from(2);
        }
    };
    let config_path = match &command {
        Command::Help => {
            println!("{HELP}");
            return ExitCode::SUCCESS;
        }
        Command::Version => {
            println!("mitomein {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Command::GithubCreate(_) | Command::GithubInstall { .. } | Command::GithubStatus(_) => {
            return ExitCode::from(github_command(&command));
        }
        Command::Run { config, .. }
        | Command::Login { config, .. }
        | Command::Logout { config, .. } => config,
    };
    // Generic diagnostics never include paths, TLS diagnostics, or input contents.
    // Request validation precedes trust-anchor validation, as in one-shot run.
    let prepare = || {
        let mut config =
            RunConfig::parse(&fs::read(config_path).map_err(|_| ())?).map_err(|_| ())?;
        let mut entropy = SystemEntropy;
        let submission = if let Command::Run { request, .. } = &command {
            Some(request_body(&fs::read(request).map_err(|_| ())?, &mut entropy).map_err(|_| ())?)
        } else {
            None
        };
        config.trust_anchors = fs::read(&config.trust_anchors_file).map_err(|_| ())?;
        TrustAnchors::from_pem(&config.trust_anchors).map_err(|_| ())?;
        Ok::<_, ()>((config, submission, entropy))
    };
    let Ok((config, submission, mut entropy)) = prepare() else {
        eprintln!("Invalid or unreadable configuration, request, or trust anchors.");
        return ExitCode::from(2);
    };
    let mut out = std::io::stderr().lock();
    // This branch must not even consult XDG_RUNTIME_DIR.
    if let Command::Run {
        session: None,
        program,
        args,
        ..
    } = command
    {
        let Ok(mut transport) = transport(&config) else {
            return ExitCode::from(2);
        };
        return session::run(
            &mut transport,
            &SystemClock,
            &mut entropy,
            &mut ThreadSleep,
            &config,
            submission.as_ref().expect("run request validated"),
            program,
            args,
            &mut out,
        );
    }
    let Ok(store) = store() else {
        eprintln!("Invalid or unavailable runtime store.");
        return ExitCode::from(2);
    };
    match command {
        Command::Login { session: name, .. } => {
            let Ok(mut transport) = transport(&config) else {
                return ExitCode::from(2);
            };
            session::login(
                &store,
                &name,
                &mut transport,
                &SystemClock,
                &mut entropy,
                &mut ThreadSleep,
                &config,
                &mut out,
            )
        }
        Command::Run {
            session: Some(name),
            program,
            args,
            ..
        } => {
            let loaded = match session::load_stored(&store, &name, &config, SystemClock.now()) {
                Ok(loaded) => loaded,
                Err(error) => {
                    eprintln!("{}", error.message(&name));
                    return ExitCode::from(error.exit_code());
                }
            };
            let Ok(mut transport) = transport(&config) else {
                return ExitCode::from(2);
            };
            session::run_stored(
                loaded,
                &store,
                &name,
                &mut transport,
                &SystemClock,
                &mut entropy,
                &mut ThreadSleep,
                &config,
                submission.as_ref().expect("run request validated"),
                program,
                args,
                &mut out,
            )
        }
        Command::Logout { session: name, .. } => session::logout(
            &store,
            &name,
            &config,
            || transport(&config),
            &SystemClock,
            &mut entropy,
            &mut out,
        ),
        _ => unreachable!("non-session commands handled above"),
    }
}
