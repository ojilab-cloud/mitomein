use mitomein::{
    broker::{
        https::{HttpsConfig, HttpsTransport, SystemClock, ThreadSleep, TrustAnchors},
        transport::SystemEntropy,
    },
    command::{self, Command},
    config::{RunConfig, request_body},
    session,
};
use std::{env, fs, process::ExitCode};

const HELP: &str = "Mitomein — Human-to-Workload delegation

Usage: mitomein --help | --version
       mitomein run --config <path> --request <path> -- <program> [args...]

Each run pairs a memory-only session, requests credentials, runs the child,
and attempts logout. All connection and timing settings must be explicit.";

fn main() -> ExitCode {
    let command = match command::parse(env::args_os().skip(1)) {
        Ok(command) => command,
        Err(_) => {
            eprintln!("Unsupported invocation. See mitomein --help.");
            return ExitCode::from(2);
        }
    };
    let Command::Run {
        config,
        request,
        session: None,
        program,
        args,
    } = command
    else {
        match command {
            Command::Help => println!("{HELP}"),
            Command::Version => println!("mitomein {}", env!("CARGO_PKG_VERSION")),
            Command::Run { .. } | Command::Login { .. } | Command::Logout { .. } => {
                eprintln!("Named sessions are not supported yet.");
                return ExitCode::from(2);
            }
        }
        return ExitCode::SUCCESS;
    };
    // Errors are deliberately generic: file contents, paths, and TLS diagnostics
    // may contain secrets. No transport is used until every input is validated.
    let prepare = || {
        let mut config = RunConfig::parse(&fs::read(config).map_err(|_| ())?).map_err(|_| ())?;
        let mut entropy = SystemEntropy;
        let submission =
            request_body(&fs::read(request).map_err(|_| ())?, &mut entropy).map_err(|_| ())?;
        config.trust_anchors = fs::read(&config.trust_anchors_file).map_err(|_| ())?;
        let trust_anchors = TrustAnchors::from_pem(&config.trust_anchors).map_err(|_| ())?;
        let transport = HttpsTransport::new(HttpsConfig {
            origin: config.broker_origin.clone(),
            trust_anchors,
            connect_timeout_seconds: config.connect_timeout_seconds,
            request_timeout_seconds: config.request_timeout_seconds,
        })
        .map_err(|_| ())?;
        Ok::<_, ()>((config, submission, transport, entropy))
    };
    let Ok((config, submission, mut transport, mut entropy)) = prepare() else {
        eprintln!("Invalid or unreadable configuration, request, or trust anchors.");
        return ExitCode::from(2);
    };
    session::run(
        &mut transport,
        &SystemClock,
        &mut entropy,
        &mut ThreadSleep,
        &config,
        &submission,
        program,
        args,
        &mut std::io::stderr().lock(),
    )
}
