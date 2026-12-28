mod standard;
use mitomein::{
    broker::{
        https::{HttpsConfig, HttpsTransport, SystemClock, ThreadSleep, TrustAnchors},
        transport::{Clock, SystemEntropy},
    },
    command::{self, Command},
    config::{ProviderRevocation, RunConfig, request_body},
    exec::{Credential, Revocation},
    flow::ProviderRevoker,
    github::GithubRevoker,
    runtime_store::RuntimeStore,
    session,
};
use std::{env, fs, path::Path, process::ExitCode};

const HELP: &str = "Mitomein — Human-to-Workload delegation

Usage: mitomein --help | --version
       mitomein shell  (print opt-in git/gh functions; set MITOMEIN_CONFIG first)
       mitomein login --config <path> --session <name> [--session-ttl <1h..24h>]
       mitomein run --config <path> --request <path> [--session <name>] -- <program> [args...]
       mitomein logout --config <path> --session <name>
       mitomein permission-set list|show <id>|delete <id>|clone <id> <new-name> --config <path> --session <name>
       mitomein permission-set create <name> --permission <resource=operation>... [--description <text>] --config <path> --session <name>
       mitomein policy list|show <id>|revoke <id>|clone <id> <new-name> --config <path> --session <name>
       mitomein policy create <name> --permission-set <id> (--cli | --cli-session <id|self>) --rule <Permit|ApprovalRequest> [--expires-at <unix-seconds>] [--max-grant-duration <1..3600>] [--description <text>] --config <path> --session <name>
       mitomein permissions list --config <path> --session <name>

Resource and operation use provider-specific strings, such as github:repository:42=github:contents:read.
Policy and Permission Set writes only propose changes; explicitly accept them in Console within 15 minutes.
No update or replacement exists. Clone creates a new immutable object. Policies default to no expiry and a 600-second maximum Grant.
--cli matches this owner's CLI sessions; --cli-session self binds to this exact workload session, not its local name.

Without --session, run pairs a memory-only session and attempts logout.
Named sessions use only $XDG_RUNTIME_DIR/mitomein and require explicit names.
login --session-ttl accepts integer hours (1h..24h) once, as a Console initial selection only.
The owner can change it and must approve; deployment limits still apply. Omission keeps the existing default.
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
enum Revoker {
    NotRequested(session::NotRequested),
    Recipient(GithubRevoker<HttpsTransport>),
}
impl ProviderRevoker for Revoker {
    fn revoke(&mut self, credential: &Credential) -> Revocation {
        match self {
            Self::NotRequested(revoker) => revoker.revoke(credential),
            Self::Recipient(revoker) => revoker.revoke(credential),
        }
    }
}
fn revoker(config: &RunConfig) -> Result<Revoker, ()> {
    match config.provider_revocation {
        ProviderRevocation::NotRequested => Ok(Revoker::NotRequested(session::NotRequested)),
        ProviderRevocation::Recipient => GithubRevoker::production(config)
            .map(Revoker::Recipient)
            .map_err(|_| ()),
    }
}
fn store() -> Result<RuntimeStore, ()> {
    let path = env::var_os("XDG_RUNTIME_DIR").ok_or(())?;
    RuntimeStore::open(Path::new(&path)).map_err(|_| ())
}
fn main() -> ExitCode {
    match env::args_os().nth(1).as_deref().and_then(|s| s.to_str()) {
        Some("shell") if env::args_os().count() == 2 => {
            println!("{}", standard::SHELL);
            return ExitCode::SUCCESS;
        }
        Some("github") => {
            return standard::run().unwrap_or_else(|| {
                eprintln!("Unsupported operation, target, or Mitomein configuration.");
                ExitCode::from(2)
            });
        }
        _ => {}
    }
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
        Command::Run { config, .. }
        | Command::Login { config, .. }
        | Command::Logout { config, .. }
        | Command::Delegation { config, .. } => config,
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
        let Ok(mut revoker) = revoker(&config) else {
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
            &mut revoker,
        );
    }
    if let Command::Run {
        session: Some(name),
        program,
        args,
        ..
    } = command
    {
        let mut child = std::process::Command::new(program);
        child.args(args);
        return named(
            &config,
            &name,
            submission.as_ref().expect("run request validated"),
            child,
        );
    }
    let Ok(store) = store() else {
        eprintln!("Invalid or unavailable runtime store.");
        return ExitCode::from(2);
    };
    match command {
        Command::Delegation {
            session: name,
            action,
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
            match session::delegation_stored(
                loaded,
                &store,
                &name,
                &mut transport,
                &SystemClock,
                &mut entropy,
                &config,
                &action,
                &mut out,
            ) {
                Ok(value) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&value).expect("JSON value")
                    );
                    if value.get("pending").and_then(serde_json::Value::as_bool) == Some(true) {
                        eprintln!(
                            "Awaiting Human in Console. Explicitly accept the proposal within 15 minutes; no Permission Set or policy was changed."
                        );
                    }
                    ExitCode::SUCCESS
                }
                Err(code) => ExitCode::from(code),
            }
        }
        Command::Login {
            session: name,
            session_ttl,
            ..
        } => {
            let Ok(mut transport) = transport(&config) else {
                return ExitCode::from(2);
            };
            session::login(
                &store,
                &name,
                session_ttl,
                &mut transport,
                &SystemClock,
                &mut entropy,
                &mut ThreadSleep,
                &config,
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

fn named(
    config: &RunConfig,
    name: &command::SessionName,
    submission: &mitomein::broker::Submission,
    child: std::process::Command,
) -> ExitCode {
    let Ok(store) = store() else {
        eprintln!("Invalid or unavailable runtime store.");
        return ExitCode::from(2);
    };
    let loaded = match session::load_stored(&store, name, config, SystemClock.now()) {
        Ok(loaded) => loaded,
        Err(error) => {
            eprintln!("{}", error.message(name));
            return ExitCode::from(error.exit_code());
        }
    };
    let (Ok(mut transport), Ok(mut revoker)) = (transport(config), revoker(config)) else {
        return ExitCode::from(2);
    };
    session::run_stored_command(
        loaded,
        &store,
        name,
        &mut transport,
        &SystemClock,
        &mut SystemEntropy,
        &mut ThreadSleep,
        config,
        submission,
        child,
        &mut std::io::stderr().lock(),
        &mut revoker,
    )
}
