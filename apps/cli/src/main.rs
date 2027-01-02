mod git;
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
       mitomein guest-key init|show|registration-pop --store-dir <absolute-private-directory>
       mitomein login --config <path> --session <name> [--session-ttl <1h..24h>]
       mitomein run --config <path> --request <path> [--session <name>] -- <program> [args...]
       mitomein run --assertion --config <path> --request <path> --session <name> -- <program> [args...]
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
Broker connection and timing settings must be explicit.
run --assertion obtains the GitHub token by presenting Delegation Assertions and never falls back to plain run.
It requires a named session, providerRevocation \"recipient\", and one repository with contents:read and metadata:read.
There grantDurationSeconds only limits how long the application is accepted, not the GitHub token lifetime.
Its environment is not sent. An application left at the wait limit stays in Console until that deadline.
Guest keys are Linux user identities, separate from CLI login. No network or registration occurs.
The explicit store directory must already exist, be owned by the effective UID, and have mode 0700.
init/show print only UID, public JWK, and thumbprint. init never replaces a key; show never generates one.
registration-pop reads a bounded registration challenge JSON from stdin and prints its signed packet.
It uses only the existing guest key, never registers it, and does not prove the VM/UID mapping.
Personally confirm the guest UID, full key thumbprint, and VM/registered-host mapping separately.
Same-UID processes and root are not isolated from the guest key.";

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
        Some("guest-key") => return guest_key_command(),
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
        | Command::RunAssertion { config, .. }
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
        let submission = if let Command::Run { request, .. }
        | Command::RunAssertion { request, .. } = &command
        {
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
    let assertion = matches!(command, Command::RunAssertion { .. });
    if let Command::Run {
        session: Some(name),
        program,
        args,
        ..
    }
    | Command::RunAssertion {
        session: name,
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
            assertion,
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

fn guest_key_command() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(2).collect();
    let result = match args.as_slice() {
        [action, option, path] if option == "--store-dir" => match action.to_str() {
            Some("init") => mitomein::guest_key::initialize(Path::new(path)),
            Some("show") => mitomein::guest_key::show(Path::new(path)),
            Some("registration-pop") => {
                use std::io::Read;
                let mut input = Vec::new();
                if std::io::stdin()
                    .lock()
                    .take(4097)
                    .read_to_end(&mut input)
                    .is_err()
                {
                    Err(mitomein::guest_key::Error)
                } else {
                    mitomein::guest_key::registration_pop(
                        Path::new(path),
                        &input,
                        SystemClock.now(),
                    )
                }
            }
            _ => {
                eprintln!("Unsupported invocation. See mitomein --help.");
                return ExitCode::from(2);
            }
        },
        _ => {
            eprintln!("Unsupported invocation. See mitomein --help.");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(public) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&public).expect("public JSON")
            );
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{error}");
            ExitCode::from(2)
        }
    }
}

fn named(
    config: &RunConfig,
    name: &command::SessionName,
    submission: &mitomein::broker::Submission,
    child: std::process::Command,
    assertion: bool,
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
    let run = if assertion {
        session::run_stored_assertion
    } else {
        session::run_stored_command
    };
    run(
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
