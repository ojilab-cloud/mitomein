use std::{env, process::ExitCode};

const HELP: &str = "Mitomein — Human-to-Workload delegation

Usage: mitomein --help | --version

This build does not issue credentials or start workloads.";

fn main() -> ExitCode {
    let mut args = env::args_os().skip(1);
    let first = args.next();
    match (first.as_deref().and_then(|arg| arg.to_str()), args.next()) {
        (Some("--version" | "-V"), None) => println!("mitomein {}", env!("CARGO_PKG_VERSION")),
        (Some("--help" | "-h"), None) => println!("{HELP}"),
        _ => {
            eprintln!("Unsupported invocation. See mitomein --help.");
            return ExitCode::from(2);
        }
    }
    ExitCode::SUCCESS
}
