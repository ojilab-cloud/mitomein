use mitomein::{
    command::{self, Command},
    delegation::{Action, Target},
};
use std::{ffi::OsString, process::Command as Process};

const ID: &str = "-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const DOUBLE_HYPHEN_ID: &str = "--AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

fn parse(args: &[&str]) -> Result<Command, command::UsageError> {
    command::parse(args.iter().map(OsString::from))
}

fn invocation(args: &[&str]) -> Vec<String> {
    args.iter()
        .chain(["--config", ".", "--session", "dev"].iter())
        .map(|arg| (*arg).to_owned())
        .collect()
}

#[test]
fn hyphenated_ids_are_positional_ids_not_flags() {
    for id in [ID, DOUBLE_HYPHEN_ID] {
        for (noun, target, remove) in [
            ("policy", Target::Policy, "revoke"),
            ("permission-set", Target::Set, "delete"),
        ] {
            for (args, expected) in [
                (
                    vec![noun, "show", id],
                    Action::Show {
                        target,
                        id: id.into(),
                    },
                ),
                (
                    vec![noun, remove, id],
                    Action::Remove {
                        target,
                        id: id.into(),
                    },
                ),
                (
                    vec![noun, "clone", id, "copy"],
                    Action::Clone {
                        target,
                        source: id.into(),
                        name: "copy".into(),
                    },
                ),
            ] {
                let args = invocation(&args);
                let command = command::parse(args.into_iter().map(OsString::from)).unwrap();
                assert!(
                    matches!(command, Command::Delegation { action, .. } if action == expected)
                );
            }
        }
    }
}

#[test]
fn hyphenated_ids_are_policy_option_values() {
    for id in [ID, DOUBLE_HYPHEN_ID] {
        let command = parse(&[
            "policy",
            "create",
            "new",
            "--permission-set",
            id,
            "--cli-session",
            id,
            "--rule",
            "Permit",
            "--config",
            "unused-config",
            "--session",
            "dev",
        ])
        .unwrap();
        let Command::Delegation {
            action: Action::Create { change },
            ..
        } = command
        else {
            panic!("expected a create proposal")
        };
        assert_eq!(change["permissionSetId"], id);
        assert_eq!(change["condition"]["sessionId"], id);
    }
}

#[test]
fn invalid_flags_missing_values_and_extra_ids_remain_usage_errors() {
    for args in [
        vec!["policy", "show", "--unknown"],
        vec!["policy", "show"],
        vec!["policy", "show", "-short"],
        vec!["policy", "show", ID, ID],
        vec!["policy", "list", ID],
        vec!["policy", "clone", ID, "--unknown"],
        vec!["permission-set", "delete", "--unknown"],
        vec!["permission-set", "create", ID],
        vec![
            "policy",
            "create",
            "new",
            "--permission-set",
            ID,
            "--rule",
            "Permit",
            "--cli",
            "--description",
            ID,
        ],
        vec!["policy", "create", "new", "--permission-set"],
        vec![
            "policy",
            "create",
            "new",
            "--permission-set",
            "--rule",
            "Permit",
            "--cli",
        ],
        vec![
            "policy",
            "create",
            "new",
            "--permission-set",
            "--unknown",
            "--rule",
            "Permit",
            "--cli",
        ],
        vec![
            "policy",
            "create",
            "new",
            "--permission-set",
            ID,
            "--rule",
            "Permit",
            "--cli-session",
        ],
        vec![
            "policy",
            "create",
            "new",
            "--permission-set",
            ID,
            "--rule",
            "Permit",
            "--cli-session",
            "--cli",
        ],
        vec![
            "policy",
            "create",
            "new",
            "--permission-set",
            ID,
            "--rule",
            "Permit",
            "--cli-session",
            "--unknown",
        ],
        vec![
            "policy",
            "create",
            "new",
            "--permission-set",
            ID,
            "--rule",
            "Permit",
            "--cli",
            "--unknown",
            ID,
        ],
    ] {
        let mut full = vec!["--config", "unused-config", "--session", "dev"];
        full.splice(0..0, args.iter().copied());
        assert!(parse(&full).is_err(), "{full:?}");
        let result = Process::new(env!("CARGO_BIN_EXE_mitomein"))
            .args(&full)
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(2));
        assert_eq!(
            result.stderr,
            b"Unsupported invocation. See mitomein --help.\n"
        );
        assert!(result.stdout.is_empty());
    }
}

#[test]
fn real_cli_accepts_ids_before_configuration_validation() {
    for id in [ID, DOUBLE_HYPHEN_ID] {
        for args in [
            vec!["policy", "show", id],
            vec!["policy", "revoke", id],
            vec!["policy", "clone", id, "copy"],
            vec!["permission-set", "show", id],
            vec!["permission-set", "delete", id],
            vec!["permission-set", "clone", id, "copy"],
            vec![
                "policy",
                "create",
                "new",
                "--permission-set",
                id,
                "--rule",
                "Permit",
                "--cli",
            ],
            vec![
                "policy",
                "create",
                "new",
                "--permission-set",
                id,
                "--rule",
                "Permit",
                "--cli-session",
                id,
            ],
        ] {
            // A directory cannot be read as a configuration file.
            let full = invocation(&args);
            let result = Process::new(env!("CARGO_BIN_EXE_mitomein"))
                .args(&full)
                .output()
                .unwrap();
            assert_eq!(result.status.code(), Some(2));
            assert_eq!(
                result.stderr, b"Invalid or unreadable configuration, request, or trust anchors.\n",
                "{args:?}"
            );
            assert!(result.stdout.is_empty());
        }
    }
}
