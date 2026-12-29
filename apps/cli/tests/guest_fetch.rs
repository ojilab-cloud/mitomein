#![cfg(target_os = "linux")]
//! Only local refusals. Broker acceptance, scope, and tampering are checked
//! against the real verifier by scripts/check-guest-fetch-request.mjs.
use mitomein::{
    broker::BrokerOrigin,
    guest_fetch::{ChallengeTarget, FetchTarget, signed_challenge_request, signed_request},
    guest_key,
};
use std::{fs, os::unix::fs::PermissionsExt, path::PathBuf};

const NOW: u64 = 1_800_000_000;
const CHALLENGE: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let mut random = [0; 16];
        getrandom::fill(&mut random).unwrap();
        let path = std::env::temp_dir().join(format!(
            "mitomein-guest-fetch-{:032x}",
            u128::from_ne_bytes(random)
        ));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
fn target(origin: &BrokerOrigin) -> FetchTarget<'_> {
    FetchTarget {
        origin,
        human: "owner",
        host: "host",
        guest: "guest",
        workload: "workload",
        repository_id: 31,
        ttl_seconds: 20,
        challenge: CHALLENGE,
        challenge_expires_at: NOW + 60,
    }
}

fn challenge_target(origin: &BrokerOrigin) -> ChallengeTarget<'_> {
    ChallengeTarget {
        origin,
        permit: "permit",
        human: "owner",
        host: "host",
        guest: "guest",
    }
}

#[test]
fn malformed_challenge_targets_are_refused_before_signing() {
    let fixture = Fixture::new();
    guest_key::initialize(&fixture.0).unwrap();
    let origin = BrokerOrigin::parse("https://broker.example").unwrap();
    let base = || challenge_target(&origin);
    let long = "x".repeat(257);
    let sign = |target, now| signed_challenge_request(&fixture.0, &target, now);
    for target in [
        ChallengeTarget {
            permit: "",
            ..base()
        },
        ChallengeTarget {
            human: "a b",
            ..base()
        },
        ChallengeTarget {
            host: "ホスト",
            ..base()
        },
        ChallengeTarget {
            guest: &long,
            ..base()
        },
    ] {
        assert!(sign(target, NOW).is_err());
    }
    assert!(sign(base(), u64::MAX).is_err());
    let request = sign(base(), NOW).unwrap();
    let lifetime = format!(";created={NOW};expires={};", NOW + 60);
    assert!(
        request
            .headers
            .iter()
            .any(|(name, value)| name == "Signature-Input" && value.contains(&lifetime))
    );
}

#[test]
fn missing_key_is_never_created() {
    let fixture = Fixture::new();
    let origin = BrokerOrigin::parse("https://broker.example").unwrap();
    assert!(signed_request(&fixture.0, &target(&origin), NOW).is_err());
    assert!(signed_challenge_request(&fixture.0, &challenge_target(&origin), NOW).is_err());
    assert!(guest_key::show(&fixture.0).is_err());
}

#[test]
fn signature_never_outlives_the_limit_or_the_challenge_and_ids_are_fresh() {
    let fixture = Fixture::new();
    guest_key::initialize(&fixture.0).unwrap();
    let origin = BrokerOrigin::parse("https://broker.example").unwrap();
    let sign = |challenge_expires_at| {
        let request = signed_request(
            &fixture.0,
            &FetchTarget {
                challenge_expires_at,
                ..target(&origin)
            },
            NOW,
        )
        .unwrap();
        let input = request
            .headers
            .iter()
            .find(|(name, _)| name == "Signature-Input")
            .unwrap()
            .1
            .clone();
        let nonce = input.split("nonce=\"").nth(1).unwrap();
        let nonce = nonce.split('"').next().unwrap().to_owned();
        let body: serde_json::Value = serde_json::from_slice(&request.body.unwrap()).unwrap();
        let id = body["operation"]["context"]["request"]
            .as_str()
            .unwrap()
            .to_owned();
        (input, nonce, id)
    };
    let (short, nonce_a, id_a) = sign(NOW + 7);
    let (long, nonce_b, id_b) = sign(NOW + 3600);
    assert!(short.contains(&format!(";created={NOW};expires={};", NOW + 7)));
    assert!(long.contains(&format!(";created={NOW};expires={};", NOW + 60)));
    let distinct: std::collections::HashSet<_> =
        [CHALLENGE, &nonce_a, &nonce_b, &id_a, &id_b].into();
    assert_eq!(distinct.len(), 5);
}

#[test]
fn malformed_targets_are_refused_before_signing() {
    let fixture = Fixture::new();
    guest_key::initialize(&fixture.0).unwrap();
    let origin = BrokerOrigin::parse("https://broker.example").unwrap();
    let base = || target(&origin);
    let long = "x".repeat(257);
    let noncanonical = format!("{}B", &CHALLENGE[..42]);
    let refused = [
        FetchTarget {
            human: "",
            ..base()
        },
        FetchTarget {
            host: "a b",
            ..base()
        },
        FetchTarget {
            guest: "ゲスト",
            ..base()
        },
        FetchTarget {
            workload: &long,
            ..base()
        },
        FetchTarget {
            repository_id: 0,
            ..base()
        },
        FetchTarget {
            repository_id: 1 << 53,
            ..base()
        },
        FetchTarget {
            ttl_seconds: 0,
            ..base()
        },
        FetchTarget {
            ttl_seconds: 3601,
            ..base()
        },
        FetchTarget {
            challenge: "AAAA",
            ..base()
        },
        FetchTarget {
            challenge: &noncanonical,
            ..base()
        },
        FetchTarget {
            challenge_expires_at: NOW,
            ..base()
        },
    ];
    for (index, target) in refused.iter().enumerate() {
        assert!(
            signed_request(&fixture.0, target, NOW).is_err(),
            "case {index}"
        );
    }
    let limit = FetchTarget {
        workload: &long[..256],
        repository_id: (1 << 53) - 1,
        ttl_seconds: 3600,
        challenge_expires_at: NOW + 1,
        ..base()
    };
    assert!(signed_request(&fixture.0, &limit, NOW).is_ok());
}
