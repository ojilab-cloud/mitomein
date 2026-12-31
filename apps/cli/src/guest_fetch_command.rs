//! `mitomein guest-fetch`: one read by a registered Hyper-V guest. It reads neither
//! the CLI login configuration nor any CLI Session.
use crate::{
    broker::{
        BrokerOrigin,
        https::{HttpsConfig, HttpsTransport, TrustAnchors},
    },
    config::{number, text},
    exec::{ProcessResult, Revocation},
    git::component,
    github::GithubRevoker,
    guest_credentials::{Acquisition, GuestCredentials, GuestTarget, Report},
    guest_fetch::{MAX_TTL_SECONDS, SAFE_INTEGER},
    guest_key,
    report::summarize,
    repository_fetch::{CommitCheck, FetchError, FetchTarget, fetch},
};
use std::{ffi::OsString, fs, io::Write, path::PathBuf, process::ExitCode, time::Duration};

/// The trust anchors of the Ubuntu guest. Deliberately not configurable: neither a
/// setting nor SSL_CERT_FILE may choose who can receive the signed requests.
const TRUST_ANCHORS: &str = "/etc/ssl/certs/ca-certificates.crt";

#[derive(Debug)]
pub struct Invalid;

#[derive(Debug)]
struct Arguments {
    config: PathBuf,
    store_dir: PathBuf,
    permit: String,
    repository_id: u64,
    owner: String,
    repository: String,
    branch: String,
    commit: String,
    ttl_seconds: u64,
    directory: PathBuf,
}
impl Arguments {
    /// Every option exactly once, in any order. Values are never echoed.
    fn parse(mut args: impl Iterator<Item = OsString>) -> Result<Self, Invalid> {
        const OPTIONS: [&str; 9] = [
            "--config",
            "--store-dir",
            "--permit",
            "--repository-id",
            "--repository",
            "--branch",
            "--commit",
            "--ttl",
            "--directory",
        ];
        let mut values: [Option<OsString>; 9] = Default::default();
        while let Some(option) = args.next() {
            let index = OPTIONS.iter().position(|name| option == *name);
            let slot = &mut values[index.ok_or(Invalid)?];
            let value = args.next().filter(|value| !value.is_empty());
            if slot.replace(value.ok_or(Invalid)?).is_some() {
                return Err(Invalid);
            }
        }
        let [
            Some(config),
            Some(store_dir),
            Some(permit),
            Some(repository_id),
            Some(repository),
            Some(branch),
            Some(commit),
            Some(ttl),
            Some(directory),
        ] = values
        else {
            return Err(Invalid);
        };
        let string = |value: OsString| value.into_string().map_err(|_| Invalid);
        let integer = |value: OsString, max: u64| {
            value
                .to_str()
                .filter(|value| value.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|value| value.parse().ok())
                .filter(|value| (1..=max).contains(value))
                .ok_or(Invalid)
        };
        let repository = string(repository)?;
        let (owner, repository) = repository.split_once('/').ok_or(Invalid)?;
        let permit = string(permit)?;
        if !component(owner) || !component(repository) || !guest_key::is_identifier(&permit) {
            return Err(Invalid);
        }
        Ok(Self {
            config: config.into(),
            store_dir: store_dir.into(),
            permit,
            repository_id: integer(repository_id, SAFE_INTEGER)?,
            owner: owner.into(),
            repository: repository.into(),
            branch: string(branch)?,
            commit: string(commit)?,
            ttl_seconds: integer(ttl, MAX_TTL_SECONDS)?,
            directory: directory.into(),
        })
    }
}

/// The registration of this guest and explicit deadlines. No key, trust anchor,
/// proxy, or credential has a place here.
#[derive(Debug)]
pub struct GuestConfig {
    pub origin: BrokerOrigin,
    pub human: String,
    pub host: String,
    pub guest: String,
    pub workload: String,
    pub connect_timeout_seconds: u64,
    pub request_timeout_seconds: u64,
    pub transfer_timeout_seconds: u64,
}
impl GuestConfig {
    pub fn parse(json: &[u8]) -> Result<Self, Invalid> {
        let value: serde_json::Value = serde_json::from_slice(json).map_err(|_| Invalid)?;
        let object = value.as_object().filter(|o| o.len() == 8).ok_or(Invalid)?;
        let identifier = |key| {
            text(object, key)
                .ok()
                .filter(|value| guest_key::is_identifier(value))
                .map(str::to_owned)
                .ok_or(Invalid)
        };
        let seconds = |key| number(object, key, 1).map_err(|_| Invalid);
        Ok(Self {
            origin: BrokerOrigin::parse(text(object, "brokerOrigin").map_err(|_| Invalid)?)
                .map_err(|_| Invalid)?,
            human: identifier("humanId")?,
            host: identifier("host")?,
            guest: identifier("guest")?,
            workload: identifier("workload")?,
            connect_timeout_seconds: seconds("connectTimeoutSeconds")?,
            request_timeout_seconds: seconds("requestTimeoutSeconds")?,
            transfer_timeout_seconds: seconds("transferTimeoutSeconds")?,
        })
    }
    fn trust() -> Result<TrustAnchors, Invalid> {
        TrustAnchors::from_pem(&fs::read(TRUST_ANCHORS).map_err(|_| Invalid)?).map_err(|_| Invalid)
    }
    fn broker(&self) -> Result<HttpsTransport, Invalid> {
        HttpsTransport::new(HttpsConfig {
            origin: self.origin.clone(),
            trust_anchors: Self::trust()?,
            connect_timeout_seconds: self.connect_timeout_seconds,
            request_timeout_seconds: self.request_timeout_seconds,
        })
        .map_err(|_| Invalid)
    }
    fn revoker(&self) -> Result<GithubRevoker<HttpsTransport>, Invalid> {
        GithubRevoker::with_trust(
            Self::trust()?,
            self.connect_timeout_seconds,
            self.request_timeout_seconds,
        )
        .map_err(|_| Invalid)
    }
}

/// `args` excludes the program and subcommand. 0: the expected commit was fetched,
/// GitHub confirmed the revocation, and the Broker accepted the report. 1: something
/// after receipt is unconfirmed. 2: nothing was requested. 3: no credential received.
pub fn run(args: impl Iterator<Item = OsString>, out: &mut impl Write) -> ExitCode {
    let Ok(arguments) = Arguments::parse(args) else {
        let _ = writeln!(out, "Unsupported invocation. See mitomein --help.");
        return ExitCode::from(2);
    };
    let prepare = || {
        let config = GuestConfig::parse(&fs::read(&arguments.config).map_err(|_| Invalid)?)?;
        // Both destinations are ready before anything can be issued.
        let (broker, revoker) = (config.broker()?, config.revoker()?);
        Ok::<_, Invalid>((config, broker, revoker))
    };
    let Ok((config, broker, revoker)) = prepare() else {
        let _ = writeln!(
            out,
            "Invalid or unreadable guest configuration or system trust anchors."
        );
        return ExitCode::from(2);
    };
    if let Err(error) = guest_key::show(&arguments.store_dir) {
        let _ = writeln!(out, "{error}");
        return ExitCode::from(2);
    }
    let mut credentials = GuestCredentials::new(
        GuestTarget {
            store_dir: &arguments.store_dir,
            origin: &config.origin,
            permit: &arguments.permit,
            human: &config.human,
            host: &config.host,
            guest: &config.guest,
            workload: &config.workload,
            repository_id: arguments.repository_id,
            ttl_seconds: arguments.ttl_seconds,
        },
        broker,
        revoker,
    );
    let result = fetch(
        &FetchTarget {
            owner: &arguments.owner,
            repository: &arguments.repository,
            branch: &arguments.branch,
            expected_commit: &arguments.commit,
            directory: &arguments.directory,
            transfer_limit: Duration::from_secs(config.transfer_timeout_seconds),
        },
        &mut credentials,
    );
    let outcome = match result {
        Ok(outcome) => outcome,
        Err(error) => {
            let (message, code) = match error {
                FetchError::InvalidTarget => {
                    ("取得対象の指定が不正です。何も要求していません。", 2)
                }
                FetchError::Preparation => {
                    ("作業先を準備できません。Credential は要求していません。", 2)
                }
                FetchError::NotAcquired => (not_acquired(credentials.acquisition()), 3),
            };
            let _ = writeln!(out, "{message}");
            return ExitCode::from(code);
        }
    };
    let _ = writeln!(out, "{}", summarize(&outcome.execution));
    if !outcome.credential_pipe_drained {
        let _ = writeln!(out, "git は Credential を読み取っていません。");
    }
    let _ = writeln!(
        out,
        "{}",
        match outcome.commit {
            CommitCheck::Matched => "取得したコミットは指定と一致しました。",
            CommitCheck::Mismatched => "取得したコミットは指定と一致しません。",
            CommitCheck::NotFetched => "コミットの取得を確認できません。",
        }
    );
    let _ = writeln!(
        out,
        "{}",
        match credentials.report() {
            Report::Accepted => "Broker が、このゲストの申告として失効結果の報告を受け付けました。",
            Report::Unconfirmed =>
                "Broker への失効結果の報告を確認できません。再送はしていません。",
            Report::NotAttempted => "発行 ID を確認できないため、失効結果を報告していません。",
        }
    );
    let complete = matches!(&outcome.execution.process, ProcessResult::Exited(s) if s.success())
        && outcome.execution.revocation == Revocation::Confirmed
        && outcome.commit == CommitCheck::Matched
        && credentials.report() == Report::Accepted;
    ExitCode::from(if complete { 0 } else { 1 })
}

fn not_acquired(acquisition: Acquisition) -> &'static str {
    match acquisition {
        Acquisition::NoChallenge => {
            "Broker から challenge を取得できません。この実行では Credential を要求していません。"
        }
        Acquisition::NoHostEvidence => {
            "Hyper-V ホストの証言を取得できません。この実行では Credential を要求していません。"
        }
        Acquisition::NotSent => "この実行では Credential の要求を送信していません。",
        Acquisition::NotRequested => {
            "Broker は、受け取った要求の処理では Credential の発行を申請していないと回答しました。同じ challenge や許可を使う別の要求で発行された可能性は否定できません。再送はしていません。"
        }
        Acquisition::ConfirmationRequired => {
            "Broker は本人確認を求め、この要求では Credential の発行を申請していません。本人が Console で本人確認を終えた後に、もう一度実行してください。自動では再送しません。"
        }
        Acquisition::Unknown | Acquisition::Received => {
            "Credential の発行結果は不明です。受領していないトークンが最長 1 時間有効な可能性があります。再送も失効もしていません。"
        }
    }
}
