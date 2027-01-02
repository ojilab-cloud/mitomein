//! Secret-free summaries of local execution and provider revocation results.
use crate::assertion_flow::{AssertionOutcome, Stopped};
use crate::broker::assertion::NotDelivered;
use crate::exec::{Execution, ProcessResult, Revocation};
use crate::flow::{AcquisitionResult, FlowOutcome, ReportResult, WaitResult};

/// Only parsed categories, validated approval URLs and Provider times are displayed.
/// Commands, environment values and response bodies never enter this formatter.
pub fn summarize_flow(outcome: &FlowOutcome) -> String {
    let mut lines = Vec::new();
    if let Some(error) = outcome.error {
        lines.push(error.to_string());
    }
    if let Some(request) = &outcome.request {
        lines.push(format!(
            "申請結果: {:?} ({:?})。",
            request.decision, request.reason
        ));
        if request.decision == crate::broker::Decision::RequireApproval
            && let Some(url) = &outcome.approval_url
        {
            lines.push(format!("承認画面: {url}"));
        }
    }
    if let Some(wait) = &outcome.wait {
        lines.push(match wait {
            WaitResult::NotRequired => "承認待ちは不要です。".into(),
            WaitResult::Approved => "個別承認を確認しました。".into(),
            WaitResult::Stopped(state) => format!("承認待ちを終了しました: {state:?}。"),
            WaitResult::Failed(error) => format!("承認待ちに失敗しました: {error}。"),
            WaitResult::Limit { cancellation } => match cancellation {
                Ok(request) => format!(
                    "承認待ちの上限に達しました。取り消し後の状態: {:?}。",
                    request.state
                ),
                Err(error) => {
                    format!("承認待ちの上限に達しました。取り消しの確認に失敗しました: {error}。")
                }
            },
        });
    }
    if let Some(acquisition) = &outcome.acquisition {
        lines.push(match acquisition {
            AcquisitionResult::Delivered => "Credential を受領しました。".into(),
            AcquisitionResult::Failed(error) => {
                format!("Credential の取得に失敗しました: {error}。")
            }
            AcquisitionResult::Issuance(view) => {
                let mut text = format!(
                    "Credential は受領していません。発行状態: {:?}。",
                    view.state
                );
                if let Some(until) = view.possibly_valid_until {
                    text.push_str(&format!(
                        "発行済みのトークンは {until}（Unix 時刻・秒）まで有効な可能性があります。"
                    ));
                }
                text
            }
        });
    }
    if let Some(execution) = &outcome.execution {
        lines.push(summarize(execution));
    }
    if let Some(report) = &outcome.report {
        lines.push(match report {
            ReportResult::Accepted(_) => "Broker が失効結果の報告を受け付けました。".into(),
            ReportResult::Reconciled => {
                "Broker に記録された受領者の失効結果を確認しました。".into()
            }
            ReportResult::Failed(error) => {
                format!("Broker への失効結果の報告を確認できません: {error}。")
            }
        });
    }
    lines.join("\n")
}

/// Same rules as `summarize_flow`. Keeps the Provider's revocation apart from its report.
pub fn summarize_assertion(outcome: &AssertionOutcome) -> String {
    const NOT_ISSUED: &str = "Credential は発行されていません。";
    let mut lines = Vec::new();
    if let Some(stopped) = &outcome.stopped {
        lines.push(match stopped {
            Stopped::Session(error) => format!("Session を確認できません: {error}。"),
            Stopped::InstallationBinding(error) => format!(
                "現在の GitHub 連携を確認できないため、申請していません: {error}。"
            ),
            Stopped::Application(error) => format!(
                "申請の結果を確認できません: {error}。申請が受付期限まで承認画面に残る可能性があります。"
            ),
            Stopped::Rejected => "申請は承認されませんでした。".into(),
            Stopped::Refused => "申請は許可されませんでした。".into(),
            Stopped::Ended => "申請は終了しています。続けるには新しい申請が必要です。".into(),
            Stopped::Conflict => "申請は既存の申請と矛盾するため拒否されました。".into(),
            Stopped::WaitLimit => "承認待ちの上限に達しました。申請は取り消せず、受付期限まで承認画面に残ります。この後に承認しても、この実行では使いません。".into(),
        });
        lines.push(NOT_ISSUED.into());
    }
    if let Some(reason) = &outcome.not_delivered {
        lines.push(match reason {
            NotDelivered::NotSent(error) => {
                format!("証明を提示できませんでした: {error}。{NOT_ISSUED}")
            }
            NotDelivered::Refused(status) => {
                format!("証明の提示は拒否されました（HTTP {status}）。{NOT_ISSUED}")
            }
            NotDelivered::Failed => format!("GitHub での発行に失敗しました。{NOT_ISSUED}"),
            NotDelivered::Revoked { issuance_id } => format!(
                "Credential は引き渡されず、Broker が失効を確認しました。発行 ID: {}。",
                issuance_id.as_str()
            ),
            NotDelivered::PossiblyIssued { issuance_id } => format!(
                "Credential は受領していませんが、発行済みで有効な可能性があります。{}自動では再提示しません。",
                issuance_id
                    .as_ref()
                    .map(|id| format!("発行 ID: {}。", id.as_str()))
                    .unwrap_or_default()
            ),
        });
    }
    if let Some(execution) = &outcome.execution {
        if let Some(until) = execution.credential_expires_at {
            lines.push(format!(
                "Credential を受領しました。GitHub が定めた期限: {until}（Unix 時刻・秒）。"
            ));
        }
        lines.push(summarize(execution));
    }
    if let Some(report) = &outcome.report {
        lines.push(match report {
            Ok(()) => "失効結果の報告: 確認済み。".into(),
            Err(error) => format!("失効結果の報告: 未確認（{error}）。"),
        });
    }
    lines.join("\n")
}

/// Uses only structured results: no command, arguments, environment, or token.
/// This does not capture or sanitize the child's inherited stdout/stderr.
pub fn summarize(execution: &Execution) -> String {
    let process = match &execution.process {
        ProcessResult::Exited(status) => format!("プロセスの終了結果: {status}。"),
        ProcessResult::SpawnFailed(kind) => format!("プロセスの起動に失敗しました: {kind}。"),
        ProcessResult::WaitFailed(kind) => format!("プロセスの終了確認に失敗しました: {kind}。"),
        ProcessResult::UnusableExpiry => {
            "有効な期限を確認できない Credential のため、プロセスを起動していません。".into()
        }
    };
    let revocation = match execution.revocation {
        Revocation::Confirmed => "GitHub トークンの失効を確認しました。",
        Revocation::Failed => "GitHub トークンの失効要求に失敗しました。失効は確認できていません。",
        Revocation::Unknown => "GitHub トークンの失効結果は不明です。失効は確認できていません。",
    };
    let mut summary = format!("{process}\n{revocation}\n");
    if execution.revocation != Revocation::Confirmed {
        summary.push_str(&match execution.credential_expires_at {
            Some(until) => format!(
                "発行済みの GitHub トークンは {until}（Unix 時刻・秒）まで有効な可能性があります。\n"
            ),
            None => "発行済みの GitHub トークンは有効な可能性があります。期限は確認できていません。\n".into(),
        });
    }
    summary.push_str("失効の対象は発行済みの GitHub トークンだけです。GitHub 上で追加された鍵やアクセス権は含みません。これらの確認と取り消しは GitHub 上で行ってください。");
    summary
}
