//! Read-only reconciliation of desired registration and separately approved installation.
use super::{Manifest, OrgLogin, output, status::StatusCredentials};
use crate::{
    command::AdminAction,
    github_api::{ApiError, ApprovedInstallation, Definition, GithubApi},
};
use mitomein::broker::transport::{Clock, Sleep, Transport};
use serde_json::{Map, Value, json};
use std::{collections::BTreeSet, io::Write, time::Instant};

pub fn difference(desired: &Manifest, actual: &Value, events: &[String]) -> Value {
    let actual = actual.as_object().expect("validated permissions");
    let desired_permissions = desired.default_permissions();
    let keys: BTreeSet<_> = desired_permissions.keys().chain(actual.keys()).collect();
    let mut permissions = Map::new();
    for key in keys {
        if desired_permissions.get(key) != actual.get(key) {
            permissions.insert(
                key.clone(),
                json!({"desired": desired_permissions.get(key), "actual": actual.get(key)}),
            );
        }
    }
    let desired_events = desired.default_events();
    let desired_events: BTreeSet<_> = desired_events.iter().collect();
    let actual_events: BTreeSet<_> = events.iter().collect();
    json!({"permissions": permissions, "events": {
        "add": desired_events.difference(&actual_events).collect::<Vec<_>>(),
        "remove": actual_events.difference(&desired_events).collect::<Vec<_>>()
    }})
}
fn matches(diff: &Value) -> bool {
    diff["permissions"].as_object().expect("diff").is_empty()
        && diff["events"]["add"].as_array().expect("diff").is_empty()
        && diff["events"]["remove"]
            .as_array()
            .expect("diff")
            .is_empty()
}
fn removes(diff: &Value) -> bool {
    diff["permissions"]
        .as_object()
        .expect("diff")
        .values()
        .any(|v| {
            let rank = |v: &Value| match v.as_str() {
                Some("admin") => 3,
                Some("write") => 2,
                Some("read") => 1,
                _ => 0,
            };
            rank(&v["desired"]) < rank(&v["actual"])
        })
        || !diff["events"]["remove"]
            .as_array()
            .expect("diff")
            .is_empty()
}
pub fn settings_url(definition: &Definition) -> String {
    if definition.owner_is_org {
        format!(
            "https://github.com/organizations/{}/settings/apps/{}/permissions",
            definition.app.owner_login, definition.app.slug
        )
    } else {
        format!(
            "https://github.com/settings/apps/{}/permissions",
            definition.app.slug
        )
    }
}
/// A monotonic timer, independent of the wall clock used to sign each API query.
pub trait Wait {
    fn elapsed(&self) -> u64;
    fn sleep(&mut self, seconds: u64);
}
pub struct SystemWait(Instant);
impl Default for SystemWait {
    fn default() -> Self {
        Self(Instant::now())
    }
}
impl Wait for SystemWait {
    fn elapsed(&self) -> u64 {
        self.0.elapsed().as_secs()
    }
    fn sleep(&mut self, seconds: u64) {
        std::thread::sleep(std::time::Duration::from_secs(seconds));
    }
}
struct Snapshot {
    definition: Definition,
    installation: Option<ApprovedInstallation>,
    registration_diff: Value,
    installation_diff: Option<Value>,
}
impl Snapshot {
    fn value(&self, org: &OrgLogin) -> Value {
        json!({"version": 1, "organization": org.as_str(),
            "compared": ["default_permissions", "default_events"],
            "notCompared": ["name", "url", "description", "callback_urls", "setup_url", "public", "request_oauth_on_install", "setup_on_update", "hook_attributes"],
            "registration": {"matches": matches(&self.registration_diff), "diff": self.registration_diff},
            "installation": self.installation.as_ref().map(|i| json!({
                "id": i.installation.id, "pending": !matches(self.installation_diff.as_ref().expect("diff")),
                "diff": self.installation_diff, "htmlUrl": i.html_url
            }))
        })
    }
}
pub struct AdminSession<'a> {
    pub action: AdminAction,
    pub org: &'a OrgLogin,
    pub manifest: &'a Manifest,
    pub credentials: &'a StatusCredentials,
    pub wait_seconds: u64,
}
impl AdminSession<'_> {
    fn snapshot<T: Transport, S: Sleep>(
        &self,
        api: &mut GithubApi<T, S>,
        clock: &impl Clock,
    ) -> Result<Snapshot, ApiError> {
        let definition = api.get_definition(&self.credentials.jwt(clock.now())?)?;
        if !self.credentials.matches_client(&definition.app) {
            return Err(ApiError::InvalidResponse);
        }
        let list = api.list_installations(&self.credentials.jwt(clock.now())?)?;
        let candidates: Vec<_> = list
            .iter()
            .filter(|i| i.matches_org(self.org.as_str()))
            .collect();
        if candidates.len() > 1 {
            return Err(ApiError::InvalidResponse);
        }
        let installation = if let Some(i) = candidates.first() {
            let detail = api.get_installation(&self.credentials.jwt(clock.now())?, i.id)?;
            if !detail.installation.matches_org(self.org.as_str())
                || detail.installation.account_id != i.account_id
            {
                return Err(ApiError::InvalidResponse);
            }
            Some(detail)
        } else {
            None
        };
        let registration_diff =
            difference(self.manifest, &definition.permissions, &definition.events);
        let installation_diff = installation.as_ref().map(|i| {
            difference(
                self.manifest,
                &i.installation.permissions,
                &i.installation.events,
            )
        });
        Ok(Snapshot {
            definition,
            installation,
            registration_diff,
            installation_diff,
        })
    }
    pub fn run<T: Transport, S: Sleep>(
        &self,
        api: &mut GithubApi<T, S>,
        clock: &impl Clock,
        wait: &mut impl Wait,
        stdout: &mut impl Write,
        stderr: &mut impl Write,
    ) -> u8 {
        let start = wait.elapsed();
        let mut last = None;
        let mut guided = false;
        loop {
            let mut fresh = false;
            match self.snapshot(api, clock) {
                Ok(snapshot) => {
                    fresh = true;
                    let registration_matches = matches(&snapshot.registration_diff);
                    let installation_matches =
                        snapshot.installation_diff.as_ref().is_some_and(matches);
                    let done = match self.action {
                        AdminAction::Plan => registration_matches && installation_matches,
                        AdminAction::Apply => registration_matches,
                        AdminAction::Approval => registration_matches && installation_matches,
                    };
                    if !guided {
                        if removes(&snapshot.registration_diff) {
                            let _ = writeln!(
                                stderr,
                                "Removal is immediate (including permission reductions)."
                            );
                        }
                        if self.action == AdminAction::Apply && !registration_matches {
                            let _ = writeln!(
                                stderr,
                                "Open (unverified settings path): {}\nApp: https://github.com/apps/{}\nChange: {}",
                                settings_url(&snapshot.definition),
                                snapshot.definition.app.slug,
                                snapshot.registration_diff
                            );
                        }
                        if let Some(i) = &snapshot.installation {
                            if !installation_matches {
                                let _ = writeln!(stderr, "Approve: {}", i.html_url);
                            }
                        } else {
                            let _ = writeln!(
                                stderr,
                                "Install: {}",
                                output::install_url(&snapshot.definition.app.slug)
                            );
                        }
                        guided = true;
                    }
                    let blocked = self.action == AdminAction::Approval
                        && (!registration_matches || snapshot.installation.is_none());
                    if blocked && !registration_matches {
                        let _ =
                            writeln!(stderr, "Registration differs. Run apply before approval.");
                    }
                    if done || blocked || self.action == AdminAction::Plan {
                        return emit(
                            stdout,
                            snapshot.value(self.org),
                            if done { 0 } else { 4 },
                            true,
                        );
                    }
                    last = Some(snapshot);
                }
                Err(error) => {
                    let transient = matches!(
                        error,
                        ApiError::Unavailable | ApiError::NotSent | ApiError::Lost
                    );
                    if !transient || self.action == AdminAction::Plan {
                        let _ = writeln!(stderr, "{error}");
                        return 3;
                    }
                    let _ = writeln!(
                        stderr,
                        "GitHub temporarily unavailable; retrying until deadline."
                    );
                }
            }
            let elapsed = wait.elapsed().saturating_sub(start);
            let remaining = self.wait_seconds.saturating_sub(elapsed);
            if remaining < 5 {
                // Wait out a partial final cycle without polling faster than five seconds.
                if remaining > 0 {
                    wait.sleep(remaining);
                }
                let _ = writeln!(stderr, "Desired state not reached before deadline.");
                return emit(stdout, last.as_ref().map(|s| s.value(self.org)).unwrap_or_else(|| json!({"version":1,"organization":self.org.as_str(),"registration":null,"installation":null})), 4, fresh);
            }
            wait.sleep(5);
        }
    }
}
fn emit(stdout: &mut impl Write, mut value: Value, code: u8, fresh: bool) -> u8 {
    value["observationFresh"] = json!(fresh);
    if output::write_json(stdout, &value).is_ok() {
        code
    } else {
        5
    }
}
