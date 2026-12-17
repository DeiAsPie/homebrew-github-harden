use std::collections::BTreeSet;
use std::io::Write;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};
use thiserror::Error;

use crate::account::{
    account_wizard, audit_account, is_valid_login, AccountAuditReport, AccountError,
};
use crate::auth::{resolve_account_token, AuthError};
use crate::cli::{CommandMode, USAGE_TEXT};
use crate::fetcher::api_error_message;
use crate::inspector::{
    format_audit_output, plan_workflow_token_action, AuditResult, InspectorConfig, RepoInspector,
};
use crate::plan_store::{ApplyMode, PlanAction, PlanStore, PlannedAction};
use crate::rulesets::plan_org_rulesets;
use crate::transport::{ApiRequest, Method, Transport, TransportError};

#[derive(Debug, Error)]
pub enum AppError {
    #[error("{0}")]
    Usage(String),
    #[error("{0}")]
    Auth(#[from] AuthError),
    #[error("{0}")]
    Account(#[from] AccountError),
    #[error("{0}")]
    Transport(#[from] TransportError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Config(String),
}

fn is_valid_repo(repo: &str) -> bool {
    let Some((owner, name)) = repo.split_once('/') else {
        return false;
    };
    !owner.is_empty()
        && !name.is_empty()
        && !name.contains('/')
        && owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-')
}

/// Convert Unix timestamp seconds to `(year, month, day, hour, min, sec)` in UTC.
fn utc_parts(unix_secs: u64) -> (i64, u32, u32, u64, u64, u64) {
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    // Howard Hinnant's civil_from_days
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32, hour, min, sec)
}

fn thirty_days_ago_ymd() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO);
    let past = now.saturating_sub(Duration::from_secs(30 * 86_400));
    let (y, m, d, _, _, _) = utc_parts(past.as_secs());
    format!("{y:04}-{m:02}-{d:02}")
}

fn utc_compact_timestamp() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO);
    let (y, m, d, hh, mm, ss) = utc_parts(now.as_secs());
    format!("{y:04}{m:02}{d:02}T{hh:02}{mm:02}{ss:02}Z")
}

fn utc_iso_timestamp() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO);
    let (y, m, d, hh, mm, ss) = utc_parts(now.as_secs());
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

/// Inspect a single GitHub organization (read-only) and append planned changes/reports to `store`.
pub async fn inspect_org(
    transport: &dyn Transport,
    org: &str,
    store: &mut PlanStore,
    org_urls: &mut Vec<String>,
) -> Result<(), TransportError> {
    let mem_resp = transport
        .request(ApiRequest::new(
            Method::Get,
            format!("user/memberships/orgs/{org}"),
        ))
        .await?;
    if !mem_resp.is_success() {
        store.add_report(
            org,
            "cannot read your membership: not a member, or no access",
        );
        return Ok(());
    }
    let mem_val: Value = mem_resp.json().unwrap_or(Value::Null);
    let state = mem_val.get("state").and_then(Value::as_str).unwrap_or("");
    let role = mem_val.get("role").and_then(Value::as_str).unwrap_or("");
    if state != "active" || role != "admin" {
        store.add_report(
            org,
            &format!("you are not an owner ({state} {role}): ask an organisation owner. No change is possible."),
        );
        return Ok(());
    }

    let info_resp = transport
        .request(ApiRequest::new(Method::Get, format!("orgs/{org}")))
        .await?;
    if !info_resp.is_success() {
        let msg = api_error_message(info_resp.status, &info_resp.body);
        store.add_report(org, &format!("cannot read the organisation: {msg}"));
        return Ok(());
    }
    let info: Value = info_resp.json().unwrap_or(Value::Null);
    let Some(default_perm) = info
        .get("default_repository_permission")
        .and_then(Value::as_str)
    else {
        store.add_report(
            org,
            "GitHub hides the settings: the token needs the admin:org scope (gh auth refresh --hostname github.com --scopes admin:org)",
        );
        return Ok(());
    };

    let mut patch_obj = serde_json::Map::new();
    let mut diffs = Vec::new();
    let mut undo_fields = String::new();

    if matches!(default_perm, "write" | "admin") {
        patch_obj.insert(
            "default_repository_permission".to_string(),
            json!("read"),
        );
        diffs.push(format!("default_repository_permission {default_perm} -> read"));
        undo_fields.push_str(&format!(" --field default_repository_permission={default_perm}"));
    }
    if info
        .get("members_can_fork_private_repositories")
        .and_then(Value::as_bool)
        == Some(true)
    {
        patch_obj.insert(
            "members_can_fork_private_repositories".to_string(),
            json!(false),
        );
        diffs.push("members_can_fork_private_repositories true -> false".to_string());
        undo_fields.push_str(" --field members_can_fork_private_repositories=true");
    }
    if info
        .get("members_can_create_public_repositories")
        .and_then(Value::as_bool)
        == Some(true)
    {
        patch_obj.insert(
            "members_can_create_public_repositories".to_string(),
            json!(false),
        );
        diffs.push("members_can_create_public_repositories true -> false".to_string());
        undo_fields.push_str(" --field members_can_create_public_repositories=true");
    }

    if !patch_obj.is_empty() {
        store.add_action(PlannedAction {
            action: PlanAction::LowRiskHttp {
                method: Method::Patch,
                path: format!("orgs/{org}"),
                body: Some(Value::Object(patch_obj)),
                priority: 9,
            },
            repo: org.to_string(),
            text: format!("organisation settings: {}", diffs.join(", ")),
            undo: Some(format!("gh api --method PATCH orgs/{org}{undo_fields}")),
            why: Some(
                "Wide default access, private forks and public repositories let a member leak or expose code."
                    .to_string(),
            ),
        });
    }

    plan_org_workflow_token(transport, org, store).await?;
    plan_security_default(transport, org, store).await?;
    plan_org_rulesets(transport, org, store).await?;

    match info
        .get("two_factor_requirement_enabled")
        .and_then(Value::as_bool)
    {
        Some(true) => {}
        Some(false) => {
            let url = format!("https://github.com/organizations/{org}/settings/security");
            store.add_report(
                org,
                &format!(
                    "two-factor sign-in is not required: GitHub gives no API to set it: {url}"
                ),
            );
            org_urls.push(url);
        }
        None => {
            store.add_report(org, "cannot read the two-factor requirement");
        }
    }

    Ok(())
}

async fn plan_org_workflow_token(
    transport: &dyn Transport,
    org: &str,
    store: &mut PlanStore,
) -> Result<(), TransportError> {
    let path = format!("orgs/{org}/actions/permissions/workflow");
    let resp = transport.request(ApiRequest::new(Method::Get, &path)).await?;
    if !resp.is_success() {
        let msg = api_error_message(resp.status, &resp.body);
        store.add_report(
            org,
            &format!(
                "cannot read the workflow token setting: {msg}. An organisation owner may need to change it."
            ),
        );
        return Ok(());
    }

    let Ok(val) = resp.json::<Value>() else {
        return Ok(());
    };
    if let Some(action) = plan_workflow_token_action(
        org,
        path,
        &val,
        10,
        "write",
        Some(
            "A token that can write lets one hostile pull request or action change the repository."
                .to_string(),
        ),
    ) {
        store.add_action(action);
    }
    Ok(())
}

async fn plan_security_default(
    transport: &dyn Transport,
    org: &str,
    store: &mut PlanStore,
) -> Result<(), TransportError> {
    let defaults_resp = transport
        .request(ApiRequest::new(
            Method::Get,
            format!("orgs/{org}/code-security/configurations/defaults"),
        ))
        .await?;
    if !defaults_resp.is_success() {
        let msg = api_error_message(defaults_resp.status, &defaults_resp.body);
        store.add_report(
            org,
            &format!("cannot read the default security configuration: {msg}"),
        );
        return Ok(());
    }

    let defaults: Vec<Value> = defaults_resp.json().unwrap_or_default();
    let has_all = defaults.iter().any(|d| {
        d.get("default_for_new_repos").and_then(Value::as_str) == Some("all")
    });
    let has_public = defaults.iter().any(|d| {
        d.get("default_for_new_repos").and_then(Value::as_str) == Some("public")
    });
    let has_priv = defaults.iter().any(|d| {
        d.get("default_for_new_repos").and_then(Value::as_str) == Some("private_and_internal")
    });
    if has_all || (has_public && has_priv) {
        return Ok(());
    }

    if !defaults.is_empty() {
        let covered: Vec<String> = defaults
            .iter()
            .map(|d| {
                let target = d
                    .get("default_for_new_repos")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                let name = d
                    .get("configuration")
                    .and_then(|c| c.get("name"))
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                format!("{target} ({name})")
            })
            .collect();
        store.add_report(
            org,
            &format!(
                "a default security configuration covers only {} repositories: check it at https://github.com/organizations/{org}/settings/security_products",
                covered.join(", ")
            ),
        );
        return Ok(());
    }

    let configs_resp = transport
        .request(ApiRequest::new(
            Method::Get,
            format!("orgs/{org}/code-security/configurations?target_type=global"),
        ))
        .await?;
    if !configs_resp.is_success() {
        let msg = api_error_message(configs_resp.status, &configs_resp.body);
        store.add_report(
            org,
            &format!("cannot read the security configurations: {msg}"),
        );
        return Ok(());
    }

    let configs: Vec<Value> = configs_resp.json().unwrap_or_default();
    let chosen = configs
        .iter()
        .find(|c| c.get("name").and_then(Value::as_str) == Some("GitHub recommended"))
        .or_else(|| configs.first());

    let Some(cfg) = chosen else {
        store.add_report(
            org,
            &format!(
                "GitHub gives no security configuration to use as the default: https://github.com/organizations/{org}/settings/security_products"
            ),
        );
        return Ok(());
    };

    let Some(id) = cfg.get("id").and_then(Value::as_u64) else {
        store.add_report(
            org,
            &format!(
                "GitHub gives no security configuration to use as the default: https://github.com/organizations/{org}/settings/security_products"
            ),
        );
        return Ok(());
    };
    let name = cfg
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("GitHub recommended");

    store.add_action(PlannedAction {
        action: PlanAction::LowRiskHttp {
            method: Method::Put,
            path: format!("orgs/{org}/code-security/configurations/{id}/defaults"),
            body: Some(json!({ "default_for_new_repos": "all" })),
            priority: 10,
        },
        repo: org.to_string(),
        text: format!("default security configuration for new repositories: {name} (id {id})"),
        undo: Some(format!(
            "gh api --method PUT orgs/{org}/code-security/configurations/{id}/defaults --field default_for_new_repos=none"
        )),
        why: Some("A new repository then starts with its security features on, not off.".to_string()),
    });
    Ok(())
}

/// Inspect a single fork repository (read-only) and append planned changes/reports to `store`.
pub async fn inspect_fork(
    transport: &dyn Transport,
    full_name: &str,
    since: &str,
    store: &mut PlanStore,
) -> Result<(), TransportError> {
    let repo_resp = transport
        .request(ApiRequest::new(Method::Get, format!("repos/{full_name}")))
        .await?;
    if !repo_resp.is_success() {
        let msg = api_error_message(repo_resp.status, &repo_resp.body);
        store.add_report(full_name, &format!("cannot read this repository: {msg}"));
        return Ok(());
    }
    let repo_val: Value = repo_resp.json().unwrap_or(Value::Null);
    let is_fork = repo_val
        .get("fork")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let is_archived = repo_val
        .get("archived")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let is_admin = repo_val
        .get("permissions")
        .and_then(|p| p.get("admin"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if !is_fork || is_archived || !is_admin {
        store.add_report(full_name, "not a fork, archived, or no admin right: no change");
        return Ok(());
    }

    let fixes_resp = transport
        .request(ApiRequest::new(
            Method::Get,
            format!("repos/{full_name}/automated-security-fixes"),
        ))
        .await?;
    let updates_enabled = if fixes_resp.is_success() {
        fixes_resp
            .json::<Value>()
            .ok()
            .and_then(|v| v.get("enabled").and_then(Value::as_bool))
            .unwrap_or(false)
    } else if fixes_resp.status == 404 {
        false
    } else {
        let msg = api_error_message(fixes_resp.status, &fixes_resp.body);
        store.add_report(
            full_name,
            &format!("cannot read the security updates setting: {msg}"),
        );
        return Ok(());
    };

    let actions_resp = transport
        .request(ApiRequest::new(
            Method::Get,
            format!("repos/{full_name}/actions/permissions"),
        ))
        .await?;
    if !actions_resp.is_success() {
        let msg = api_error_message(actions_resp.status, &actions_resp.body);
        store.add_report(full_name, &format!("cannot read the Actions setting: {msg}"));
        return Ok(());
    }
    let actions_val: Value = actions_resp.json().unwrap_or(Value::Null);
    let actions_enabled = actions_val
        .get("enabled")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let mut runs_count = 0u64;
    if actions_enabled {
        let runs_resp = transport
            .request(ApiRequest::new(
                Method::Get,
                format!("repos/{full_name}/actions/runs?event=pull_request&created=%3E%3D{since}&per_page=1"),
            ))
            .await?;
        if !runs_resp.is_success() {
            store.add_report(full_name, "cannot read the workflow runs");
            return Ok(());
        }
        let Some(total) = runs_resp
            .json::<Value>()
            .ok()
            .and_then(|v| v.get("total_count").and_then(Value::as_u64))
        else {
            store.add_report(full_name, "cannot read the workflow runs");
            return Ok(());
        };
        runs_count = total;
    }

    let pulls_resp = transport
        .request(ApiRequest::new(
            Method::Get,
            format!("repos/{full_name}/pulls?state=open&per_page=100"),
        ))
        .await?;
    if !pulls_resp.is_success() {
        store.add_report(full_name, "cannot read the open pull requests");
        return Ok(());
    }
    let pulls: Vec<Value> = pulls_resp.json().unwrap_or_default();
    let dependabot_count = pulls
        .iter()
        .filter(|pr| {
            pr.get("user")
                .and_then(|u| u.get("login"))
                .and_then(Value::as_str)
                == Some("dependabot[bot]")
        })
        .count();

    if updates_enabled {
        store.add_action(PlannedAction {
            action: PlanAction::LowRiskHttp {
                method: Method::Delete,
                path: format!("repos/{full_name}/automated-security-fixes"),
                body: None,
                priority: 0,
            },
            repo: full_name.to_string(),
            text: "Dependabot security updates -> off".to_string(),
            undo: Some(format!(
                "gh api --method PUT repos/{full_name}/automated-security-fixes"
            )),
            why: Some("A fork gets security pull requests that nobody reads.".to_string()),
        });
    }

    if actions_enabled {
        let mut undo = format!("gh api --method PUT repos/{full_name}/actions/permissions");
        for key in ["enabled", "allowed_actions", "sha_pinning_required"] {
            if let Some(val) = actions_val.get(key) {
                let s = match val {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                };
                undo.push_str(&format!(" --field {key}={s}"));
            }
        }
        store.add_action(PlannedAction {
            action: PlanAction::DisableActions {
                runs_count: usize::try_from(runs_count).unwrap_or(usize::MAX),
            },
            repo: full_name.to_string(),
            text: format!("Actions -> off (pull_request runs since {since}: {runs_count})"),
            undo: Some(undo),
            why: Some(
                "A fork that runs workflows spends minutes and holds a token for no gain."
                    .to_string(),
            ),
        });
    }

    if dependabot_count > 0 {
        store.add_report(
            full_name,
            &format!(
                "open Dependabot pull requests: {dependabot_count} (they stay open): https://github.com/{full_name}/pulls"
            ),
        );
    }

    Ok(())
}

/// Drop non-finding reports and fold classic-lock merge-setting holds into the lock report.
pub fn audit_prune(store: &mut PlanStore) {
    let mut kept = Vec::new();
    for r in store.reports() {
        let msg = r.split_once(": ").map(|(_, m)| m).unwrap_or(r.as_str());
        if msg.starts_with("git hash algorithm is ")
            || msg.starts_with("required checks: skipped")
            || msg.starts_with("required checks: not required: ")
            || msg.starts_with("open Dependabot pull requests: ")
            || msg == "merge settings are not changed, because of the classic branch lock"
        {
            continue;
        }
        if msg.starts_with("classic protection locks ") {
            let repo = r.split_once(": ").map(|(repo, _)| repo).unwrap_or("");
            kept.push(format!(
                "{r}, and merge settings stay unchanged: https://github.com/{repo}/settings/branches"
            ));
        } else {
            kept.push(r.clone());
        }
    }
    store.set_reports(kept);
}

async fn confirm_account(
    transport: &dyn Transport,
    login: &str,
    interactive: bool,
    source: &str,
    out: &mut dyn Write,
) -> Result<bool, AppError> {
    let user_resp = transport
        .request(ApiRequest::new(Method::Get, "user"))
        .await?;
    let mut what = login.to_string();
    if user_resp.is_success() {
        if let Ok(val) = user_resp.json::<Value>() {
            let typ = val.get("type").and_then(Value::as_str).unwrap_or("");
            let name = val.get("name").and_then(Value::as_str).unwrap_or("");
            if !typ.is_empty() {
                if name.is_empty() {
                    what = format!("{login} ({typ})");
                } else {
                    what = format!("{login} ({typ}, {name})");
                }
            }
        }
    }
    writeln!(out, "  GitHub account: {what} (taken from {source})")?;
    if !interactive {
        return Ok(true);
    }
    let ok = transport
        .confirm(&format!(
            "Scan with the GitHub account {login}? Nothing is scanned or changed before you say yes."
        ))
        .await?;
    if !ok {
        writeln!(out, "  Stopped: nothing was scanned or changed.")?;
        writeln!(
            out,
            "  To use another account: cd to a folder whose git config user.name is that login, or run: git config set user.name LOGIN"
        )?;
    }
    Ok(ok)
}

async fn paginate_get(
    transport: &dyn Transport,
    base_path: &str,
    err_msg: &str,
) -> Result<Vec<Value>, AppError> {
    let sep = if base_path.contains('?') { '&' } else { '?' };
    let mut all = Vec::new();
    for page in 1u32.. {
        let path = format!("{base_path}{sep}per_page=100&page={page}");
        let resp = transport.request(ApiRequest::new(Method::Get, path)).await?;
        if !resp.is_success() {
            return Err(AppError::Config(err_msg.to_string()));
        }
        let items: Vec<Value> = resp.json().unwrap_or_default();
        let count = items.len();
        all.extend(items);
        if count < 100 {
            break;
        }
    }
    Ok(all)
}

async fn list_org_memberships(
    transport: &dyn Transport,
) -> Result<(Vec<String>, Vec<String>), AppError> {
    let items = paginate_get(
        transport,
        "user/memberships/orgs?state=active",
        "cannot list the organisations",
    )
    .await?;
    let mut admin = BTreeSet::new();
    let mut member = BTreeSet::new();
    for item in items {
        let state = item.get("state").and_then(Value::as_str).unwrap_or("");
        if state != "active" {
            continue;
        }
        let role = item.get("role").and_then(Value::as_str).unwrap_or("");
        if let Some(login) = item
            .get("organization")
            .and_then(|o| o.get("login"))
            .and_then(Value::as_str)
        {
            if role == "admin" {
                admin.insert(login.to_string());
            } else {
                member.insert(login.to_string());
            }
        }
    }
    Ok((admin.into_iter().collect(), member.into_iter().collect()))
}

async fn list_user_repos(
    transport: &dyn Transport,
    login: &str,
    include_forks: bool,
) -> Result<(Vec<String>, Vec<String>), AppError> {
    let items = paginate_get(
        transport,
        "user/repos?affiliation=owner,collaborator,organization_member",
        "cannot list the repositories",
    )
    .await?;
    let mut repos = BTreeSet::new();
    let mut forks = BTreeSet::new();
    for item in items {
        let full = item
            .get("full_name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let is_fork = item.get("fork").and_then(Value::as_bool).unwrap_or(false);
        let is_archived = item
            .get("archived")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let is_admin = item
            .get("permissions")
            .and_then(|p| p.get("admin"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let owner = item
            .get("owner")
            .and_then(|o| o.get("login"))
            .and_then(Value::as_str)
            .unwrap_or("");

        if is_admin && !is_archived && (include_forks || !is_fork) && !full.is_empty() {
            repos.insert(full.clone());
        }
        if owner.eq_ignore_ascii_case(login) && is_fork && !is_archived && !full.is_empty() {
            forks.insert(full);
        }
    }
    Ok((repos.into_iter().collect(), forks.into_iter().collect()))
}

async fn write_undo_file(
    transport: &dyn Transport,
    login: &str,
    commands: &[String],
    details: bool,
    out: &mut dyn Write,
) -> Result<(), AppError> {
    if commands.is_empty() {
        return Ok(());
    }
    let state_dir = transport
        .env_var("XDG_STATE_HOME")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| transport.home_dir().join(".local/state"))
        .join("github-harden");
    let file_path = state_dir.join(format!("undo-{login}-{}.txt", utc_compact_timestamp()));

    let mut lines = Vec::with_capacity(commands.len() + 2);
    lines.push(format!(
        "# github-harden undo, {}. Run only the lines you need, one at a time (bash or fish).",
        utc_iso_timestamp()
    ));
    lines.push(format!(
        "env --unset=GH_TOKEN --unset=GITHUB_TOKEN gh auth switch --hostname github.com --user {login}"
    ));
    lines.extend(commands.iter().cloned());
    let contents = format!("{}\n", lines.join("\n"));

    if transport.write_file(&file_path, &contents).await.is_ok() {
        writeln!(
            out,
            "  To undo (as {login}): {} commands in {}",
            commands.len(),
            crate::account::tilde(&transport.home_dir(), &file_path)
        )?;
        if !details {
            return Ok(());
        }
    } else {
        writeln!(out, "  To undo (as {login}):")?;
    }
    for line in &lines[1..] {
        writeln!(out, "{line}")?;
    }
    Ok(())
}

fn write_manual_settings(out: &mut dyn Write) -> std::io::Result<()> {
    writeln!(out, "  Set by hand (GitHub has no API to read these settings):")?;
    for (label, url) in crate::inspector::MANUAL_SETTINGS_ITEMS {
        writeln!(out, "    - \"{label}\": {url}")?;
    }
    Ok(())
}

fn format_account_findings(report: &AccountAuditReport, out: &mut dyn Write) -> std::io::Result<()> {
    if !report.findings.is_empty() {
        writeln!(out, "\n  Account:")?;
        for (idx, f) in report.findings.iter().enumerate() {
            writeln!(out, "    {}. {}", idx + 1, f.text)?;
        }
    }
    Ok(())
}

async fn resolve_origin_repo(transport: &dyn Transport) -> Result<String, AppError> {
    let out = transport
        .run_command("git", &["remote", "get-url", "origin"], &[], &[])
        .await?;
    if out.status != 0 {
        return Err(AppError::Config(
            "this folder has no GitHub origin. Give OWNER/REPO.".to_string(),
        ));
    }
    let url = out.stdout.trim();
    let path_part = if let Some(rest) = url.strip_prefix("https://").or_else(|| url.strip_prefix("http://")).or_else(|| url.strip_prefix("ssh://")) {
        let after_at = rest.split_once('@').map(|(_, r)| r).unwrap_or(rest);
        let (_, p) = after_at.split_once('/').ok_or_else(|| {
            AppError::Config("this folder has no GitHub origin. Give OWNER/REPO.".to_string())
        })?;
        p
    } else if let Some((_, p)) = url.split_once(':') {
        p
    } else {
        return Err(AppError::Config(
            "this folder has no GitHub origin. Give OWNER/REPO.".to_string(),
        ));
    };
    let clean = path_part.trim_end_matches('/').trim_end_matches(".git");
    if !is_valid_repo(clean) {
        return Err(AppError::Config(
            "this folder has no GitHub origin. Give OWNER/REPO.".to_string(),
        ));
    }
    Ok(clean.to_string())
}

/// Run the CLI application for the parsed `CommandMode`.
pub async fn run_app(
    transport: &dyn Transport,
    mode: CommandMode,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<i32, AppError> {
    match mode {
        CommandMode::Help => {
            writeln!(out, "{USAGE_TEXT}")?;
            Ok(0)
        }
        CommandMode::Version => {
            writeln!(out, "github-harden {}", env!("CARGO_PKG_VERSION"))?;
            Ok(0)
        }
        CommandMode::Account { .. } => {
            let report = account_wizard(transport).await?;
            for warning in &report.warnings {
                writeln!(out, "  warning: {warning}")?;
            }
            writeln!(out, "  Account setup complete for {}.", report.login)?;
            for item in &report.still_to_do {
                writeln!(out, "  still to do: {item}")?;
            }
            Ok(0)
        }
        CommandMode::Org { details, mut orgs } => {
            let interactive = transport.is_interactive();
            let Some(login) = authenticate_from_git_config(transport, interactive, out).await?
            else {
                return Ok(0);
            };
            if orgs.is_empty() {
                let (owned, _) = list_org_memberships(transport).await?;
                if owned.is_empty() {
                    return Err(AppError::Config(format!(
                        "{login} owns no organisation. Give ORG to read one."
                    )));
                }
                orgs = owned;
            }
            for o in &orgs {
                if !is_valid_login(o) {
                    return Err(AppError::Config(format!("not an organisation login: {o}")));
                }
            }
            let mut store = PlanStore::new();
            let mut org_urls = Vec::new();
            for o in &orgs {
                inspect_org(transport, o, &mut store, &mut org_urls).await?;
            }
            let audit_res = AuditResult {
                store: store.clone(),
                scanned_repos: orgs,
            };
            finalize_per_item_audit(
                transport,
                &login,
                interactive,
                details,
                &audit_res,
                &mut store,
                out,
                err,
            )
            .await
        }
        CommandMode::Forks { details } => {
            let interactive = transport.is_interactive();
            let Some(login) = authenticate_from_git_config(transport, interactive, out).await?
            else {
                return Ok(0);
            };
            let (_, forks) = list_user_repos(transport, &login, true).await?;
            if forks.is_empty() {
                return Err(AppError::Config("no fork to examine".to_string()));
            }
            let since = thirty_days_ago_ymd();
            let mut store = PlanStore::new();
            for f in &forks {
                inspect_fork(transport, f, &since, &mut store).await?;
            }
            let audit_res = AuditResult {
                store: store.clone(),
                scanned_repos: forks,
            };
            finalize_per_item_audit(
                transport,
                &login,
                interactive,
                details,
                &audit_res,
                &mut store,
                out,
                err,
            )
            .await
        }
        CommandMode::Repo {
            details,
            all,
            forks,
            mut repos,
        } => {
            let interactive = transport.is_interactive();
            let Some(login) = authenticate_from_git_config(transport, interactive, out).await?
            else {
                return Ok(0);
            };
            if all {
                let (listed, _) = list_user_repos(transport, &login, forks).await?;
                repos = listed;
            } else if repos.is_empty() {
                repos.push(resolve_origin_repo(transport).await?);
            } else {
                for r in &mut repos {
                    if !r.contains('/') {
                        *r = format!("{login}/{r}");
                    }
                    if !is_valid_repo(r) {
                        return Err(AppError::Config(format!("not OWNER/REPO: {r}")));
                    }
                }
            }
            if repos.is_empty() {
                return Err(AppError::Config("no repository to examine".to_string()));
            }
            let inspector = RepoInspector::new(InspectorConfig {
                account_login: Some(login.clone()),
                non_interactive: !interactive,
                ..Default::default()
            });
            let mut result = inspector.inspect_repos(transport, &repos).await?;
            let audit_res = result.clone();
            finalize_per_item_audit(
                transport,
                &login,
                interactive,
                details,
                &audit_res,
                &mut result.store,
                out,
                err,
            )
            .await
        }
        CommandMode::Audit {
            details,
            non_interactive,
        } => {
            let interactive = !non_interactive && transport.is_interactive();
            let mut login = crate::account::git_get(transport, &["user.name"])
                .await?
                .trim()
                .to_string();
            let mut source = "git config user.name";
            if !is_valid_login(&login) {
                if !interactive {
                    return Err(AppError::Config(
                        "git config user.name is not set in this folder. Set your GitHub login (git config set user.name LOGIN), or run github-harden in a terminal.".to_string(),
                    ));
                }
                let answer = transport.prompt("GitHub login:").await?;
                let trimmed = answer.trim().to_string();
                if !is_valid_login(&trimmed) {
                    return Err(AppError::Config(format!("not a GitHub login: {trimmed}")));
                }
                login = trimmed;
                source = "your answer to the question for the GitHub login";
            }

            let auth = resolve_account_token(transport, &login).await?;
            transport.set_token(Some(auth.token));
            if !confirm_account(transport, &login, interactive, source, out).await? {
                return Ok(0);
            }

            let (orgs, member_orgs) = list_org_memberships(transport).await?;
            let (repos, forks) = list_user_repos(transport, &login, false).await?;
            let since = thirty_days_ago_ymd();

            let acc_report = audit_account(transport, &login).await?;
            let mut store = PlanStore::new();
            let mut org_urls = Vec::new();
            for org in &orgs {
                inspect_org(transport, org, &mut store, &mut org_urls).await?;
            }

            let inspector = RepoInspector::new(InspectorConfig {
                account_login: Some(login.clone()),
                non_interactive: !interactive,
                ..Default::default()
            });
            let repo_res = inspector.inspect_repos(transport, &repos).await?;
            store.merge(repo_res.store);

            for fork in &forks {
                inspect_fork(transport, fork, &since, &mut store).await?;
            }
            audit_prune(&mut store);

            let total_findings =
                store.records().len() + store.reports().len() + acc_report.findings.len();
            if total_findings == 0 {
                writeln!(
                    out,
                    "  All settings follow the recommended practice. Nothing to do."
                )?;
                if !member_orgs.is_empty() {
                    let nc: Vec<String> = member_orgs
                        .iter()
                        .map(|m| format!("{m} (not an owner)"))
                        .collect();
                    writeln!(out, "  Not checked: {}.", nc.join("; "))?;
                }
                write_manual_settings(out)?;
                return Ok(0);
            }

            writeln!(out, "  Account: {login}")?;
            writeln!(
                out,
                "  Scanned: {} organisation(s) that you own, {} as a member, {} repositories, {} fork(s).",
                orgs.len(),
                member_orgs.len(),
                repos.len(),
                forks.len()
            )?;

            let mut scanned_all = orgs.clone();
            scanned_all.extend(repo_res.scanned_repos);
            scanned_all.extend(forks.clone());
            let audit_res = AuditResult {
                store: store.clone(),
                scanned_repos: scanned_all,
            };
            write!(out, "{}", format_audit_output(&audit_res, details))?;
            format_account_findings(&acc_report, out)?;

            if !interactive {
                writeln!(
                    err,
                    "stdin is not a terminal: nothing is written. Run github-harden in a terminal to fix."
                )?;
                return Ok(1);
            }

            let apply_report = store.apply(transport, ApplyMode::Grouped).await?;
            let mut account_ran = false;
            let actionable_acc = acc_report
                .findings
                .iter()
                .filter(|f| !f.fix.starts_with("by hand: "))
                .count();
            if actionable_acc > 0
                && transport
                    .confirm(&format!("Run the account setup for {login} now?"))
                    .await?
            {
                let report = account_wizard(transport).await?;
                account_ran = true;
                for warning in &report.warnings {
                    writeln!(out, "  warning: {warning}")?;
                }
            }

            write_skipped(out, &apply_report.skipped)?;
            write_undo_file(transport, &login, &apply_report.undo_commands, details, out).await?;

            if apply_report.applied_count > 0 || account_ran {
                writeln!(out, "  Reading back what is still different...")?;
                let mut readback = PlanStore::new();
                let mut ignored_urls = Vec::new();
                for org in &orgs {
                    inspect_org(transport, org, &mut readback, &mut ignored_urls).await?;
                }
                let repo_rb = inspector.inspect_repos(transport, &repos).await?;
                readback.merge(repo_rb.store);
                for fork in &forks {
                    inspect_fork(transport, fork, &since, &mut readback).await?;
                }
                audit_prune(&mut readback);

                let readback_acc = if account_ran {
                    Some(audit_account(transport, &login).await?)
                } else {
                    None
                };
                let rb_acc_count = readback_acc.as_ref().map_or(0, |a| a.findings.len());
                if readback.records().is_empty()
                    && readback.reports().is_empty()
                    && rb_acc_count == 0
                {
                    writeln!(
                        out,
                        "  All settings follow the recommended practice. Nothing to do."
                    )?;
                } else {
                    let mut rb_scanned = orgs;
                    rb_scanned.extend(repo_rb.scanned_repos);
                    rb_scanned.extend(forks);
                    let rb_res = AuditResult {
                        store: readback,
                        scanned_repos: rb_scanned,
                    };
                    write!(out, "{}", format_audit_output(&rb_res, details))?;
                    if let Some(ref rb_acc) = readback_acc {
                        format_account_findings(rb_acc, out)?;
                    }
                }
            }

            Ok(0)
        }
    }
}

async fn authenticate_from_git_config(
    transport: &dyn Transport,
    interactive: bool,
    out: &mut dyn Write,
) -> Result<Option<String>, AppError> {
    let login = crate::account::git_get(transport, &["user.name"])
        .await?
        .trim()
        .to_string();
    if !is_valid_login(&login) {
        return Err(AppError::Config(
            "git config user.name is not set in this folder".to_string(),
        ));
    }
    let auth = resolve_account_token(transport, &login).await?;
    transport.set_token(Some(auth.token));
    if !confirm_account(transport, &login, interactive, "git config user.name", out).await? {
        return Ok(None);
    }
    Ok(Some(login))
}

#[allow(clippy::too_many_arguments)]
async fn finalize_per_item_audit(
    transport: &dyn Transport,
    login: &str,
    interactive: bool,
    details: bool,
    audit_res: &AuditResult,
    store: &mut PlanStore,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<i32, AppError> {
    write!(out, "{}", format_audit_output(audit_res, details))?;
    if !interactive {
        writeln!(
            err,
            "stdin is not a terminal: nothing is written. Run this in a terminal."
        )?;
        return Ok(if store.records().is_empty() && store.reports().is_empty() {
            0
        } else {
            1
        });
    }
    if !store.records().is_empty() {
        let apply_report = store.apply(transport, ApplyMode::PerItem).await?;
        write_skipped(out, &apply_report.skipped)?;
        write_undo_file(transport, login, &apply_report.undo_commands, details, out).await?;
    }
    Ok(0)
}

fn write_skipped(out: &mut dyn Write, skipped: &[String]) -> Result<(), AppError> {
    if !skipped.is_empty() {
        writeln!(out)?;
        writeln!(out, "still to do by hand:")?;
        for s in skipped {
            writeln!(out, "  - {s}")?;
        }
    }
    Ok(())
}
