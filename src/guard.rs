use serde_json::{json, Value};

use crate::checks::{GUARD_BRANCH, GUARD_PATH, GUARD_WORKFLOW};
use crate::fetcher::{api_error_message, fetch_raw_repo_file, RawFileResult};
use crate::plan_store::{push_unique, ApplyReport, PlanRecord};
use crate::transport::{ApiRequest, Method, Transport, TransportError};

const CREATE_COMMIT_MUTATION: &str = "mutation($input: CreateCommitOnBranchInput!) { createCommitOnBranch(input: $input) { commit { oid } } }";

fn guard_failed(report: &mut ApplyReport, repo: &str, text: &str, message: &str) {
    report.failed_count += 1;
    let entry = if message.is_empty() {
        format!("{repo}: {text}")
    } else {
        format!("{repo}: {text} ({message})")
    };
    push_unique(&mut report.skipped, entry);
}

fn is_noreply_email(email: &str) -> bool {
    let lower = email.trim().to_ascii_lowercase();
    lower.ends_with("@users.noreply.github.com") || lower == "noreply@github.com"
}

async fn lacks_workflow_scope(transport: &dyn Transport, message: &str) -> Result<bool, TransportError> {
    let lower = message.to_ascii_lowercase();
    if lower.contains("workflow") && lower.contains("scope") {
        return Ok(true);
    }
    let user_resp = transport
        .request(ApiRequest::new(Method::Get, "user"))
        .await;
    let Ok(resp) = user_resp else {
        return Ok(false);
    };
    let Some(scopes) = resp
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("x-oauth-scopes"))
        .map(|(_, v)| v.as_str())
    else {
        return Ok(false);
    };
    let has_workflow = scopes
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .any(|s| s == "workflow");
    Ok(!has_workflow)
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Create `.github/workflows/privacy-guard.yml` via a pull request and record its undo command.
pub async fn send_guard(
    transport: &dyn Transport,
    rec: &PlanRecord,
    report: &mut ApplyReport,
) -> Result<bool, TransportError> {
    let mut email_confirmed = None;
    send_guard_with_email_confirm(transport, rec, report, &mut email_confirmed).await
}

pub(crate) async fn send_guard_with_email_confirm(
    transport: &dyn Transport,
    rec: &PlanRecord,
    report: &mut ApplyReport,
    email_confirmed: &mut Option<bool>,
) -> Result<bool, TransportError> {
    let full = &rec.repo;
    let base = rec
        .body
        .as_ref()
        .and_then(Value::as_str)
        .unwrap_or("main");
    let text = &rec.text;

    let confirmed = match *email_confirmed {
        Some(val) => val,
        None => {
            let val = transport
                .confirm("Is \"Keep my email addresses private\" on for the account that writes? The commit of the privacy guard carries the email of that account (https://github.com/settings/emails).")
                .await?;
            *email_confirmed = Some(val);
            val
        }
    };
    if !confirmed {
        guard_failed(
            report,
            full,
            text,
            "turn on \"Keep my email addresses private\", then run again",
        );
        return Ok(false);
    }

    let head_resp = transport
        .request(ApiRequest::new(
            Method::Get,
            format!("repos/{full}/git/ref/heads/{base}"),
        ))
        .await?;
    if !head_resp.is_success() {
        let msg = api_error_message(head_resp.status, &head_resp.body);
        guard_failed(report, full, text, &msg);
        return Ok(false);
    }
    let head = head_resp
        .json::<Value>()
        .ok()
        .and_then(|v| v.pointer("/object/sha").and_then(Value::as_str).map(ToOwned::to_owned))
        .unwrap_or_default();

    let create_ref_resp = transport
        .request(
            ApiRequest::new(Method::Post, format!("repos/{full}/git/refs")).with_body(json!({
                "ref": format!("refs/heads/{GUARD_BRANCH}"),
                "sha": head
            })),
        )
        .await?;

    let mut tip = head.clone();
    if !create_ref_resp.is_success() {
        let existing_ref_resp = transport
            .request(ApiRequest::new(
                Method::Get,
                format!("repos/{full}/git/ref/heads/{GUARD_BRANCH}"),
            ))
            .await?;
        if !existing_ref_resp.is_success() {
            let msg = api_error_message(create_ref_resp.status, &create_ref_resp.body);
            guard_failed(report, full, text, &msg);
            return Ok(false);
        }
        tip = existing_ref_resp
            .json::<Value>()
            .ok()
            .and_then(|v| v.pointer("/object/sha").and_then(Value::as_str).map(ToOwned::to_owned))
            .unwrap_or_default();
    }

    if tip != head {
        let patch_resp = transport
            .request(
                ApiRequest::new(Method::Patch, format!("repos/{full}/git/refs/heads/{GUARD_BRANCH}"))
                    .with_body(json!({ "sha": head, "force": false })),
            )
            .await?;
        if patch_resp.is_success() {
            tip = head.clone();
        }
    }

    let mut commit_sha = tip.clone();
    if tip == head {
        let encoded = base64_encode(GUARD_WORKFLOW.as_bytes());
        let gql_resp = transport
            .graphql(
                CREATE_COMMIT_MUTATION,
                json!({
                    "input": {
                        "branch": {
                            "repositoryNameWithOwner": full,
                            "branchName": GUARD_BRANCH
                        },
                        "expectedHeadOid": head,
                        "message": { "headline": "ci: add the privacy guard workflow" },
                        "fileChanges": {
                            "additions": [{
                                "path": GUARD_PATH,
                                "contents": encoded
                            }]
                        }
                    }
                }),
            )
            .await?;

        let gql_val = gql_resp.json::<Value>().ok();
        let gql_err = gql_val
            .as_ref()
            .and_then(|v| v.get("errors"))
            .and_then(Value::as_array)
            .and_then(|errs| errs.first())
            .and_then(|e| e.get("message"))
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);

        if !gql_resp.is_success() || gql_err.is_some() {
            let msg = gql_err.unwrap_or_else(|| api_error_message(gql_resp.status, &gql_resp.body));
            let reason = if lacks_workflow_scope(transport, &msg).await? {
                format!("{msg}; missing workflow OAuth scope (run `gh auth refresh --scopes workflow`)")
            } else {
                msg
            };
            guard_failed(report, full, text, &reason);
            return Ok(false);
        }

        if let Some(oid) = gql_val
            .as_ref()
            .and_then(|v| v.pointer("/data/createCommitOnBranch/commit/oid"))
            .and_then(Value::as_str)
        {
            commit_sha = oid.to_string();
        }
    } else {
        match fetch_raw_repo_file(transport, full, &format!("{GUARD_PATH}?ref={GUARD_BRANCH}")).await? {
            RawFileResult::Content(content) => {
                if content.trim_end_matches('\n') != GUARD_WORKFLOW.trim_end_matches('\n') {
                    guard_failed(
                        report,
                        full,
                        text,
                        &format!(
                            "branch {GUARD_BRANCH} exists with other content: delete it, then run again: https://github.com/{full}/branches"
                        ),
                    );
                    return Ok(false);
                }
            }
            RawFileResult::NotFound => {}
            RawFileResult::Error(err) => {
                guard_failed(
                    report,
                    full,
                    text,
                    &format!("cannot read {GUARD_PATH} on branch {GUARD_BRANCH}: {err}"),
                );
                return Ok(false);
            }
        }
    }

    let commit_ref = if commit_sha.is_empty() {
        GUARD_BRANCH.to_string()
    } else {
        commit_sha
    };
    let commit_resp = transport
        .request(ApiRequest::new(
            Method::Get,
            format!("repos/{full}/commits/{commit_ref}"),
        ))
        .await?;
    if !commit_resp.is_success() {
        guard_failed(
            report,
            full,
            text,
            "cannot read the commit of the privacy guard, so no pull request: run again",
        );
        return Ok(false);
    }

    let commit_val: Value = commit_resp.json()?;
    let author_email = commit_val
        .pointer("/commit/author/email")
        .and_then(Value::as_str)
        .unwrap_or("");
    let committer_email = commit_val
        .pointer("/commit/committer/email")
        .and_then(Value::as_str)
        .unwrap_or("");
    if !is_noreply_email(author_email) || !is_noreply_email(committer_email) {
        guard_failed(
            report,
            full,
            text,
            &format!(
                "the commit on branch {GUARD_BRANCH} shows an email that is not a GitHub noreply address, so no pull request. Turn on \"Keep my email addresses private\", delete the branch, then run again: https://github.com/{full}/branches"
            ),
        );
        return Ok(false);
    }

    let pr_resp = transport
        .request(
            ApiRequest::new(Method::Post, format!("repos/{full}/pulls")).with_body(json!({
                "title": "ci: add the privacy guard workflow",
                "head": GUARD_BRANCH,
                "base": base,
                "body": "github-harden adds this workflow. It stops each pull request that has a commit with an author, committer or -by: trailer email that is not a noreply address, and each workflow that asks for all write permissions. It also fails a pull request that changes, deletes or renames this file.\n\nAfter the merge, run github-harden again: it then makes the two checks required."
            })),
        )
        .await?;
    if !pr_resp.is_success() {
        let msg = api_error_message(pr_resp.status, &pr_resp.body);
        guard_failed(report, full, text, &msg);
        return Ok(false);
    }

    let pr_number = pr_resp
        .json::<Value>()
        .ok()
        .and_then(|v| v.get("number").and_then(Value::as_u64))
        .unwrap_or(0);
    report.applied_count += 1;
    report
        .undo_commands
        .push(format!("gh pr close {pr_number} --repo {full} --delete-branch"));

    Ok(true)
}
