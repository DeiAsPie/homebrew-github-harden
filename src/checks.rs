use std::collections::{BTreeMap, BTreeSet};

use serde_json::{json, Map, Value};

use crate::fetcher::{api_error_message, fetch_raw_repo_file, RawFileResult};
use crate::plan_store::{PlanMethod, PlanRecord, PlanStore};
use crate::policy::strict_required_status_checks_policy;
use crate::rulesets::{
    build_ruleset_body, diff_standard_shape, keep_wider_include, CHECKS_RULESET,
};
use crate::transport::{ApiRequest, Method, Transport, TransportError};

pub const GUARD_PATH: &str = ".github/workflows/privacy-guard.yml";
pub const GUARD_BRANCH: &str = "github-harden/privacy-guard";
pub const GITHUB_ACTIONS_APP_ID: u64 = 15368;
pub const GUARD_CHECK_NAMES: [&str; 2] = ["guard-noreply-email", "guard-no-write-all"];

pub const GUARD_WORKFLOW: &str = r#"# Written by github-harden. Do not edit: github-harden compares this text.
# pull_request_target takes this workflow from the base branch, so a pull request cannot change its own check.
# No checkout and no action: the jobs only read the pull request through the API. Nothing from it runs.
name: privacy-guard

on:
  pull_request_target:
    types: [opened, synchronize, reopened, edited]

permissions:
  contents: read
  pull-requests: read

jobs:
  guard-noreply-email:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    env:
      GH_TOKEN: ${{ github.token }}
      REPO: ${{ github.repository }}
      PR: ${{ github.event.pull_request.number }}
      HEAD_SHA: ${{ github.event.pull_request.head.sha }}
    steps:
      - name: Each commit uses noreply emails
        shell: bash
        run: |
          set -euo pipefail
          pull=$(gh api "repos/$REPO/pulls/$PR" --jq '"\(.commits) \(.head.sha)"')
          read -r total head <<<"$pull"
          if [[ "$head" != "$HEAD_SHA" ]]; then
            echo "::error::the head of the pull request moved: the run of the new head checks it"
            exit 1
          fi
          # The log of a public repository is public: print short commit IDs only, never an address.
          rows=$(gh api --paginate "repos/$REPO/pulls/$PR/commits?per_page=100" --jq '
            def ok: (. // "" | ascii_downcase) | endswith("@users.noreply.github.com") or . == "noreply@github.com";
            def trailers_ok: [(.commit.message // "") | ascii_downcase | split("\n")[] | select(test("^[ \\t]*[a-z0-9-]+-by:"))
              | scan("[^ \\t\\r<>(),;:\"]+@[^ \\t\\r<>(),;:\"]+") | sub("\\.+$"; "") | select(test("^[^@]+@[^@]+\\.[^@]+$"))]
              | all(test("@users\\.noreply\\.github\\.com$|^(noreply|no-reply)@|^support@github\\.com$"));
            .[] | "\(.sha[0:12]) \((.commit.author.email | ok) and (.commit.committer.email | ok) and trailers_ok)"')
          count=$(grep -c . <<<"$rows" || true)
          if [[ "$count" != "$total" ]]; then
            echo "::error::read $count of $total commits (the API stops at 250): split the pull request"
            exit 1
          fi
          bad=$(awk '$2 != "true" {print $1}' <<<"$rows")
          if [[ -n "$bad" ]]; then
            echo "::error::an author, committer or -by: trailer email is not a noreply address, in these commits:"
            echo "$bad"
            echo "Set your email to the noreply address on https://github.com/settings/emails, or remove the address from"
            echo "the trailer line, then make the commits again."
            exit 1
          fi
          echo "$total commit(s) use noreply addresses"

  guard-no-write-all:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    env:
      GH_TOKEN: ${{ github.token }}
      REPO: ${{ github.repository }}
      PR: ${{ github.event.pull_request.number }}
      HEAD_SHA: ${{ github.event.pull_request.head.sha }}
    steps:
      - name: The guard stays, and no workflow asks for all write permissions
        shell: bash
        run: |
          set -euo pipefail
          # Without this file no check runs: a pull request must not change, delete or rename it.
          guard=.github/workflows/privacy-guard.yml
          pull=$(gh api "repos/$REPO/pulls/$PR" --jq '"\(.changed_files) \(.head.sha)"')
          read -r total head <<<"$pull"
          if [[ "$head" != "$HEAD_SHA" ]]; then
            echo "::error::the head of the pull request moved: the run of the new head checks it"
            exit 1
          fi
          rows=$(gh api --paginate "repos/$REPO/pulls/$PR/files?per_page=100" --jq '
            .[] | .status != "added" and ([.filename, .previous_filename] | any(. == ".github/workflows/privacy-guard.yml"))')
          count=$(grep -c . <<<"$rows" || true)
          if [[ "$count" != "$total" ]]; then
            echo "::error::read $count of $total changed files (the API stops at 3000): split the pull request"
            exit 1
          fi
          if grep -qx true <<<"$rows"; then
            echo "::error::this pull request changes, deletes or renames $guard"
            echo "To do that on purpose, first remove the two guard checks from the required checks."
            exit 1
          fi
          dir=.github/workflows
          if ! list=$(gh api "repos/$REPO/contents/$dir?ref=$HEAD_SHA" 2>/dev/null); then
            if [[ "$(jq -r '"\(.status) \(.message)"' <<<"$list")" == "404 Not Found" ]]; then
              echo "no workflow folder"
              exit 0
            fi
            echo "::error::cannot read $dir"
            exit 1
          fi
          files=$(jq -r '.[] | select(.type != "dir" and (.name | test("\\.ya?ml$"; "i"))) | "\(.type) \(.name | @uri)"' <<<"$list")
          failed=0
          if ! command -v python3 >/dev/null 2>&1 || ! python3 -I -c 'import yaml' >/dev/null 2>&1; then
            echo "::error::python3 with PyYAML is required to check workflow permissions"
            exit 1
          fi
          # NOTE: one API call for each workflow file: a repository with hundreds of workflows can reach the rate limit
          # of the token or the job timeout. Upgrade: one GraphQL query for the folder at the head commit.
          while read -r type name; do
            [[ -n "$name" ]] || continue
            if [[ "$type" != file ]]; then
              echo "::error::$dir/$name is not a regular file"
              failed=1
              continue
            fi
            text=$(gh api -H "Accept: application/vnd.github.raw" "repos/$REPO/contents/$dir/$name?ref=$HEAD_SHA")
            rc=0
            python3 -I -c '
          import sys, yaml
          try:
              doc = yaml.safe_load(sys.stdin)
          except yaml.YAMLError:
              sys.exit(2)
          if not isinstance(doc, dict):
              sys.exit(0)
          perms = [doc.get("permissions")]
          jobs = doc.get("jobs")
          if isinstance(jobs, dict):
              for j in jobs.values():
                  if isinstance(j, dict):
                      perms.append(j.get("permissions"))
          if any(p == "write-all" for p in perms):
              sys.exit(1)
          ' <<<"$text" || rc=$?
            if ((rc == 1)); then
              echo "::error::$dir/$name asks for all write permissions: give each job only the permissions that it needs"
              failed=1
            elif ((rc != 0)); then
              echo "::error::$dir/$name is not valid YAML"
              failed=1
            fi
          done <<<"$files"
          exit "$failed"
"#;

#[derive(Debug, Clone)]
pub struct ChecksContext {
    pub repo: String,
    pub default_branch: String,
    pub has_branch: bool,
    pub is_private: bool,
    pub allow_forking: bool,
    pub is_org_owner: bool,
    pub actions_enabled: Option<bool>,
    pub rulesets: Vec<Value>,
    pub workflows: BTreeMap<String, String>,
    pub workflows_complete: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CheckCandidate {
    name: String,
    app_id: u64,
    suite_id: u64,
}

#[derive(Debug, Clone)]
struct WorkflowRunInfo {
    suite_id: u64,
    event: String,
    path: String,
    workflow_id: u64,
}

#[derive(Debug, Clone)]
struct ParsedWorkflow {
    state: String,
    doc: Value,
}

#[derive(Debug, Clone)]
struct FoundChecks {
    known: bool,
    number: Option<u64>,
    require: Vec<Value>,
    excluded: String,
    reports: Vec<String>,
}

fn guard_checks_json() -> Vec<Value> {
    GUARD_CHECK_NAMES
        .iter()
        .map(|ctx| json!({ "context": ctx, "integration_id": GITHUB_ACTIONS_APP_ID }))
        .collect()
}

fn find_repo_checks_ruleset(rulesets: &[Value]) -> Option<&Value> {
    rulesets.iter().find(|r| {
        r.get("name").and_then(Value::as_str) == Some(CHECKS_RULESET)
            && r.get("source_type")
                .and_then(Value::as_str)
                .unwrap_or("Repository")
                == "Repository"
    })
}

fn remove_repo_guard_checks(
    repo: &str,
    rulesets: &[Value],
    why: &str,
    store: &mut PlanStore,
) -> bool {
    let Some(found) = find_repo_checks_ruleset(rulesets) else {
        return false;
    };
    let guard_set: BTreeSet<&str> = GUARD_CHECK_NAMES.iter().copied().collect();
    let existing_names: Vec<String> = found
        .get("rules")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|r| r.get("type").and_then(Value::as_str) == Some("required_status_checks"))
        .flat_map(|r| {
            r.pointer("/parameters/required_status_checks")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
        })
        .filter_map(|c| c.get("context").and_then(Value::as_str))
        .filter(|c| guard_set.contains(c))
        .map(ToOwned::to_owned)
        .collect();

    if existing_names.is_empty() {
        return false;
    }

    let mut rules: Vec<Value> = found
        .get("rules")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .map(|mut r| {
            if r.get("type").and_then(Value::as_str) == Some("required_status_checks") {
                if let Some(arr) = r
                    .pointer_mut("/parameters/required_status_checks")
                    .and_then(Value::as_array_mut)
                {
                    arr.retain(|c| {
                        c.get("context")
                            .and_then(Value::as_str)
                            .is_none_or(|ctx| !guard_set.contains(ctx))
                    });
                }
            }
            r
        })
        .filter(|r| {
            r.get("type").and_then(Value::as_str) != Some("required_status_checks")
                || r.pointer("/parameters/required_status_checks")
                    .and_then(Value::as_array)
                    .is_some_and(|a| !a.is_empty())
        })
        .collect();

    let none_suffix = if rules.is_empty() {
        " (no rule stays)"
    } else {
        ""
    };
    let body = json!({
        "name": found.get("name").cloned().unwrap_or(Value::Null),
        "target": found.get("target").cloned().unwrap_or(Value::Null),
        "enforcement": found.get("enforcement").cloned().unwrap_or(Value::Null),
        "bypass_actors": found.get("bypass_actors").cloned().unwrap_or_else(|| json!([])),
        "conditions": found.get("conditions").cloned().unwrap_or_else(|| json!({})),
        "rules": std::mem::take(&mut rules)
    });

    if let Some(id) = found.get("id").and_then(Value::as_u64) {
        let names = existing_names.join(", ");
        store.add(PlanRecord {
            priority: 12,
            own: 12,
            method: PlanMethod::Http(Method::Put),
            path: format!("repos/{repo}/rulesets/{id}"),
            body: Some(body),
            text: format!(
                "ruleset {CHECKS_RULESET}: remove the required checks {names}{none_suffix}: {GUARD_PATH} {why}"
            ),
            repo: repo.to_string(),
            undo: None,
            why: Some(format!("{GUARD_PATH} {why}")),
            unblocks: false,
        });
        return true;
    }

    false
}

fn guard_job_names(workflow_text: &str) -> Vec<String> {
    if let Ok(doc) = parse_workflow_yaml(workflow_text) {
        if let Some(jobs) = doc.get("jobs").and_then(Value::as_object) {
            return jobs
                .iter()
                .map(|(key, val)| {
                    val.get("name")
                        .and_then(Value::as_str)
                        .unwrap_or(key)
                        .to_string()
                })
                .collect();
        }
    }
    Vec::new()
}

/// Plan privacy-guard workflow PRs and `agent-required-checks` ruleset updates.
pub async fn plan_repo_checks(
    transport: &dyn Transport,
    ctx: &ChecksContext,
    store: &mut PlanStore,
) -> Result<(), TransportError> {
    let repo = &ctx.repo;
    let branch = &ctx.default_branch;
    let mut guard_ready = false;
    let mut guard_remove_checks = false;

    let mut actions_enabled = ctx.actions_enabled;
    if actions_enabled.is_none() {
        let resp = transport
            .request(ApiRequest::new(
                Method::Get,
                format!("repos/{repo}/actions/permissions"),
            ))
            .await?;
        if resp.is_success() {
            actions_enabled = resp
                .json::<Value>()
                .ok()
                .and_then(|v| v.get("enabled").and_then(Value::as_bool));
        } else {
            let msg = api_error_message(resp.status, &resp.body);
            if !ctx.has_branch {
                store.add_report(
                    repo,
                    "privacy guard: no commit yet: run this again after the first push",
                );
            } else {
                store.add_report(repo, "privacy guard: not added, cannot read the Actions setting");
            }
            store.add_report(
                repo,
                &format!("required checks: cannot read the Actions setting: {msg}"),
            );
            return Ok(());
        }
    }

    if !ctx.has_branch {
        store.add_report(
            repo,
            "privacy guard: no commit yet: run this again after the first push",
        );
    } else {
        match actions_enabled {
            Some(true) => {
                let mut guard_text: Option<String> = ctx.workflows.get(GUARD_PATH).cloned();
                let mut guard_read_err: Option<String> = None;

                if guard_text.is_none() && !ctx.workflows_complete {
                    match fetch_raw_repo_file(transport, repo, GUARD_PATH).await? {
                        RawFileResult::Content(c) => guard_text = Some(c),
                        RawFileResult::NotFound => {}
                        RawFileResult::Error(e) => guard_read_err = Some(e),
                    }
                }

                if let Some(ref text) = guard_text {
                    let wf_resp = transport
                        .request(ApiRequest::new(
                            Method::Get,
                            format!("repos/{repo}/actions/workflows/privacy-guard.yml"),
                        ))
                        .await?;
                    let state = if wf_resp.is_success() {
                        wf_resp
                            .json::<Value>()
                            .ok()
                            .and_then(|v| v.get("state").and_then(Value::as_str).map(ToOwned::to_owned))
                            .unwrap_or_default()
                    } else {
                        String::new()
                    };

                    let names = guard_job_names(text);
                    let mut why = String::new();
                    for check in GUARD_CHECK_NAMES {
                        if !names.iter().any(|n| n == check) {
                            why = format!("has no job {check}");
                        }
                    }

                    let expected_text = GUARD_WORKFLOW.trim_end_matches('\n');
                    if text.trim_end_matches('\n') != expected_text {
                        store.add_report(
                            repo,
                            &format!(
                                "privacy guard: {GUARD_PATH} on {branch} differs from the wanted text: compare it, then update it (the guard fails a pull request that changes it: remove its two required checks first): https://github.com/{repo}/blob/{branch}/{GUARD_PATH}"
                            ),
                        );
                    } else if state == "active" {
                        guard_ready = true;
                    } else if state.is_empty() {
                        store.add_report(
                            repo,
                            &format!("privacy guard: cannot read the state of the workflow {GUARD_PATH}"),
                        );
                    }

                    if !state.is_empty() && state != "active" {
                        why = "is disabled".to_string();
                        store.add_report(
                            repo,
                            &format!(
                                "privacy guard: the workflow is disabled: enable it, then run again: https://github.com/{repo}/actions/workflows/privacy-guard.yml"
                            ),
                        );
                    }

                    if !why.is_empty()
                        && remove_repo_guard_checks(
                            repo,
                            &ctx.rulesets,
                            &format!("on {branch} {why}"),
                            store,
                        )
                    {
                        guard_remove_checks = true;
                    }
                } else if let Some(err) = guard_read_err {
                    store.add_report(repo, &format!("privacy guard: cannot read {GUARD_PATH}: {err}"));
                } else {
                    if remove_repo_guard_checks(
                        repo,
                        &ctx.rulesets,
                        &format!("on {branch} is missing"),
                        store,
                    ) {
                        guard_remove_checks = true;
                    }

                    let mut skip_guard = false;
                    if ctx.is_private && !ctx.allow_forking {
                        let owner = repo.split('/').next().unwrap_or("");
                        let mut org_no_fork = true;
                        if ctx.is_org_owner {
                            let org_resp = transport
                                .request(ApiRequest::new(Method::Get, format!("orgs/{owner}")))
                                .await?;
                            if org_resp.is_success() {
                                let can_fork = org_resp
                                    .json::<Value>()
                                    .ok()
                                    .and_then(|v| {
                                        v.get("members_can_fork_private_repositories")
                                            .and_then(Value::as_bool)
                                    })
                                    .unwrap_or(true);
                                org_no_fork = !can_fork;
                            } else {
                                org_no_fork = false;
                            }
                        }

                        let fork_wf_resp = transport
                            .request(ApiRequest::new(
                                Method::Get,
                                format!("repos/{repo}/actions/permissions/fork-pr-workflows-private-repos"),
                            ))
                            .await?;
                        let fork_wf_run = if fork_wf_resp.is_success() {
                            fork_wf_resp
                                .json::<Value>()
                                .ok()
                                .and_then(|v| {
                                    v.get("run_workflows_from_fork_pull_requests")
                                        .and_then(Value::as_bool)
                                })
                                .unwrap_or(true)
                        } else {
                            true
                        };

                        if org_no_fork && !fork_wf_run {
                            skip_guard = true;
                        }
                    }

                    if !skip_guard {
                        let owner = repo.split('/').next().unwrap_or("");
                        let pulls_resp = transport
                            .request(ApiRequest::new(
                                Method::Get,
                                format!("repos/{repo}/pulls?state=open&head={owner}:{GUARD_BRANCH}"),
                            ))
                            .await?;
                        if !pulls_resp.is_success() {
                            let msg = api_error_message(pulls_resp.status, &pulls_resp.body);
                            store.add_report(
                                repo,
                                &format!("privacy guard: cannot read the pull requests: {msg}"),
                            );
                        } else {
                            let pr_num = pulls_resp
                                .json::<Vec<Value>>()
                                .ok()
                                .and_then(|arr| arr.first().and_then(|v| v.get("number")).and_then(Value::as_u64));
                            if let Some(num) = pr_num {
                                store.add_report(
                                    repo,
                                    &format!(
                                        "privacy guard: pull request #{num} is open: merge it, then run again: https://github.com/{repo}/pull/{num}"
                                    ),
                                );
                            } else {
                                store.add(PlanRecord {
                                    priority: 11,
                                    own: 11,
                                    method: PlanMethod::Guard,
                                    path: format!("repos/{repo}/contents/{GUARD_PATH}"),
                                    body: Some(Value::String(branch.clone())),
                                    text: format!("privacy guard: add {GUARD_PATH} with a pull request"),
                                    repo: repo.to_string(),
                                    undo: None,
                                    why: None,
                                    unblocks: false,
                                });
                            }
                        }
                    }
                }
            }
            Some(false) => {
                if remove_repo_guard_checks(
                    repo,
                    &ctx.rulesets,
                    "cannot run, Actions is off",
                    store,
                ) {
                    guard_remove_checks = true;
                }
                store.add_report(repo, "privacy guard: not added, Actions is off");
            }
            None => {
                store.add_report(repo, "privacy guard: not added, cannot read the Actions setting");
            }
        }
    }

    if guard_remove_checks {
        return Ok(());
    }

    if actions_enabled != Some(true) {
        store.add_report(repo, "required checks: skipped, Actions is off");
        return Ok(());
    }

    let checks_res = find_repo_checks(transport, repo, branch, guard_ready, &ctx.workflows).await?;
    for msg in checks_res.reports {
        store.add_report(repo, &msg);
    }

    let found = find_repo_checks_ruleset(&ctx.rulesets);
    let have: Vec<Value> = found
        .and_then(|f| f.get("rules").and_then(Value::as_array))
        .into_iter()
        .flatten()
        .filter(|r| r.get("type").and_then(Value::as_str) == Some("required_status_checks"))
        .flat_map(|r| {
            r.pointer("/parameters/required_status_checks")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .cloned()
        })
        .collect();

    let guard = if guard_ready {
        guard_checks_json()
    } else {
        Vec::new()
    };

    if checks_res.known {
        let mut wanted_names: BTreeSet<String> = BTreeSet::new();
        for c in checks_res.require.iter().chain(guard.iter()) {
            if let Some(ctx_name) = c.get("context").and_then(Value::as_str) {
                wanted_names.insert(ctx_name.to_string());
            }
        }
        let stale: Vec<String> = have
            .iter()
            .filter_map(|c| c.get("context").and_then(Value::as_str))
            .filter(|ctx_name| !wanted_names.contains(*ctx_name))
            .map(|s| json!(s).to_string())
            .collect();
        if !stale.is_empty() {
            store.add_report(
                repo,
                &format!(
                    "required checks: ruleset {CHECKS_RULESET} requires {}, not in the wanted list: https://github.com/{repo}/rules",
                    stale.join(", ")
                ),
            );
        }
    }

    let guard_names: BTreeSet<&str> = GUARD_CHECK_NAMES.iter().copied().collect();
    let mut combined = Vec::new();
    if !guard.is_empty() {
        combined.extend(guard);
        combined.extend(checks_res.require.iter().cloned());
        combined.extend(have);
    } else if !checks_res.require.is_empty() {
        combined.extend(checks_res.require.iter().cloned());
        combined.extend(have.into_iter().filter(|c| {
            c.get("context")
                .and_then(Value::as_str)
                .is_some_and(|ctx_name| guard_names.contains(ctx_name))
        }));
    }

    let mut seen_ctx = BTreeSet::new();
    let mut wanted = Vec::new();
    for item in combined {
        if let Some(ctx_name) = item.get("context").and_then(Value::as_str) {
            if seen_ctx.insert(ctx_name.to_string()) {
                wanted.push(item);
            }
        }
    }

    if wanted.is_empty() {
        if checks_res.known && checks_res.excluded.is_empty() {
            store.add_report(repo, "required checks: skipped, no check qualifies");
        }
        return Ok(());
    }

    let names_str = wanted
        .iter()
        .filter_map(|c| c.get("context").and_then(Value::as_str))
        .map(|s| json!(s).to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let from = if !checks_res.require.is_empty() {
        format!(
            " (from pull request #{})",
            checks_res.number.unwrap_or_default()
        )
    } else {
        String::new()
    };

    let strict = strict_required_status_checks_policy(&ctx.rulesets, branch);
    let body = build_ruleset_body(
        CHECKS_RULESET,
        Some(vec![json!({
            "type": "required_status_checks",
            "parameters": {
                "strict_required_status_checks_policy": strict,
                "required_status_checks": wanted
            }
        })]),
        "active",
        None,
        0,
        false,
    );

    let Some(existing) = found else {
        store.add(PlanRecord {
            priority: 3,
            own: 3,
            method: PlanMethod::Http(Method::Post),
            path: format!("repos/{repo}/rulesets"),
            body: Some(body),
            text: format!("create ruleset {CHECKS_RULESET}: require {names_str}{from}"),
            repo: repo.to_string(),
            undo: None,
            why: None,
            unblocks: false,
        });
        return Ok(());
    };

    if let Some(diff) = diff_checks_ruleset(existing, &body) {
        if let Some(id) = existing.get("id").and_then(Value::as_u64) {
            let put_body = keep_wider_include(existing, body);
            store.add(PlanRecord {
                priority: 3,
                own: 3,
                method: PlanMethod::Http(Method::Put),
                path: format!("repos/{repo}/rulesets/{id}"),
                body: Some(put_body),
                text: format!("update ruleset {CHECKS_RULESET} (id {id}): {diff}"),
                repo: repo.to_string(),
                undo: None,
                why: None,
                unblocks: false,
            });
        }
    }

    Ok(())
}

fn diff_checks_ruleset(existing: &Value, wanted: &Value) -> Option<String> {
    let mut parts = Vec::new();
    if let Some(base_diff) = diff_standard_shape(existing, wanted) {
        parts.push(base_diff);
    }

    let existing_strict = existing
        .get("rules")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|r| r.get("type").and_then(Value::as_str) == Some("required_status_checks"))
        .filter_map(|r| {
            r.pointer("/parameters/strict_required_status_checks_policy")
                .and_then(Value::as_bool)
        })
        .collect::<Vec<_>>();
    let wanted_strict = wanted
        .get("rules")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|r| r.get("type").and_then(Value::as_str) == Some("required_status_checks"))
        .filter_map(|r| {
            r.pointer("/parameters/strict_required_status_checks_policy")
                .and_then(Value::as_bool)
        })
        .collect::<Vec<_>>();
    if existing_strict != wanted_strict {
        parts.push(format!(
            "strict {} -> {}",
            json!(existing_strict),
            json!(wanted_strict)
        ));
    }

    let extract_checks = |rs: &Value| -> Vec<(String, u64)> {
        let mut out: Vec<(String, u64)> = rs
            .get("rules")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|r| r.get("type").and_then(Value::as_str) == Some("required_status_checks"))
            .flat_map(|r| {
                r.pointer("/parameters/required_status_checks")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
            })
            .filter_map(|c| {
                let ctx = c.get("context").and_then(Value::as_str)?.to_string();
                let id = c.get("integration_id").and_then(Value::as_u64).unwrap_or(0);
                Some((ctx, id))
            })
            .collect();
        out.sort();
        out
    };

    let a_checks = extract_checks(existing);
    let b_checks = extract_checks(wanted);
    if a_checks != b_checks {
        parts.push(format!(
            "checks {} -> {}",
            json!(a_checks),
            json!(b_checks)
        ));
    }

    if parts.is_empty() {
        None
    } else {
        Some(parts.join("; "))
    }
}

async fn find_repo_checks(
    transport: &dyn Transport,
    repo: &str,
    branch: &str,
    guard_ready: bool,
    workflows: &BTreeMap<String, String>,
) -> Result<FoundChecks, TransportError> {
    let unknown = |msg: String| FoundChecks {
        known: false,
        number: None,
        require: Vec::new(),
        excluded: String::new(),
        reports: vec![msg],
    };

    let pulls_resp = transport
        .request(ApiRequest::new(
            Method::Get,
            format!("repos/{repo}/pulls?state=closed&sort=updated&direction=desc&per_page=100"),
        ))
        .await?;
    if !pulls_resp.is_success() {
        let msg = api_error_message(pulls_resp.status, &pulls_resp.body);
        return Ok(unknown(format!(
            "required checks: cannot read the pull requests: {msg}"
        )));
    }

    let pulls: Vec<Value> = pulls_resp.json().unwrap_or_default();
    let last_merged = pulls
        .into_iter()
        .filter(|pr| {
            pr.get("merged_at").is_some_and(|v| !v.is_null())
                && pr.pointer("/base/ref").and_then(Value::as_str) == Some(branch)
                && pr.pointer("/user/login").and_then(Value::as_str) != Some("github-actions[bot]")
        })
        .max_by(|a, b| {
            let ma = a.get("merged_at").and_then(Value::as_str).unwrap_or("");
            let mb = b.get("merged_at").and_then(Value::as_str).unwrap_or("");
            ma.cmp(mb)
        });

    let skipped_prefix = if guard_ready {
        "required checks: skipped for the CI jobs"
    } else {
        "required checks: skipped"
    };

    let Some(last_pr) = last_merged else {
        return Ok(unknown(format!(
            "{skipped_prefix}, no merged pull request to take check names from"
        )));
    };

    let number = last_pr.get("number").and_then(Value::as_u64).unwrap_or(0);
    let sha = last_pr
        .pointer("/head/sha")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    let runs_resp = transport
        .request(ApiRequest::new(
            Method::Get,
            format!("repos/{repo}/commits/{sha}/check-runs?per_page=100"),
        ))
        .await?;
    if !runs_resp.is_success() {
        return Ok(unknown(format!(
            "required checks: cannot read the checks of pull request #{number}"
        )));
    }

    let guard_set: BTreeSet<&str> = GUARD_CHECK_NAMES.iter().copied().collect();
    let checks: Vec<CheckCandidate> = runs_resp
        .json::<Value>()
        .ok()
        .and_then(|v| v.get("check_runs").and_then(Value::as_array).cloned())
        .unwrap_or_default()
        .into_iter()
        .filter(|cr| {
            cr.pointer("/app/slug").and_then(Value::as_str) == Some("github-actions")
                && cr.get("conclusion").and_then(Value::as_str) == Some("success")
        })
        .filter_map(|cr| {
            let name = cr.get("name").and_then(Value::as_str)?.to_string();
            if guard_set.contains(name.as_str()) {
                return None;
            }
            let app_id = cr.pointer("/app/id").and_then(Value::as_u64)?;
            let suite_id = cr.pointer("/check_suite/id").and_then(Value::as_u64)?;
            Some(CheckCandidate {
                name,
                app_id,
                suite_id,
            })
        })
        .collect();

    if checks.is_empty() {
        return Ok(unknown(format!(
            "{skipped_prefix}, no successful GitHub Actions check on pull request #{number}"
        )));
    }

    let wf_runs_resp = transport
        .request(ApiRequest::new(
            Method::Get,
            format!("repos/{repo}/actions/runs?head_sha={sha}&per_page=100"),
        ))
        .await?;
    if !wf_runs_resp.is_success() {
        return Ok(unknown(format!(
            "required checks: cannot read the workflow runs of pull request #{number}"
        )));
    }

    let runs: Vec<WorkflowRunInfo> = wf_runs_resp
        .json::<Value>()
        .ok()
        .and_then(|v| v.get("workflow_runs").and_then(Value::as_array).cloned())
        .unwrap_or_default()
        .into_iter()
        .filter_map(|r| {
            let suite_id = r.get("check_suite_id").and_then(Value::as_u64)?;
            let event = r.get("event").and_then(Value::as_str)?.to_string();
            let raw_path = r.get("path").and_then(Value::as_str)?;
            let path = raw_path.split('@').next().unwrap_or(raw_path).to_string();
            let workflow_id = r.get("workflow_id").and_then(Value::as_u64)?;
            Some(WorkflowRunInfo {
                suite_id,
                event,
                path,
                workflow_id,
            })
        })
        .collect();

    let mut needed_flows: BTreeSet<(String, u64)> = BTreeSet::new();
    for r in &runs {
        if r.event == "pull_request" && checks.iter().any(|c| c.suite_id == r.suite_id) {
            needed_flows.insert((r.path.clone(), r.workflow_id));
        }
    }

    let mut parsed_flows: BTreeMap<String, ParsedWorkflow> = BTreeMap::new();
    for (path, workflow_id) in needed_flows {
        let wf_state_resp = transport
            .request(ApiRequest::new(
                Method::Get,
                format!("repos/{repo}/actions/workflows/{workflow_id}"),
            ))
            .await?;
        if !wf_state_resp.is_success() {
            return Ok(unknown(format!(
                "required checks: cannot read or parse {path}"
            )));
        }
        let state = wf_state_resp
            .json::<Value>()
            .ok()
            .and_then(|v| v.get("state").and_then(Value::as_str).map(ToOwned::to_owned))
            .unwrap_or_default();

        let yaml_text = if let Some(cached) = workflows.get(&path) {
            cached.clone()
        } else {
            match fetch_raw_repo_file(transport, repo, &path).await? {
                RawFileResult::Content(c) => c,
                _ => {
                    return Ok(unknown(format!(
                        "required checks: cannot read or parse {path}"
                    )));
                }
            }
        };

        let Ok(doc) = parse_workflow_yaml(&yaml_text) else {
            return Ok(unknown(format!(
                "required checks: cannot read or parse {path}"
            )));
        };
        parsed_flows.insert(path, ParsedWorkflow { state, doc });
    }

    let mut grouped: BTreeMap<String, Vec<(u64, String, String)>> = BTreeMap::new();
    for c in checks {
        let run = runs.iter().find(|r| r.suite_id == c.suite_id);
        let (event, why) = match run {
            None => (
                String::new(),
                "no workflow run is known for it".to_string(),
            ),
            Some(r) if r.event != "pull_request" => (
                r.event.clone(),
                format!("runs on {}, not on pull_request", r.event),
            ),
            Some(r) => {
                let reason = match parsed_flows.get(&r.path) {
                    Some(flow) => check_exclusion_reason(&c.name, branch, flow),
                    None => "no workflow run is known for it".to_string(),
                };
                (r.event.clone(), reason)
            }
        };
        grouped
            .entry(c.name)
            .or_default()
            .push((c.app_id, event, why));
    }

    let mut require = Vec::new();
    let mut excluded_parts = Vec::new();
    for (name, entries) in grouped {
        if let Some((app_id, _, _)) = entries.iter().find(|(_, _, why)| why.is_empty()) {
            require.push(json!({ "context": name, "integration_id": app_id }));
        } else {
            let pr_entries: Vec<&(u64, String, String)> = entries
                .iter()
                .filter(|(_, ev, _)| ev == "pull_request")
                .collect();
            let chosen: Vec<&str> = if pr_entries.is_empty() {
                entries.iter().map(|(_, _, w)| w.as_str()).collect()
            } else {
                pr_entries.iter().map(|(_, _, w)| w.as_str()).collect()
            };
            let unique: BTreeSet<&str> = chosen.into_iter().collect();
            let reasons: Vec<&str> = unique.into_iter().collect();
            excluded_parts.push(format!("{}: {}", json!(name), reasons.join(", ")));
        }
    }

    let excluded = excluded_parts.join("; ");
    let reports = if excluded.is_empty() {
        Vec::new()
    } else {
        vec![format!("required checks: not required: {excluded}")]
    };

    Ok(FoundChecks {
        known: true,
        number: Some(number),
        require,
        excluded,
        reports,
    })
}

fn value_as_string_list(val: &Value) -> Vec<String> {
    match val {
        Value::Array(arr) => arr
            .iter()
            .filter_map(|v| match v {
                Value::String(s) => Some(s.clone()),
                Value::Bool(b) => Some(b.to_string()),
                Value::Number(n) => Some(n.to_string()),
                _ => None,
            })
            .collect(),
        Value::String(s) => vec![s.clone()],
        Value::Bool(b) => vec![b.to_string()],
        Value::Number(n) => vec![n.to_string()],
        _ => Vec::new(),
    }
}

fn job_is_conditional(jobs: &Map<String, Value>, key: &str, visited: &mut BTreeSet<String>) -> bool {
    if !visited.insert(key.to_string()) {
        return false;
    }
    let Some(job) = jobs.get(key) else {
        return false;
    };
    if job.get("if").is_some_and(|v| !v.is_null()) {
        return true;
    }
    if let Some(needs) = job.get("needs") {
        for dep in value_as_string_list(needs) {
            if job_is_conditional(jobs, &dep, visited) {
                return true;
            }
        }
    }
    false
}

fn check_exclusion_reason(check_name: &str, branch: &str, flow: &ParsedWorkflow) -> String {
    if flow.state != "active" {
        return "its workflow is disabled".to_string();
    }

    let on_val = flow
        .doc
        .get("on")
        .or_else(|| flow.doc.get("true"))
        .unwrap_or(&Value::Null);

    let (has_pr, pr_cfg) = match on_val {
        Value::Object(obj) => (
            obj.contains_key("pull_request"),
            obj.get("pull_request").unwrap_or(&Value::Null),
        ),
        _ => (
            value_as_string_list(on_val)
                .iter()
                .any(|s| s == "pull_request"),
            &Value::Null,
        ),
    };

    if !has_pr {
        return "its workflow has no pull_request trigger now".to_string();
    }

    if let Some(pr_obj) = pr_cfg.as_object() {
        let has_path_or_branch_filter = pr_obj.keys().any(|k| {
            k == "paths"
                || k == "paths-ignore"
                || k == "branches-ignore"
                || (k == "branches" && {
                    let branches = value_as_string_list(&pr_obj["branches"]);
                    !branches.iter().any(|b| b == branch)
                        || branches.iter().any(|b| b.starts_with('!'))
                })
        });
        if has_path_or_branch_filter {
            return "its workflow has a pull_request paths or branches filter".to_string();
        }
        if let Some(types_val) = pr_obj.get("types").filter(|v| !v.is_null()) {
            let types = value_as_string_list(types_val);
            if ["opened", "synchronize", "reopened"]
                .iter()
                .any(|req| !types.iter().any(|t| t == req))
            {
                return "its workflow has a pull_request types filter".to_string();
            }
        }
    }

    let Some(jobs) = flow.doc.get("jobs").and_then(Value::as_object) else {
        return "no job of the workflow has this name".to_string();
    };

    let matches: Vec<(&String, &Value, String)> = jobs
        .iter()
        .filter_map(|(key, val)| {
            let display = val
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or(key)
                .to_string();
            if check_name == display || check_name.starts_with(&format!("{display} (")) {
                Some((key, val, display))
            } else {
                None
            }
        })
        .collect();

    if matches
        .iter()
        .any(|(_, val, _)| val.pointer("/strategy/matrix").is_some_and(|v| !v.is_null()))
    {
        return "its job has a matrix: the check names can change".to_string();
    }

    if matches.is_empty() || matches.iter().all(|(_, _, disp)| disp != check_name) {
        return "no job of the workflow has this name".to_string();
    }

    if matches
        .iter()
        .any(|(_, val, _)| val.get("uses").is_some_and(|v| !v.is_null()))
    {
        return "its job calls a reusable workflow, which is not examined".to_string();
    }

    if matches
        .iter()
        .any(|(key, _, _)| job_is_conditional(jobs, key, &mut BTreeSet::new()))
    {
        return "its job, or a job that it needs, has an if".to_string();
    }

    String::new()
}

/// Native YAML-to-JSON parser for GitHub Actions workflow files.
pub fn parse_workflow_yaml(input: &str) -> Result<Value, String> {
    let yaml: serde_yaml::Value =
        serde_yaml::from_str(input).map_err(|e| format!("YAML parse error: {e}"))?;
    Ok(yaml_to_json(yaml))
}

fn yaml_key_to_string(k: serde_yaml::Value) -> String {
    match k {
        serde_yaml::Value::String(s) => s,
        serde_yaml::Value::Bool(b) => b.to_string(),
        serde_yaml::Value::Number(n) => n.to_string(),
        serde_yaml::Value::Null => "null".to_string(),
        other => serde_yaml::to_string(&other)
            .map(|s| s.trim().to_string())
            .unwrap_or_default(),
    }
}

fn yaml_to_json(v: serde_yaml::Value) -> Value {
    match v {
        serde_yaml::Value::Null => Value::Null,
        serde_yaml::Value::Bool(b) => Value::Bool(b),
        serde_yaml::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Value::Number(i.into())
            } else if let Some(u) = n.as_u64() {
                Value::Number(u.into())
            } else if let Some(f) = n.as_f64() {
                serde_json::Number::from_f64(f)
                    .map(Value::Number)
                    .unwrap_or(Value::Null)
            } else {
                Value::Null
            }
        }
        serde_yaml::Value::String(s) => Value::String(s),
        serde_yaml::Value::Sequence(seq) => Value::Array(seq.into_iter().map(yaml_to_json).collect()),
        serde_yaml::Value::Mapping(map) => {
            let mut obj = serde_json::Map::new();
            for (k, val) in map {
                obj.insert(yaml_key_to_string(k), yaml_to_json(val));
            }
            Value::Object(obj)
        }
        serde_yaml::Value::Tagged(tagged) => yaml_to_json(tagged.value),
    }
}
