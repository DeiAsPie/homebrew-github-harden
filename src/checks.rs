use std::collections::{BTreeMap, BTreeSet};

use serde_json::{json, Map, Value};

use crate::findings::{Finding, FindingKind};
use crate::plan_store::{PlanAction, PlanStore, PlannedAction};
use crate::transport::{
    api_error_message, fetch_raw_repo_file, ApiRequest, Method, RawFileResult, Transport,
    TransportError,
};

pub use crate::plan_store::{GUARD_BRANCH, GUARD_PATH, GUARD_WORKFLOW};
pub const GITHUB_ACTIONS_APP_ID: u64 = 15368;
pub const GUARD_CHECK_NAMES: [&str; 2] = ["guard-noreply-email", "guard-no-write-all"];

#[derive(Debug, Clone)]
pub(crate) struct GuardDiscoveryContext {
    pub repo: String,
    pub default_branch: String,
    pub has_branch: bool,
    pub is_private: bool,
    pub allow_forking: bool,
    pub is_org_owner: bool,
    pub actions_enabled: Option<bool>,
    pub workflows: BTreeMap<String, String>,
    pub workflows_complete: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct PrivacyGuardStatus {
    pub actions_enabled: Option<bool>,
    pub guard_ready: bool,
    pub remove_guard_reason: Option<String>,
    /// The privacy guard pull request action. The caller stores it after the
    /// removal of the guard checks, to keep the plan order.
    pub pending_action: Option<PlannedAction>,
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RequiredCheck {
    pub context: String,
    pub integration_id: u64,
}

#[derive(Debug, Clone)]
pub(crate) struct FoundChecks {
    pub known: bool,
    pub number: Option<u64>,
    pub require: Vec<RequiredCheck>,
    pub excluded: String,
    pub finding_kinds: Vec<FindingKind>,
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

/// Discover privacy-guard workflow state and plan a PR to add it when missing.
pub(crate) async fn plan_privacy_guard(
    transport: &dyn Transport,
    ctx: &GuardDiscoveryContext,
    store: &mut PlanStore,
) -> Result<Option<PrivacyGuardStatus>, TransportError> {
    let repo = &ctx.repo;
    let branch = &ctx.default_branch;
    let mut guard_ready = false;
    let mut remove_guard_reason: Option<String> = None;
    let mut pending_action: Option<PlannedAction> = None;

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
                store.add_finding(Finding::for_repository(
                    repo,
                    "privacy guard: no commit yet: run this again after the first push",
                ));
            } else {
                store.add_finding(Finding::for_repository(repo, "privacy guard: not added, cannot read the Actions setting"));
            }
            store.add_finding(Finding::for_repository(
                repo,
                format!("required checks: cannot read the Actions setting: {msg}"),
            ));
            return Ok(None);
        }
    }

    if !ctx.has_branch {
        store.add_finding(Finding::for_repository(
            repo,
            "privacy guard: no commit yet: run this again after the first push",
        ));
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
                        store.add_finding(Finding::for_repository(
                            repo,
                            format!(
                                "privacy guard: {GUARD_PATH} on {branch} differs from the wanted text: compare it, then update it (the guard fails a pull request that changes it: remove its two required checks first): https://github.com/{repo}/blob/{branch}/{GUARD_PATH}"
                            ),
                        ));
                    } else if state == "active" {
                        guard_ready = true;
                    } else if state.is_empty() {
                        store.add_finding(Finding::for_repository(
                            repo,
                            format!("privacy guard: cannot read the state of the workflow {GUARD_PATH}"),
                        ));
                    }

                    if !state.is_empty() && state != "active" {
                        why = "is disabled".to_string();
                        store.add_finding(Finding::for_repository(
                            repo,
                            format!(
                                "privacy guard: the workflow is disabled: enable it, then run again: https://github.com/{repo}/actions/workflows/privacy-guard.yml"
                            ),
                        ));
                    }

                    if !why.is_empty() {
                        remove_guard_reason = Some(format!("on {branch} {why}"));
                    }
                } else if let Some(err) = guard_read_err {
                    store.add_finding(Finding::for_repository(repo, format!("privacy guard: cannot read {GUARD_PATH}: {err}")));
                } else {
                    remove_guard_reason = Some(format!("on {branch} is missing"));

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
                            store.add_finding(Finding::for_repository(
                                repo,
                                format!("privacy guard: cannot read the pull requests: {msg}"),
                            ));
                        } else {
                            let pr_num = pulls_resp
                                .json::<Vec<Value>>()
                                .ok()
                                .and_then(|arr| arr.first().and_then(|v| v.get("number")).and_then(Value::as_u64));
                            if let Some(num) = pr_num {
                                store.add_finding(Finding::for_repository(
                                    repo,
                                    format!(
                                        "privacy guard: pull request #{num} is open: merge it, then run again: https://github.com/{repo}/pull/{num}"
                                    ),
                                ));
                            } else {
                                pending_action = Some(PlannedAction {
                                    action: PlanAction::PrivacyGuard {
                                        base_branch: branch.clone(),
                                        workflow_path: GUARD_PATH.to_string(),
                                        branch_name: GUARD_BRANCH.to_string(),
                                        workflow_content: GUARD_WORKFLOW.to_string(),
                                    },
                                    repo: repo.to_string(),
                                    text: format!("privacy guard: add {GUARD_PATH} with a pull request"),
                                    undo: None,
                                    why: None,
                                });
                            }
                        }
                    }
                }
            }
            Some(false) => {
                remove_guard_reason = Some("cannot run, Actions is off".to_string());
                store.add_finding(Finding::for_repository(repo, "privacy guard: not added, Actions is off"));
            }
            None => {
                store.add_finding(Finding::for_repository(repo, "privacy guard: not added, cannot read the Actions setting"));
            }
        }
    }

    Ok(Some(PrivacyGuardStatus {
        actions_enabled,
        guard_ready,
        remove_guard_reason,
        pending_action,
    }))
}

/// Discover required status check names from the latest merged pull request.
pub(crate) async fn find_repo_checks(
    transport: &dyn Transport,
    repo: &str,
    branch: &str,
    guard_ready: bool,
    workflows: &BTreeMap<String, String>,
) -> Result<FoundChecks, TransportError> {
    let unknown = |kind: FindingKind| FoundChecks {
        known: false,
        number: None,
        require: Vec::new(),
        excluded: String::new(),
        finding_kinds: vec![kind],
    };
    let skipped = |reason: String| FindingKind::RequiredChecksSkipped {
        ci_jobs_only: guard_ready,
        reason,
    };

    let pulls_resp = transport
        .request(ApiRequest::new(
            Method::Get,
            format!("repos/{repo}/pulls?state=closed&sort=updated&direction=desc&per_page=100"),
        ))
        .await?;
    if !pulls_resp.is_success() {
        let msg = api_error_message(pulls_resp.status, &pulls_resp.body);
        return Ok(unknown(FindingKind::FreeText(format!(
            "required checks: cannot read the pull requests: {msg}"
        ))));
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

    let Some(last_pr) = last_merged else {
        return Ok(unknown(skipped(
            "no merged pull request to take check names from".to_string(),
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
        return Ok(unknown(FindingKind::FreeText(format!(
            "required checks: cannot read the checks of pull request #{number}"
        ))));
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
        return Ok(unknown(skipped(format!(
            "no successful GitHub Actions check on pull request #{number}"
        ))));
    }

    let wf_runs_resp = transport
        .request(ApiRequest::new(
            Method::Get,
            format!("repos/{repo}/actions/runs?head_sha={sha}&per_page=100"),
        ))
        .await?;
    if !wf_runs_resp.is_success() {
        return Ok(unknown(FindingKind::FreeText(format!(
            "required checks: cannot read the workflow runs of pull request #{number}"
        ))));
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
            return Ok(unknown(FindingKind::FreeText(format!(
                "required checks: cannot read or parse {path}"
            ))));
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
                    return Ok(unknown(FindingKind::FreeText(format!(
                        "required checks: cannot read or parse {path}"
                    ))));
                }
            }
        };

        let Ok(doc) = parse_workflow_yaml(&yaml_text) else {
            return Ok(unknown(FindingKind::FreeText(format!(
                "required checks: cannot read or parse {path}"
            ))));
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
            require.push(RequiredCheck {
                context: name,
                integration_id: *app_id,
            });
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
    let finding_kinds = if excluded.is_empty() {
        Vec::new()
    } else {
        vec![FindingKind::RequiredChecksNotRequired {
            excluded: excluded.clone(),
        }]
    };

    Ok(FoundChecks {
        known: true,
        number: Some(number),
        require,
        excluded,
        finding_kinds,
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
