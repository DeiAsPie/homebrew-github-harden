use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::Semaphore;

mod fetcher;

use self::fetcher::{fetch_repo_files, FetchedRepoFiles};
use crate::checks::{plan_repo_checks, ChecksContext};
use crate::plan_store::{MergeSettings, PlanAction, PlanStore, PlannedAction};
use crate::rulesets::{plan_repo_rulesets, RulesetContext};
use crate::transport::{
    api_error_message, ApiRequest, ApiResponse, CommandOutput, Method, Transport, TransportError,
};

pub const DEFAULT_MAX_CONCURRENT_REPOS: usize = 6;
pub const DEFAULT_MAX_IN_FLIGHT_HTTP: usize = 16;

#[derive(Debug, Clone)]
pub struct InspectorConfig {
    pub max_concurrent_repos: usize,
    pub max_in_flight_http: usize,
    pub account_login: Option<String>,
    pub non_interactive: bool,
}

impl Default for InspectorConfig {
    fn default() -> Self {
        Self {
            max_concurrent_repos: DEFAULT_MAX_CONCURRENT_REPOS,
            max_in_flight_http: DEFAULT_MAX_IN_FLIGHT_HTTP,
            account_login: None,
            non_interactive: true,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct AuditResult {
    pub store: PlanStore,
    pub scanned_repos: Vec<String>,
}

struct BoundedTransport<'a> {
    inner: &'a dyn Transport,
    http_sem: Arc<Semaphore>,
}

#[async_trait]
impl Transport for BoundedTransport<'_> {
    async fn request(&self, req: ApiRequest) -> Result<ApiResponse, TransportError> {
        let _permit = self
            .http_sem
            .acquire()
            .await
            .map_err(|_| TransportError::Other("http semaphore closed".to_string()))?;
        self.inner.request(req).await
    }

    async fn run_command(
        &self,
        program: &str,
        args: &[&str],
        env: &[(&str, &str)],
        clear_env: &[&str],
    ) -> Result<CommandOutput, TransportError> {
        self.inner.run_command(program, args, env, clear_env).await
    }

    fn env_var(&self, name: &str) -> Option<String> {
        self.inner.env_var(name)
    }

    fn home_dir(&self) -> std::path::PathBuf {
        self.inner.home_dir()
    }

    async fn read_file(&self, path: &Path) -> Result<String, TransportError> {
        self.inner.read_file(path).await
    }

    async fn write_file(&self, path: &Path, contents: &str) -> Result<(), TransportError> {
        self.inner.write_file(path, contents).await
    }

    fn is_interactive(&self) -> bool {
        self.inner.is_interactive()
    }

    async fn prompt(&self, message: &str) -> Result<String, TransportError> {
        self.inner.prompt(message).await
    }

    async fn confirm(&self, message: &str) -> Result<bool, TransportError> {
        self.inner.confirm(message).await
    }
}

#[derive(Debug, Default)]
struct RepoOutcome {
    repo: String,
    store: PlanStore,
}

impl RepoOutcome {
    fn add_action(&mut self, planned: PlannedAction) {
        self.store.add_action(planned);
    }

    fn add_report(&mut self, msg: impl Into<String>) {
        self.store.add_report(&self.repo, &msg.into());
    }
}

pub struct RepoInspector {
    config: InspectorConfig,
}

impl RepoInspector {
    pub fn new(config: InspectorConfig) -> Self {
        Self { config }
    }

    /// Inspect all repositories concurrently using bounded repo and HTTP semaphores,
    /// then merge findings in deterministic sorted repository order.
    pub async fn inspect_repos(
        &self,
        transport: &dyn Transport,
        repos: &[String],
    ) -> Result<AuditResult, TransportError> {
        let mut sorted_repos = repos.to_vec();
        sorted_repos.sort_by_key(|r| (r.to_lowercase(), r.clone()));
        sorted_repos.dedup();

        let repo_sem = Arc::new(Semaphore::new(self.config.max_concurrent_repos.max(1)));
        let http_sem = Arc::new(Semaphore::new(self.config.max_in_flight_http.max(1)));
        let bounded = BoundedTransport {
            inner: transport,
            http_sem,
        };

        let mut outcomes: BTreeMap<(String, String), RepoOutcome> = BTreeMap::new();
        tokio_scoped_inspect(&bounded, &repo_sem, &self.config, &sorted_repos, &mut outcomes).await?;

        let mut store = PlanStore::new();
        for (_key, outcome) in outcomes {
            store.merge(outcome.store);
        }

        Ok(AuditResult {
            store,
            scanned_repos: sorted_repos,
        })
    }
}

async fn tokio_scoped_inspect(
    transport: &BoundedTransport<'_>,
    repo_sem: &Arc<Semaphore>,
    config: &InspectorConfig,
    repos: &[String],
    outcomes: &mut BTreeMap<(String, String), RepoOutcome>,
) -> Result<(), TransportError> {
    // Use futures via tokio::join! / JoinSet-style bounded concurrency without requiring 'static
    // by driving tasks concurrently on the current task with JoinSet-like polling or FuturesUnordered.
    // Since tokio::task::JoinSet requires 'static, we can use futures::stream::FuturesUnordered or
    // tokio::sync::mpsc + manual futures? Wait: we don't have `futures` in Cargo.toml, only `tokio`!
    // Let's check: with `tokio`, we can drive a vector of pinned futures or use `tokio::select!`?
    // Even simpler: `std::future::Future` + `tokio::sync::mpsc`? No, without `futures` crate we can
    // poll a batch of `JoinHandle`s if `Transport` is `Arc`, OR we can run `inspect_one_repo` in batches
    // or use a tiny `FuturesUnordered`-free poll loop!
    // Actually, let's write a small `poll_fn` helper over `Vec<Pin<Box<dyn Future<...> + Send + '_>>>`!
    let mut futs = Vec::with_capacity(repos.len());
    for repo in repos {
        let sem = Arc::clone(repo_sem);
        let repo_name = repo.clone();
        futs.push(Box::pin(async move {
            let _permit = sem
                .acquire()
                .await
                .map_err(|_| TransportError::Other("repo semaphore closed".to_string()))?;
            inspect_single_repo(transport, config, &repo_name).await
        }));
    }

    let results = join_all_bounded(futs).await;
    for res in results {
        let outcome = res?;
        outcomes.insert((outcome.repo.to_lowercase(), outcome.repo.clone()), outcome);
    }
    Ok(())
}

async fn join_all_bounded<F, T>(mut futs: Vec<std::pin::Pin<Box<F>>>) -> Vec<T>
where
    F: std::future::Future<Output = T> + ?Sized,
{
    use std::task::Poll;

    let mut results: Vec<Option<T>> = (0..futs.len()).map(|_| None).collect();
    let mut remaining = futs.len();

    std::future::poll_fn(|cx| {
        for (idx, fut) in futs.iter_mut().enumerate() {
            if results[idx].is_some() {
                continue;
            }
            if let Poll::Ready(val) = fut.as_mut().poll(cx) {
                results[idx] = Some(val);
                remaining -= 1;
            }
        }
        if remaining == 0 {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;

    results.into_iter().map(|r| r.expect("completed")).collect()
}

async fn inspect_single_repo(
    transport: &dyn Transport,
    config: &InspectorConfig,
    full_name: &str,
) -> Result<RepoOutcome, TransportError> {
    let mut outcome = RepoOutcome {
        repo: full_name.to_string(),
        ..Default::default()
    };

    let repo_resp = transport
        .request(ApiRequest::new(Method::Get, format!("repos/{full_name}")))
        .await?;
    if !repo_resp.is_success() {
        let msg = api_error_message(repo_resp.status, &repo_resp.body);
        outcome.add_report(format!("cannot read this repository: {msg}"));
        return Ok(outcome);
    }

    let repo: Value = repo_resp.json()?;
    if repo.get("archived").and_then(Value::as_bool) == Some(true) {
        outcome.add_report("archived: GitHub makes it read only");
        return Ok(outcome);
    }
    if repo.pointer("/permissions/admin").and_then(Value::as_bool) != Some(true) {
        outcome.add_report("no admin right: ask an organisation owner. No change is possible.");
        return Ok(outcome);
    }

    let default_branch = repo
        .get("default_branch")
        .and_then(Value::as_str)
        .unwrap_or("main");
    let is_private = repo.get("private").and_then(Value::as_bool) == Some(true);
    let owner_type = repo
        .pointer("/owner/type")
        .and_then(Value::as_str)
        .unwrap_or("User");
    let is_org_owner = owner_type == "Organization";

    let merge_diff = MergeSettings::default().diff_against(&repo);

    if !is_private
        && repo
            .pointer("/security_and_analysis/secret_scanning_push_protection/status")
            .and_then(Value::as_str)
            != Some("enabled")
    {
        outcome.add_action(PlannedAction {
            action: PlanAction::LowRiskHttp {
                method: Method::Patch,
                path: format!("repos/{full_name}"),
                body: Some(push_protection_body()),
                priority: 0,
            },
            repo: full_name.to_string(),
            text: "secret scanning push protection -> enabled".to_string(),
            undo: None,
            why: None,
        });
    }

    let fork_path = if is_private {
        format!("repos/{full_name}/actions/permissions/fork-pr-workflows-private-repos")
    } else {
        format!("repos/{full_name}/actions/permissions/fork-pr-contributor-approval")
    };

    let (
        files_res,
        actions_res,
        wf_token_res,
        fork_res,
        envs_res,
        hash_res,
        immutable_res,
        alerts_res,
        fixes_res,
        pvr_res,
        scan_res,
    ) = tokio::join!(
        fetch_repo_files(transport, full_name, default_branch, is_private, is_org_owner),
        transport.request(ApiRequest::new(
            Method::Get,
            format!("repos/{full_name}/actions/permissions")
        )),
        transport.request(ApiRequest::new(
            Method::Get,
            format!("repos/{full_name}/actions/permissions/workflow")
        )),
        transport.request(ApiRequest::new(Method::Get, fork_path.clone())),
        transport.request(ApiRequest::new(
            Method::Get,
            format!("repos/{full_name}/environments?per_page=100")
        )),
        transport.request(ApiRequest::new(
            Method::Get,
            format!("repos/{full_name}/hash-algorithm")
        )),
        transport.request(ApiRequest::new(
            Method::Get,
            format!("repos/{full_name}/immutable-releases")
        )),
        transport.request(ApiRequest::new(
            Method::Get,
            format!("repos/{full_name}/vulnerability-alerts")
        )),
        transport.request(ApiRequest::new(
            Method::Get,
            format!("repos/{full_name}/automated-security-fixes")
        )),
        async {
            if is_private {
                Ok(None)
            } else {
                transport
                    .request(ApiRequest::new(
                        Method::Get,
                        format!("repos/{full_name}/private-vulnerability-reporting"),
                    ))
                    .await
                    .map(Some)
            }
        },
        async {
            if is_private {
                Ok(None)
            } else {
                transport
                    .request(ApiRequest::new(
                        Method::Get,
                        format!("repos/{full_name}/code-scanning/default-setup"),
                    ))
                    .await
                    .map(Some)
            }
        }
    );

    let files = files_res?;
    let actions_resp = actions_res?;
    let wf_token_resp = wf_token_res?;
    let fork_resp = fork_res?;
    let envs_resp = envs_res?;
    let hash_resp = hash_res?;
    let immutable_resp = immutable_res?;
    let alerts_resp = alerts_res?;
    let fixes_resp = fixes_res?;
    let pvr_resp = pvr_res?;
    let scan_resp = scan_res?;

    apply_actions_permissions(full_name, &actions_resp, &mut outcome);
    apply_workflow_token(full_name, &wf_token_resp, &mut outcome);
    apply_fork_approval(full_name, is_private, &fork_path, &fork_resp, &mut outcome);

    let deploy_found = apply_workflow_checks(full_name, &files, &mut outcome);
    apply_environments(
        transport,
        config,
        full_name,
        default_branch,
        is_org_owner,
        deploy_found,
        &envs_resp,
        &mut outcome,
    )
    .await?;

    if hash_resp.is_success() {
        if let Ok(val) = hash_resp.json::<Value>() {
            if let Some(alg) = val.get("hash_algorithm").and_then(Value::as_str) {
                if alg != "sha256" {
                    outcome.add_report(format!(
                        "git hash algorithm is {alg}, not sha256: GitHub cannot convert it; make a new repository with hash_algorithm=sha256 to move"
                    ));
                }
            }
        }
    }

    apply_enabled_toggle(
        full_name,
        &immutable_resp,
        &mut outcome,
        &IMMUTABLE_RELEASES_SPEC,
    );
    apply_vulnerability_alerts(full_name, &alerts_resp, &mut outcome);
    apply_enabled_toggle(
        full_name,
        &fixes_resp,
        &mut outcome,
        &AUTOMATED_SECURITY_FIXES_SPEC,
    );
    apply_file_reports(full_name, is_private, is_org_owner, &files, &mut outcome);

    if let Some(ref pvr) = pvr_resp {
        apply_enabled_toggle(full_name, pvr, &mut outcome, &PVR_SPEC);
    }
    if let Some(ref scan) = scan_resp {
        apply_code_scanning(full_name, scan, &mut outcome);
    }

    let is_fork = repo.get("fork").and_then(Value::as_bool) == Some(true);
    let allow_forking = repo
        .get("allow_forking")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let approvals = if is_org_owner { 1 } else { 0 };
    let require_codeowner_review = is_org_owner
        && files
            .codeowners
            .as_ref()
            .is_some_and(|(_, text)| codeowners_protects_workflows(text));

    let ruleset_ctx = RulesetContext {
        repo: full_name.to_string(),
        default_branch: default_branch.to_string(),
        has_branch: files.has_branch,
        is_fork,
        approvals,
        require_codeowner_review,
    };
    let ruleset_outcome =
        plan_repo_rulesets(transport, &ruleset_ctx, &mut outcome.store).await?;
    if !ruleset_outcome.can_continue {
        return Ok(outcome);
    }

    if !is_fork {
        let actions_enabled = if actions_resp.is_success() {
            actions_resp
                .json::<Value>()
                .ok()
                .and_then(|v| v.get("enabled").and_then(Value::as_bool))
        } else {
            None
        };
        let workflows = files
            .workflows
            .iter()
            .map(|(name, text)| {
                let key = if name.starts_with(".github/workflows/") {
                    name.clone()
                } else {
                    format!(".github/workflows/{name}")
                };
                (key, text.clone())
            })
            .collect();
        let checks_ctx = ChecksContext {
            repo: full_name.to_string(),
            default_branch: default_branch.to_string(),
            has_branch: files.has_branch,
            is_private,
            allow_forking,
            is_org_owner,
            actions_enabled,
            rulesets: ruleset_outcome.rulesets,
            workflows,
            workflows_complete: !files.is_empty_repo && files.errors.is_empty(),
        };
        plan_repo_checks(transport, &checks_ctx, &mut outcome.store).await?;
    }

    outcome.store.plan_merge(
        full_name,
        merge_diff.as_deref(),
        ruleset_outcome.blocked_by.as_deref(),
    );

    Ok(outcome)
}

fn apply_actions_permissions(full_name: &str, resp: &ApiResponse, outcome: &mut RepoOutcome) {
    if !resp.is_success() {
        let msg = api_error_message(resp.status, &resp.body);
        outcome.add_report(format!("cannot read the Actions setting (SHA pins): {msg}"));
        return;
    }
    let Ok(val) = resp.json::<Value>() else {
        return;
    };
    let enabled = val.get("enabled").and_then(Value::as_bool) == Some(true);
    let sha_req = val
        .get("sha_pinning_required")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if enabled && !sha_req {
        let mut body = json!({ "enabled": true, "sha_pinning_required": true });
        if let Some(allowed) = val.get("allowed_actions") {
            body["allowed_actions"] = allowed.clone();
        }
        outcome.add_action(PlannedAction {
            action: PlanAction::OwnHttp {
                method: Method::Put,
                path: format!("repos/{full_name}/actions/permissions"),
                body: Some(body),
                priority: 4,
            },
            repo: full_name.to_string(),
            text: "Actions: require full commit SHA pins (sha_pinning_required false -> true)"
                .to_string(),
            undo: Some(format!(
                "gh api --method PUT repos/{full_name}/actions/permissions --field enabled=true --field sha_pinning_required=false"
            )),
            why: None,
        });
    }
}

/// Default GitHub Actions workflow token permissions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkflowPermissions {
    pub default_workflow_permissions: String,
    pub can_approve_pull_request_reviews: bool,
}

impl Default for WorkflowPermissions {
    fn default() -> Self {
        Self {
            default_workflow_permissions: "read".to_string(),
            can_approve_pull_request_reviews: false,
        }
    }
}

/// Secret scanning and push protection payload.
pub fn push_protection_body() -> Value {
    json!({
        "security_and_analysis": {
            "secret_scanning": { "status": "enabled" },
            "secret_scanning_push_protection": { "status": "enabled" }
        }
    })
}

pub(crate) fn plan_workflow_token_action(
    target: &str,
    path: String,
    val: &Value,
    priority: u32,
    default_perm_fallback: &str,
    why: Option<String>,
) -> Option<PlannedAction> {
    let want = serde_json::to_value(WorkflowPermissions::default()).expect("WorkflowPermissions");
    let mut diffs = Vec::new();
    if let Some(obj) = want.as_object() {
        for (k, expected) in obj {
            let actual = val.get(k);
            if actual != Some(expected) {
                let actual_str = actual
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "null".to_string());
                diffs.push(format!("{k} {actual_str} -> {expected}"));
            }
        }
    }
    if diffs.is_empty() {
        return None;
    }
    let cur_perm = val
        .get("default_workflow_permissions")
        .and_then(Value::as_str)
        .unwrap_or(default_perm_fallback);
    let cur_approve = val
        .get("can_approve_pull_request_reviews")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    Some(PlannedAction {
        action: PlanAction::LowRiskHttp {
            method: Method::Put,
            path: path.clone(),
            body: Some(want),
            priority,
        },
        repo: target.to_string(),
        text: format!("workflow token: {}", diffs.join(", ")),
        undo: Some(format!(
            "gh api --method PUT {path} --field default_workflow_permissions={cur_perm} --field can_approve_pull_request_reviews={cur_approve}"
        )),
        why,
    })
}

fn apply_workflow_token(full_name: &str, resp: &ApiResponse, outcome: &mut RepoOutcome) {
    if !resp.is_success() {
        let msg = api_error_message(resp.status, &resp.body);
        outcome.add_report(format!(
            "cannot read the workflow token setting: {msg}. An organisation owner may need to change it."
        ));
        return;
    }
    let Ok(val) = resp.json::<Value>() else {
        return;
    };
    if let Some(action) = plan_workflow_token_action(
        full_name,
        format!("repos/{full_name}/actions/permissions/workflow"),
        &val,
        8,
        "read",
        None,
    ) {
        outcome.add_action(action);
    }
}

fn apply_fork_approval(
    full_name: &str,
    is_private: bool,
    path: &str,
    resp: &ApiResponse,
    outcome: &mut RepoOutcome,
) {
    if !resp.is_success() {
        let msg = api_error_message(resp.status, &resp.body);
        outcome.add_report(format!(
            "cannot read the setting for workflows from fork pull requests: {msg}"
        ));
        return;
    }
    let Ok(val) = resp.json::<Value>() else {
        return;
    };
    if is_private {
        if val
            .get("run_workflows_from_fork_pull_requests")
            .and_then(Value::as_bool)
            != Some(true)
        {
            return;
        }
        let want = json!({
            "run_workflows_from_fork_pull_requests": false,
            "send_write_tokens_to_workflows": false,
            "send_secrets_and_variables": false,
            "require_approval_for_fork_pr_workflows": true
        });
        let fields = val
            .as_object()
            .map(|obj| {
                obj.iter()
                    .map(|(k, v)| format!(" --field {k}={v}"))
                    .collect::<String>()
            })
            .unwrap_or_default();
        outcome.add_action(PlannedAction {
            action: PlanAction::LowRiskHttp {
                method: Method::Put,
                path: path.to_string(),
                body: Some(want),
                priority: 0,
            },
            repo: full_name.to_string(),
            text: "workflows from fork pull requests (private repository): never run".to_string(),
            undo: Some(format!("gh api --method PUT {path}{fields}")),
            why: None,
        });
    } else {
        let cur = val
            .get("approval_policy")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        if cur == "all_external_contributors" {
            return;
        }
        outcome.add_action(PlannedAction {
            action: PlanAction::LowRiskHttp {
                method: Method::Put,
                path: path.to_string(),
                body: Some(json!({ "approval_policy": "all_external_contributors" })),
                priority: 0,
            },
            repo: full_name.to_string(),
            text: format!(
                "workflows from fork pull requests: approval {cur} -> all_external_contributors"
            ),
            undo: Some(format!(
                "gh api --method PUT {path} --field approval_policy={cur}"
            )),
            why: None,
        });
    }
}

fn apply_workflow_checks(
    _full_name: &str,
    files: &FetchedRepoFiles,
    outcome: &mut RepoOutcome,
) -> bool {
    let mut deploy_found = false;
    for (name, text) in &files.workflows {
        let is_deploy_name = name.to_ascii_lowercase().contains("deploy")
            || text
                .lines()
                .any(|line| {
                    let lower = line.to_ascii_lowercase();
                    lower.starts_with("name:") && lower.contains("deploy")
                });
        if !is_deploy_name {
            continue;
        }
        deploy_found = true;
        if !workflow_has_environment_key(text) {
            outcome.add_report(format!(
                "workflow {name} deploys without an environment key: the environment rules do not apply"
            ));
        }
    }
    deploy_found
}

fn workflow_has_environment_key(text: &str) -> bool {
    let mut prev_empty_env = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if prev_empty_env && (trimmed.starts_with("name:") || trimmed.starts_with("url:")) {
            return true;
        }
        if let Some(rest) = trimmed.strip_prefix("environment:") {
            let rest = rest.trim();
            if !rest.is_empty() && !rest.starts_with('#') {
                return true;
            }
            prev_empty_env = true;
        } else {
            prev_empty_env = false;
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
async fn apply_environments(
    transport: &dyn Transport,
    config: &InspectorConfig,
    full_name: &str,
    default_branch: &str,
    is_org_owner: bool,
    deploy_found: bool,
    envs_resp: &ApiResponse,
    outcome: &mut RepoOutcome,
) -> Result<(), TransportError> {
    if !envs_resp.is_success() {
        let msg = api_error_message(envs_resp.status, &envs_resp.body);
        let lower = msg.to_ascii_lowercase();
        if lower.contains("upgrade") || lower.contains("plan") || lower.contains("billing") {
            outcome.add_report(
                "this plan gives no environment protection on this private repository (GitHub Pro, Team or a public repository is necessary)",
            );
        } else {
            outcome.add_report(format!("cannot read the environments: {msg}"));
        }
        return Ok(());
    }

    let Ok(val) = envs_resp.json::<Value>() else {
        return Ok(());
    };
    let Some(envs) = val.get("environments").and_then(Value::as_array) else {
        return Ok(());
    };

    let mut prod_found = false;
    for env in envs {
        let Some(name) = env.get("name").and_then(Value::as_str) else {
            continue;
        };
        if !is_prod_env_name(name) {
            continue;
        }
        prod_found = true;
        let path = format!("repos/{full_name}/environments/{name}");
        let custom = env
            .pointer("/deployment_branch_policy/custom_branch_policies")
            .and_then(Value::as_bool)
            == Some(true)
            && env
                .pointer("/deployment_branch_policy/protected_branches")
                .and_then(Value::as_bool)
                == Some(false);

        let rules = env
            .get("protection_rules")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        let mut want_rev: Vec<Value> = rules
            .iter()
            .filter(|r| r.get("type").and_then(Value::as_str) == Some("required_reviewers"))
            .flat_map(|r| {
                r.get("reviewers")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(|rev| {
                        let rev_type = rev.get("type").and_then(Value::as_str)?;
                        let id = rev.pointer("/reviewer/id")?.as_u64()?;
                        Some(json!({ "type": rev_type, "id": id }))
                    })
            })
            .collect();

        let has_rev = !want_rev.is_empty();
        let mut added_rev = false;
        if !has_rev {
            if let Some(ref login) = config.account_login {
                let user_resp = transport
                    .request(ApiRequest::new(Method::Get, format!("users/{login}")))
                    .await?;
                if user_resp.is_success() {
                    if let Ok(u) = user_resp.json::<Value>() {
                        if let Some(id) = u.get("id").and_then(Value::as_u64) {
                            want_rev.push(json!({ "type": "User", "id": id }));
                            added_rev = true;
                        }
                    }
                } else {
                    outcome.add_report(format!("production reviewer: no GitHub user \"{login}\""));
                }
            }
        }

        let policies: Vec<String> = if custom {
            let pol_resp = transport
                .request(ApiRequest::new(
                    Method::Get,
                    format!("{path}/deployment-branch-policies"),
                ))
                .await?;
            if pol_resp.is_success() {
                pol_resp
                    .json::<Value>()
                    .ok()
                    .and_then(|v| v.get("branch_policies").and_then(Value::as_array).cloned())
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|p| p.get("type").and_then(Value::as_str) != Some("tag"))
                    .filter_map(|p| p.get("name").and_then(Value::as_str).map(ToOwned::to_owned))
                    .collect()
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };

        let prevent = is_org_owner && want_rev.len() >= 2;
        let bypass_ok = env.get("can_admins_bypass").and_then(Value::as_bool) == Some(false);
        let self_ok = rules.iter().any(|r| {
            r.get("type").and_then(Value::as_str) == Some("required_reviewers")
                && (r.get("prevent_self_review").and_then(Value::as_bool) == Some(true)
                    || !prevent)
        });

        if !custom || added_rev || !self_ok || !bypass_ok {
            let wait_timer = rules
                .iter()
                .find(|r| r.get("type").and_then(Value::as_str) == Some("wait_timer"))
                .and_then(|r| r.get("wait_timer").and_then(Value::as_u64))
                .unwrap_or(0);
            let existing_prevent = rules
                .iter()
                .any(|r| r.get("prevent_self_review").and_then(Value::as_bool) == Some(true));
            let body = json!({
                "wait_timer": wait_timer,
                "can_admins_bypass": false,
                "prevent_self_review": prevent || existing_prevent,
                "reviewers": want_rev,
                "deployment_branch_policy": {
                    "protected_branches": false,
                    "custom_branch_policies": true
                }
            });
            outcome.add_action(PlannedAction {
                action: PlanAction::UpdateProductionEnvironment {
                    method: Method::Put,
                    path: path.clone(),
                    body,
                },
                repo: full_name.to_string(),
                text: format!(
                    "environment {name}: reviewers, prevent_self_review {prevent}, admins cannot bypass, branch policy"
                ),
                undo: None,
                why: None,
            });
        }

        if !policies.iter().any(|p| p == default_branch) {
            outcome.add_action(PlannedAction {
                action: PlanAction::UpdateProductionEnvironment {
                    method: Method::Post,
                    path: format!("{path}/deployment-branch-policies"),
                    body: json!({ "name": default_branch, "type": "branch" }),
                },
                repo: full_name.to_string(),
                text: format!("environment {name}: deploy only from {default_branch}"),
                undo: None,
                why: None,
            });
        }

        let extra: Vec<&str> = policies
            .iter()
            .map(String::as_str)
            .filter(|p| *p != default_branch)
            .collect();
        if !extra.is_empty() {
            outcome.add_report(format!(
                "environment {name} also allows deploys from {}: remove them at https://github.com/{full_name}/settings/environments",
                extra.join(", ")
            ));
        }
    }

    if !prod_found && deploy_found {
        outcome.add_report(
            "no production environment (name prod or production): create one, so a deploy needs approval",
        );
    }

    Ok(())
}

fn is_prod_env_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "prod" || lower == "production" || lower.contains("prod")
}

struct EnabledToggleSpec<'a> {
    setting_label: &'a str,
    endpoint: &'a str,
    priority: u32,
    is_own: bool,
    text: &'a str,
    undo_suffix: &'a str,
}

const IMMUTABLE_RELEASES_SPEC: EnabledToggleSpec<'_> = EnabledToggleSpec {
    setting_label: "release immutability",
    endpoint: "immutable-releases",
    priority: 5,
    is_own: true,
    text: "Releases: enable release immutability",
    undo_suffix: " # a release published meanwhile stays locked",
};

const AUTOMATED_SECURITY_FIXES_SPEC: EnabledToggleSpec<'_> = EnabledToggleSpec {
    setting_label: "Dependabot security updates",
    endpoint: "automated-security-fixes",
    priority: 0,
    is_own: false,
    text: "Dependabot security updates: enable",
    undo_suffix: "",
};

const PVR_SPEC: EnabledToggleSpec<'_> = EnabledToggleSpec {
    setting_label: "private vulnerability reporting",
    endpoint: "private-vulnerability-reporting",
    priority: 0,
    is_own: false,
    text: "Private vulnerability reporting: enable",
    undo_suffix: "",
};

fn apply_enabled_toggle(
    full_name: &str,
    resp: &ApiResponse,
    outcome: &mut RepoOutcome,
    spec: &EnabledToggleSpec<'_>,
) {
    if !resp.is_success() {
        let msg = api_error_message(resp.status, &resp.body);
        outcome.add_report(format!(
            "cannot read the {} setting: {msg}",
            spec.setting_label
        ));
        return;
    }
    if resp
        .json::<Value>()
        .ok()
        .and_then(|v| v.get("enabled").and_then(Value::as_bool))
        != Some(true)
    {
        let path = format!("repos/{full_name}/{}", spec.endpoint);
        let action = if spec.is_own {
            PlanAction::OwnHttp {
                method: Method::Put,
                path,
                body: None,
                priority: spec.priority,
            }
        } else {
            PlanAction::LowRiskHttp {
                method: Method::Put,
                path,
                body: None,
                priority: spec.priority,
            }
        };
        outcome.add_action(PlannedAction {
            action,
            repo: full_name.to_string(),
            text: spec.text.to_string(),
            undo: Some(format!(
                "gh api --method DELETE repos/{full_name}/{}{}",
                spec.endpoint, spec.undo_suffix
            )),
            why: None,
        });
    }
}

fn apply_vulnerability_alerts(full_name: &str, resp: &ApiResponse, outcome: &mut RepoOutcome) {
    if resp.is_success() {
        return;
    }
    if resp.status == 404 {
        outcome.add_action(PlannedAction {
            action: PlanAction::LowRiskHttp {
                method: Method::Put,
                path: format!("repos/{full_name}/vulnerability-alerts"),
                body: None,
                priority: 0,
            },
            repo: full_name.to_string(),
            text: "Dependabot alerts: enable".to_string(),
            undo: Some(format!(
                "gh api --method DELETE repos/{full_name}/vulnerability-alerts"
            )),
            why: None,
        });
    } else {
        let msg = api_error_message(resp.status, &resp.body);
        outcome.add_report(format!("cannot read the Dependabot alerts setting: {msg}"));
    }
}

fn apply_code_scanning(full_name: &str, resp: &ApiResponse, outcome: &mut RepoOutcome) {
    if !resp.is_success() {
        let msg = api_error_message(resp.status, &resp.body);
        outcome.add_report(format!("cannot read the code scanning setting: {msg}"));
        return;
    }
    let Ok(val) = resp.json::<Value>() else {
        return;
    };
    let state = val.get("state").and_then(Value::as_str);
    let has_langs = val
        .get("languages")
        .and_then(Value::as_array)
        .is_some_and(|l| !l.is_empty());
    if state == Some("not-configured") && has_langs {
        outcome.add_action(PlannedAction {
            action: PlanAction::OwnHttp {
                method: Method::Patch,
                path: format!("repos/{full_name}/code-scanning/default-setup"),
                body: Some(json!({ "state": "configured" })),
                priority: 6,
            },
            repo: full_name.to_string(),
            text: "Code scanning: enable CodeQL default setup".to_string(),
            undo: Some(format!(
                "gh api --method PATCH repos/{full_name}/code-scanning/default-setup --field state=not-configured"
            )),
            why: None,
        });
    }
}

fn apply_file_reports(
    _full_name: &str,
    is_private: bool,
    is_org_owner: bool,
    files: &FetchedRepoFiles,
    outcome: &mut RepoOutcome,
) {
    for err in &files.errors {
        outcome.add_report(err.clone());
    }
    if files.is_empty_repo {
        return;
    }
    if files.has_dependabot == Some(false) {
        outcome.add_report(
            "no .github/dependabot.yml (Dependabot version updates): add one with an entry for each package ecosystem and for github-actions",
        );
    }
    if !is_private {
        if files.has_security_md == Some(false) {
            outcome.add_report("no SECURITY.md (security policy): add one");
        }
        if files.has_dep_review == Some(false) {
            outcome.add_report("no .github/workflows/dependency-review.yml (dependency review): add one");
        }
    }
    if is_org_owner {
        if let Some((ref co_path, ref co_text)) = files.codeowners {
            if !codeowners_protects_workflows(co_text) {
                outcome.add_report(format!(
                    "{co_path} does not protect .github/workflows/**: add a rule for /.github/workflows/ @owner"
                ));
            }
        } else if files.codeowners_checked {
            outcome.add_report(
                "no CODEOWNERS (.github/CODEOWNERS, CODEOWNERS, or docs/CODEOWNERS): add one covering /.github/workflows/ so code owner review can be required",
            );
        }
    }
}

fn codeowners_protects_workflows(text: &str) -> bool {
    text.lines().any(|line| {
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            return false;
        }
        let Some((pattern, rest)) = trimmed.split_once(char::is_whitespace) else {
            return false;
        };
        if rest.trim().is_empty() {
            return false;
        }
        matches!(
            pattern,
            "*"
                | ".github"
                | "/.github"
                | ".github/"
                | "/.github/"
                | ".github/workflows"
                | "/.github/workflows"
                | ".github/workflows/"
                | "/.github/workflows/"
                | ".github/workflows/*"
                | "/.github/workflows/*"
                | ".github/workflows/**"
                | "/.github/workflows/**"
        )
    })
}

/// Format deterministic `--audit` or `--details` output from an `AuditResult`.
pub fn format_audit_output(result: &AuditResult, details: bool) -> String {
    let mut out = String::new();
    let (low_count, own_count) = result.store.counts();
    let reports = result.store.reports();

    if details {
        let mut n = 0usize;
        for repo in &result.scanned_repos {
            let repo_records: Vec<_> = result
                .store
                .records()
                .iter()
                .filter(|r| &r.repo == repo)
                .collect();
            let repo_reports: Vec<&str> = reports
                .iter()
                .filter_map(|r| r.strip_prefix(&format!("{repo}: ")))
                .collect();
            if repo_records.is_empty() && repo_reports.is_empty() {
                continue;
            }
            out.push_str(&format!("\n  Repository: {repo}\n"));
            for rec in repo_records {
                n += 1;
                let fix = if rec.own > 0 {
                    "the tool writes it after its own question (it can break a workflow)"
                } else {
                    "the tool writes it with one confirm for all low-risk fixes"
                };
                out.push_str(&format!("    {n}. {}\n", rec.text));
                if let Some(ref why) = rec.why {
                    out.push_str(&format!("       why: {why}\n"));
                }
                out.push_str(&format!("       fix: {fix}\n"));
            }
            for msg in repo_reports {
                n += 1;
                out.push_str(&format!("    {n}. {msg}\n"));
                out.push_str("       fix: needs you: the tool cannot write this\n");
            }
        }
        out.push_str(&format!(
            "\nFindings: {n}. Low-risk fixes: {low_count}. Fixes with their own question: {own_count}. For you to do: {}.\n",
            reports.len()
        ));
    } else {
        let groups = result.store.groups();
        let mut n = 0usize;

        let low_groups: Vec<_> = groups.iter().filter(|g| !g.is_own).collect();
        if !low_groups.is_empty() {
            out.push_str("\n  Fixes the tool can make (one question for all):\n");
            for g in low_groups {
                n += 1;
                out.push_str(&format!("    {n}. {} - {}\n", g.key, g.repos.join(", ")));
            }
        }

        let own_groups: Vec<_> = groups.iter().filter(|g| g.is_own).collect();
        if !own_groups.is_empty() {
            out.push_str("\n  Fixes the tool makes after its own question (can stop a workflow):\n");
            for g in own_groups {
                n += 1;
                out.push_str(&format!("    {n}. {} - {}\n", g.key, g.repos.join(", ")));
            }
        }

        if !reports.is_empty() {
            format_for_you_to_do(reports, &mut n, &mut out);
        }

        let total = result.store.records().len() + reports.len();
        out.push_str(&format!(
            "\nFindings: {total} in {n} group(s). Low-risk fixes: {low_count}. Fixes with their own question: {own_count}. For you to do: {}.\n",
            reports.len()
        ));
        out.push_str("The reason for each fix and the list per repository: github-harden --details\n");
    }

    out.push_str("Set by hand (GitHub has no API to read these settings):\n");
    for (label, url) in MANUAL_SETTINGS_ITEMS {
        out.push_str(&format!("  - \"{label}\": {url}\n"));
    }
    out
}


fn format_for_you_to_do(reports: &[String], n: &mut usize, out: &mut String) {
    let mut by_repo: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut other: Vec<String> = Vec::new();
    for item in reports {
        if let Some((repo, rest)) = item.split_once(": ") {
            if repo.contains('/') {
                by_repo
                    .entry(repo.to_string())
                    .or_default()
                    .push(agent_action_hint(repo, rest));
                continue;
            }
        }
        other.push(item.clone());
    }

    out.push_str("\n  For you to do (copy-paste into an agent to fix via PR, or do by hand):\n");
    let mut repo_list: Vec<String> = Vec::new();
    for (repo, tasks) in &by_repo {
        repo_list.push(repo.clone());
        *n += 1;
        out.push_str(&format!("    {n}. {repo}:\n"));
        for task in tasks {
            out.push_str(&format!("       - {task}\n"));
        }
    }
    for item in other {
        *n += 1;
        out.push_str(&format!("    {n}. {item}\n"));
    }
    if !repo_list.is_empty() {
        out.push_str(&format!(
            "       Verify after merging PRs: github-harden repo {} --details\n",
            repo_list.join(" ")
        ));
    }
}

fn agent_action_hint(repo: &str, msg: &str) -> String {
    if msg.starts_with("no .github/dependabot.yml") {
        "Add .github/dependabot.yml (version: 2) with weekly updates for every package ecosystem in the repo plus github-actions via PR.".to_string()
    } else if msg.starts_with("no SECURITY.md") {
        format!(
            "Add SECURITY.md directing vulnerability reports to https://github.com/{repo}/security/advisories/new via PR."
        )
    } else if msg.starts_with("no .github/workflows/dependency-review.yml") {
        "Add .github/workflows/dependency-review.yml on pull_request running actions/dependency-review-action pinned to its full commit SHA via PR.".to_string()
    } else {
        msg.to_string()
    }
}

/// Manual GitHub account settings that have no API to read.
pub const MANUAL_SETTINGS_ITEMS: &[(&str, &str)] = &[
    (
        "Block command line pushes that expose my email",
        "https://github.com/settings/emails",
    ),
    (
        "Flag unsigned commits as unverified",
        "https://github.com/settings/keys",
    ),
];
