use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use github_harden::checks::GUARD_WORKFLOW;
use github_harden::inspector::{
    format_audit_output, push_protection_body, InspectorConfig, RepoInspector, WorkflowPermissions,
    DEFAULT_MAX_CONCURRENT_REPOS, DEFAULT_MAX_IN_FLIGHT_HTTP,
};
use github_harden::plan_store::ApplyMode;
use github_harden::rulesets::{CHECKS_RULESET, PR_RULESET, STANDARD_RULESETS};
use github_harden::transport::{
    ApiRequest, ApiResponse, CommandOutput, Method, MockTransport, Transport, TransportError,
};
use serde_json::json;

fn repo_json(full_name: &str, private: bool, owner_type: &str) -> serde_json::Value {
    json!({
        "full_name": full_name,
        "archived": false,
        "private": private,
        "fork": false,
        "default_branch": "main",
        "owner": { "type": owner_type },
        "permissions": { "admin": true },
        "allow_merge_commit": true,
        "allow_squash_merge": true,
        "allow_rebase_merge": true,
        "delete_branch_on_merge": true,
        "allow_update_branch": true,
        "allow_auto_merge": false,
        "security_and_analysis": {
            "secret_scanning_push_protection": { "status": "enabled" }
        }
    })
}

// Written by hand, not with the production builder, so that the expected
// shapes do not depend on the code under test.
fn mock_ruleset_body(
    name: &str,
    custom_rules: Option<Vec<serde_json::Value>>,
    approvals: u64,
    require_codeowner_review: bool,
) -> serde_json::Value {
    let mut target = "branch";
    let mut include = "~ALL";
    let rules = match name {
        "agent-no-force-signed" => vec![
            json!({ "type": "non_fast_forward" }),
            json!({ "type": "required_signatures" }),
        ],
        "agent-keep-default-branch" => {
            include = "~DEFAULT_BRANCH";
            vec![json!({ "type": "deletion" })]
        }
        "agent-tags-no-move-no-delete" => {
            target = "tag";
            include = "refs/tags/v*.*.*";
            vec![
                json!({ "type": "deletion" }),
                json!({ "type": "non_fast_forward" }),
            ]
        }
        n if n == PR_RULESET => {
            include = "~DEFAULT_BRANCH";
            vec![
                json!({ "type": "deletion" }),
                json!({ "type": "non_fast_forward" }),
                json!({
                    "type": "pull_request",
                    "parameters": {
                        "required_approving_review_count": approvals,
                        "dismiss_stale_reviews_on_push": true,
                        "require_code_owner_review": require_codeowner_review,
                        "require_last_push_approval": approvals > 0,
                        "required_review_thread_resolution": true,
                        "allowed_merge_methods": ["merge"]
                    }
                }),
            ]
        }
        "agent-required-checks" => {
            include = "~DEFAULT_BRANCH";
            custom_rules.unwrap_or_default()
        }
        _ => custom_rules.unwrap_or_default(),
    };
    json!({
        "name": name,
        "target": target,
        "enforcement": "active",
        "bypass_actors": [],
        "conditions": { "ref_name": { "include": [include], "exclude": [] } },
        "rules": rules
    })
}

fn compliant_rulesets_fixtures(
    mut mock: MockTransport,
    full_name: &str,
    approvals: u64,
    require_codeowner_review: bool,
) -> MockTransport {
    let mut list = Vec::new();
    for (idx, name) in STANDARD_RULESETS
        .iter()
        .copied()
        .chain(std::iter::once(PR_RULESET))
        .enumerate()
    {
        let id = idx + 1;
        let mut body = mock_ruleset_body(name, None, approvals, require_codeowner_review);
        if let Some(obj) = body.as_object_mut() {
            obj.insert("id".to_string(), json!(id));
            obj.insert("source_type".to_string(), json!("Repository"));
        }
        list.push(json!({
            "id": id,
            "name": name,
            "source_type": "Repository",
        }));
        mock = mock.with_http_json(
            Method::Get,
            format!("repos/{full_name}/rulesets/{id}"),
            200,
            body,
        );
    }
    let checks_id = STANDARD_RULESETS.len() + 2;
    let mut checks_body = mock_ruleset_body(
        CHECKS_RULESET,
        Some(vec![json!({
            "type": "required_status_checks",
            "parameters": {
                "strict_required_status_checks_policy": true,
                "required_status_checks": [
                    { "context": "guard-noreply-email", "integration_id": 15368 },
                    { "context": "guard-no-write-all", "integration_id": 15368 }
                ]
            }
        })]),
        approvals,
        require_codeowner_review,
    );
    if let Some(obj) = checks_body.as_object_mut() {
        obj.insert("id".to_string(), json!(checks_id));
        obj.insert("source_type".to_string(), json!("Repository"));
    }
    list.push(json!({
        "id": checks_id,
        "name": CHECKS_RULESET,
        "source_type": "Repository",
    }));
    mock = mock.with_http_json(
        Method::Get,
        format!("repos/{full_name}/rulesets/{checks_id}"),
        200,
        checks_body,
    );
    mock.with_http_json(
        Method::Get,
        format!("repos/{full_name}/rulesets?per_page=100"),
        200,
        serde_json::Value::Array(list),
    )
}

fn ok_rest_fixtures(mock: MockTransport, full_name: &str, private: bool) -> MockTransport {
    ok_rest_fixtures_with_rulesets(mock, full_name, private, 1, true)
}

fn ok_rest_fixtures_with_rulesets(
    mock: MockTransport,
    full_name: &str,
    private: bool,
    approvals: u64,
    require_codeowner_review: bool,
) -> MockTransport {
    let m = mock
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/actions/permissions"),
            200,
            json!({ "enabled": true, "sha_pinning_required": true }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/actions/permissions/workflow"),
            200,
            json!({ "default_workflow_permissions": "read", "can_approve_pull_request_reviews": false }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/environments?per_page=100"),
            200,
            json!({
                "environments": [{
                    "name": "production",
                    "can_admins_bypass": false,
                    "deployment_branch_policy": {
                        "custom_branch_policies": true,
                        "protected_branches": false
                    },
                    "protection_rules": [{
                        "type": "required_reviewers",
                        "prevent_self_review": true,
                        "reviewers": [
                            { "type": "User", "reviewer": { "id": 1 } },
                            { "type": "User", "reviewer": { "id": 2 } }
                        ]
                    }]
                }]
            }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/environments/production/deployment-branch-policies"),
            200,
            json!({ "branch_policies": [{ "name": "main", "type": "branch" }] }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/hash-algorithm"),
            200,
            json!({ "hash_algorithm": "sha256" }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/immutable-releases"),
            200,
            json!({ "enabled": true }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/vulnerability-alerts"),
            204,
            json!({}),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/automated-security-fixes"),
            200,
            json!({ "enabled": true }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/branches/main/protection"),
            404,
            json!({ "message": "Branch not protected" }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/actions/workflows?per_page=100"),
            200,
            json!({ "workflows": [] }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/contents/.github/workflows/privacy-guard.yml"),
            404,
            json!({ "message": "Not Found" }),
        )
        .with_http_json(
            Method::Get,
            format!(
                "repos/{full_name}/pulls?state=open&head={}:github-harden/privacy-guard",
                full_name.split('/').next().unwrap_or("acme")
            ),
            200,
            json!([]),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/pulls?state=closed&sort=updated&direction=desc&per_page=100"),
            200,
            json!([]),
        );
    let mut m = compliant_rulesets_fixtures(m, full_name, approvals, require_codeowner_review);

    if private {
        m = m
            .with_http_json(
                Method::Get,
                format!("repos/{full_name}/actions/permissions/fork-pr-workflows-private-repos"),
                200,
                json!({ "run_workflows_from_fork_pull_requests": false }),
            )
            .with_http_json(
                Method::Get,
                format!("repos/{full_name}/actions/permissions/fork-pr-workflows-private-repos"),
                200,
                json!({ "run_workflows_from_fork_pull_requests": false }),
            );
    } else {
        m = m
            .with_http_json(
                Method::Get,
                format!("repos/{full_name}/actions/permissions/fork-pr-contributor-approval"),
                200,
                json!({ "approval_policy": "all_external_contributors" }),
            )
            .with_http_json(
                Method::Get,
                format!("repos/{full_name}/private-vulnerability-reporting"),
                200,
                json!({ "enabled": true }),
            )
            .with_http_json(
                Method::Get,
                format!("repos/{full_name}/code-scanning/default-setup"),
                200,
                json!({ "state": "configured", "languages": ["rust"] }),
            );
    }
    m
}

#[tokio::test]
async fn test_graphql_batch_fetches_repo_files_and_workflows_in_one_call() {
    let full_name = "acme/widget";
    let mock = MockTransport::new()
        .expect("mock transport")
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}"),
            200,
            repo_json(full_name, false, "Organization"),
        )
        .with_graphql_json(
            200,
            json!({
                "data": {
                    "repository": {
                        "isPrivate": false,
                        "allowForking": true,
                        "defaultBranchRef": { "name": "main" },
                        "dependabotYml": { "__typename": "Blob" },
                        "dependabotYaml": null,
                        "securityRoot": null,
                        "securityGithub": { "__typename": "Blob" },
                        "securityDocs": null,
                        "depReview": { "__typename": "Blob" },
                        "coGithub": {
                            "byteSize": 32,
                            "isTruncated": false,
                            "text": "/.github/workflows/ @acme/sec\n"
                        },
                        "coRoot": null,
                        "coDocs": null,
                        "workflows": {
                            "entries": [
                                {
                                    "name": "ci.yml",
                                    "type": "blob",
                                    "object": {
                                        "oid": "abc123",
                                        "byteSize": 64,
                                        "isTruncated": false,
                                        "text": "name: CI\non: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n"
                                    }
                                },
                                {
                                    "name": "deploy.yml",
                                    "type": "blob",
                                    "object": {
                                        "oid": "def456",
                                        "byteSize": 90,
                                        "isTruncated": false,
                                        "text": "name: Deploy\non: [push]\njobs:\n  deploy:\n    environment: production\n"
                                    }
                                },
                                {
                                    "name": "privacy-guard.yml",
                                    "type": "blob",
                                    "object": {
                                        "oid": "ghi789",
                                        "byteSize": GUARD_WORKFLOW.len(),
                                        "isTruncated": false,
                                        "text": GUARD_WORKFLOW
                                    }
                                }
                            ]
                        }
                    }
                }
            }),
        );
    let mock = ok_rest_fixtures(mock, full_name, false).with_http_json(
        Method::Get,
        format!("repos/{full_name}/actions/workflows/privacy-guard.yml"),
        200,
        json!({ "state": "active" }),
    );

    let inspector = RepoInspector::new(InspectorConfig::default());
    let result = inspector
        .inspect_repos(&mock, &[full_name.to_string()])
        .await
        .expect("inspect repos");

    assert!(result.store.records().is_empty(), "unexpected records: {:?}", result.store.records());
    assert!(
        result
            .store
            .reports()
            .iter()
            .all(|r| r.contains("no merged pull request")),
        "unexpected reports: {:?}",
        result.store.reports()
    );

    let reqs = mock.recorded_requests();
    let gql_calls = reqs
        .iter()
        .filter(|r| r.method == Method::Post && r.path == "graphql")
        .count();
    assert_eq!(gql_calls, 1, "expected exactly 1 GraphQL call");

    // Verify no REST file-contents calls were made.
    let contents_calls: Vec<_> = reqs
        .iter()
        .filter(|r| r.path.contains("/contents/"))
        .map(|r| r.path.as_str())
        .collect();
    assert!(
        contents_calls.is_empty(),
        "expected no REST /contents/ calls, got: {contents_calls:?}"
    );
}

#[tokio::test]
async fn test_graphql_batch_skips_empty_repo_default_branch_null() {
    let full_name = "acme/empty-repo";
    let mock = MockTransport::new()
        .expect("mock transport")
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}"),
            200,
            repo_json(full_name, false, "Organization"),
        )
        .with_graphql_json(
            200,
            json!({
                "data": {
                    "repository": {
                        "isPrivate": false,
                        "allowForking": true,
                        "defaultBranchRef": null,
                        "dependabotYml": null,
                        "dependabotYaml": null,
                        "securityRoot": null,
                        "securityGithub": null,
                        "securityDocs": null,
                        "depReview": null,
                        "coGithub": null,
                        "coRoot": null,
                        "coDocs": null,
                        "workflows": null
                    }
                }
            }),
        );
    let mock = ok_rest_fixtures(mock, full_name, false).with_http_json(
        Method::Get,
        format!("repos/{full_name}/actions/workflows/privacy-guard.yml"),
        200,
        json!({ "state": "active" }),
    );

    let inspector = RepoInspector::new(InspectorConfig::default());
    let result = inspector
        .inspect_repos(&mock, &[full_name.to_string()])
        .await
        .expect("inspect empty repo");

    assert!(result.store.records().is_empty());
    assert!(
        result
            .store
            .reports()
            .iter()
            .all(|r| !r.contains("dependabot") && !r.contains("SECURITY") && !r.contains("CODEOWNERS")),
        "empty repo should not report missing files: {:?}",
        result.store.reports()
    );

    let contents_calls: Vec<_> = mock
        .recorded_requests()
        .into_iter()
        .filter(|r| r.path.contains("/contents/"))
        .map(|r| r.path)
        .collect();
    assert!(
        contents_calls.is_empty(),
        "empty repo must not fall back to REST /contents/ calls: {contents_calls:?}"
    );
}

#[tokio::test]
async fn test_rest_fallback_marks_empty_repo_when_branch_returns_404() {
    let full_name = "acme/empty-rest-repo";
    let mut mock = MockTransport::new()
        .expect("mock transport")
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}"),
            200,
            repo_json(full_name, false, "Organization"),
        )
        .with_graphql_json(502, json!({ "message": "upstream error" }));
    mock = ok_rest_fixtures(mock, full_name, false)
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/actions/workflows/privacy-guard.yml"),
            200,
            json!({ "state": "active" }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/branches/main"),
            404,
            json!({ "message": "Branch not found" }),
        );
    for path in [
        format!("repos/{full_name}/contents/.github/workflows"),
        format!("repos/{full_name}/contents/.github/dependabot.yml"),
        format!("repos/{full_name}/contents/.github/dependabot.yaml"),
        format!("repos/{full_name}/contents/SECURITY.md"),
        format!("repos/{full_name}/contents/.github/SECURITY.md"),
        format!("repos/{full_name}/contents/docs/SECURITY.md"),
        format!("repos/{full_name}/contents/.github/workflows/dependency-review.yml"),
        format!("repos/{full_name}/contents/.github/CODEOWNERS"),
        format!("repos/{full_name}/contents/CODEOWNERS"),
        format!("repos/{full_name}/contents/docs/CODEOWNERS"),
    ] {
        mock = mock.with_http_json(Method::Get, path, 404, json!({ "message": "Not Found" }));
    }

    let inspector = RepoInspector::new(InspectorConfig::default());
    let result = inspector
        .inspect_repos(&mock, &[full_name.to_string()])
        .await
        .expect("inspect empty repo via REST fallback");

    assert!(
        result
            .store
            .reports()
            .iter()
            .all(|r| !r.contains("dependabot") && !r.contains("SECURITY") && !r.contains("CODEOWNERS")),
        "empty repo REST fallback should not report missing files: {:?}",
        result.store.reports()
    );
}

#[tokio::test]
async fn test_graphql_batch_falls_back_to_rest_on_truncated_or_empty_blob() {
    let full_name = "acme/large-blobs";
    let mock = MockTransport::new()
        .expect("mock transport")
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}"),
            200,
            repo_json(full_name, false, "Organization"),
        )
        .with_graphql_json(
            200,
            json!({
                "data": {
                    "repository": {
                        "isPrivate": false,
                        "allowForking": true,
                        "defaultBranchRef": { "name": "main" },
                        "dependabotYml": { "__typename": "Blob" },
                        "dependabotYaml": null,
                        "securityRoot": { "__typename": "Blob" },
                        "securityGithub": null,
                        "securityDocs": null,
                        "depReview": { "__typename": "Blob" },
                        "coGithub": {
                            "byteSize": 0,
                            "isTruncated": false,
                            "text": null
                        },
                        "coRoot": null,
                        "coDocs": null,
                        "workflows": {
                            "entries": [
                                {
                                    "name": "ci.yml",
                                    "type": "blob",
                                    "object": {
                                        "oid": "111",
                                        "byteSize": 48,
                                        "isTruncated": false,
                                        "text": "name: CI\non: [push]\n"
                                    }
                                },
                                {
                                    "name": "deploy.yml",
                                    "type": "blob",
                                    "object": {
                                        "oid": "222",
                                        "byteSize": 150000,
                                        "isTruncated": true,
                                        "text": null
                                    }
                                }
                            ]
                        }
                    }
                }
            }),
        )
        .with_http_raw(
            Method::Get,
            format!("repos/{full_name}/contents/.github/workflows/deploy.yml"),
            200,
            "name: Deploy\non: [push]\njobs:\n  ship:\n    runs-on: ubuntu-latest\n",
        )
        .with_http_raw(
            Method::Get,
            format!("repos/{full_name}/contents/.github/CODEOWNERS"),
            200,
            "/.github/workflows/ @acme/sec\n",
        );
    let mock = ok_rest_fixtures(mock, full_name, false).with_http_json(
        Method::Get,
        format!("repos/{full_name}/actions/workflows/privacy-guard.yml"),
        200,
        json!({ "state": "active" }),
    );

    let inspector = RepoInspector::new(InspectorConfig::default());
    let result = inspector
        .inspect_repos(&mock, &[full_name.to_string()])
        .await
        .expect("inspect repo with truncated/empty blobs");

    let reports = result.store.reports();
    assert!(
        reports.iter().any(|r| r.contains("workflow deploy.yml deploys without an environment key")),
        "expected deploy.yml missing-environment report from raw REST fallback, got: {reports:?}"
    );
    assert!(
        !reports.iter().any(|r| r.contains("CODEOWNERS")),
        "CODEOWNERS fetched via raw REST should satisfy workflow protection, got: {reports:?}"
    );

    let contents_calls: Vec<_> = mock
        .recorded_requests()
        .into_iter()
        .filter(|r| r.path.contains("/contents/"))
        .map(|r| (r.path, r.headers.get("Accept").cloned()))
        .collect();
    assert_eq!(
        contents_calls,
        vec![
            (
                format!("repos/{full_name}/contents/.github/workflows/deploy.yml"),
                Some("application/vnd.github.raw".to_string())
            ),
            (
                format!("repos/{full_name}/contents/.github/CODEOWNERS"),
                Some("application/vnd.github.raw".to_string())
            ),
        ]
    );
}

#[tokio::test]
async fn test_graphql_batch_falls_back_to_rest_on_error_and_reports_non_404() {
    let full_name = "acme/gql-err";
    let mock = MockTransport::new()
        .expect("mock transport")
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}"),
            200,
            repo_json(full_name, false, "Organization"),
        )
        .with_graphql_json(
            200,
            json!({
                "data": null,
                "errors": [{ "message": "GraphQL backend timeout" }]
            }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/contents/.github/workflows"),
            404,
            json!({ "message": "Not Found" }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/contents/.github/dependabot.yml"),
            500,
            json!({ "message": "Internal Server Error" }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/contents/SECURITY.md"),
            404,
            json!({ "message": "Not Found" }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/contents/.github/SECURITY.md"),
            404,
            json!({ "message": "Not Found" }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/contents/docs/SECURITY.md"),
            404,
            json!({ "message": "Not Found" }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/contents/.github/workflows/dependency-review.yml"),
            200,
            json!({ "name": "dependency-review.yml" }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/contents/.github/CODEOWNERS"),
            502,
            json!({ "message": "Bad Gateway" }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/branches/main"),
            200,
            json!({ "name": "main" }),
        );
    let mock = ok_rest_fixtures(mock, full_name, false).with_http_json(
        Method::Get,
        format!("repos/{full_name}/actions/workflows/privacy-guard.yml"),
        200,
        json!({ "state": "active" }),
    );

    let inspector = RepoInspector::new(InspectorConfig::default());
    let result = inspector
        .inspect_repos(&mock, &[full_name.to_string()])
        .await
        .expect("inspect repo with GraphQL error");

    let reports = result.store.reports();
    assert!(
        reports.iter().any(|r| r == "acme/gql-err: cannot read .github/dependabot.yml (Dependabot version updates): Internal Server Error"),
        "expected non-404 dependabot error to be surfaced, got: {reports:?}"
    );
    assert!(
        !reports.iter().any(|r| r.contains("no .github/dependabot.yml")),
        "non-404 dependabot error must not be reported as missing file: {reports:?}"
    );
    assert!(
        reports.iter().any(|r| r == "acme/gql-err: no SECURITY.md (security policy): add one"),
        "expected 404 across all 3 SECURITY.md paths to report missing SECURITY.md, got: {reports:?}"
    );
    assert!(
        reports.iter().any(|r| r == "acme/gql-err: cannot read .github/CODEOWNERS: Bad Gateway"),
        "expected non-404 CODEOWNERS error to be surfaced, got: {reports:?}"
    );
    assert!(
        !reports.iter().any(|r| r.contains("no CODEOWNERS")),
        "non-404 CODEOWNERS error must not be reported as missing file: {reports:?}"
    );
}

struct TrackingTransport {
    inner: MockTransport,
    delay: Duration,
    current_http: AtomicUsize,
    peak_http: AtomicUsize,
    current_repo_meta: AtomicUsize,
    peak_repo_meta: AtomicUsize,
}

impl TrackingTransport {
    fn new(inner: MockTransport, delay: Duration) -> Self {
        Self {
            inner,
            delay,
            current_http: AtomicUsize::new(0),
            peak_http: AtomicUsize::new(0),
            current_repo_meta: AtomicUsize::new(0),
            peak_repo_meta: AtomicUsize::new(0),
        }
    }
}

fn update_peak(peak: &AtomicUsize, val: usize) {
    let mut prev = peak.load(Ordering::SeqCst);
    while val > prev {
        match peak.compare_exchange_weak(prev, val, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => break,
            Err(actual) => prev = actual,
        }
    }
}

#[async_trait]
impl Transport for TrackingTransport {
    async fn request(&self, req: ApiRequest) -> Result<ApiResponse, TransportError> {
        let in_flight = self.current_http.fetch_add(1, Ordering::SeqCst) + 1;
        update_peak(&self.peak_http, in_flight);

        let is_repo_meta = req.method == Method::Get
            && req.path.starts_with("repos/")
            && req.path.matches('/').count() == 2;
        if is_repo_meta {
            let meta = self.current_repo_meta.fetch_add(1, Ordering::SeqCst) + 1;
            update_peak(&self.peak_repo_meta, meta);
        }

        tokio::time::sleep(self.delay).await;
        let res = self.inner.request(req).await;

        if is_repo_meta {
            self.current_repo_meta.fetch_sub(1, Ordering::SeqCst);
        }
        self.current_http.fetch_sub(1, Ordering::SeqCst);
        res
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

#[tokio::test]
async fn test_bounded_pool_respects_concurrency_limits() {
    let config = InspectorConfig::default();
    assert_eq!(config.max_concurrent_repos, DEFAULT_MAX_CONCURRENT_REPOS);
    assert_eq!(config.max_in_flight_http, DEFAULT_MAX_IN_FLIGHT_HTTP);
    assert_eq!(config.max_concurrent_repos, 6);
    assert_eq!(config.max_in_flight_http, 16);

    let mut mock = MockTransport::new().expect("mock transport");
    let mut repos = Vec::new();
    for i in 0..18 {
        let full_name = format!("acme/repo-{i:02}");
        mock = mock
            .with_http_json(
                Method::Get,
                format!("repos/{full_name}"),
                200,
                repo_json(&full_name, true, "User"),
            )
            .with_graphql_json(
                200,
                json!({
                    "data": {
                        "repository": {
                            "isPrivate": true,
                            "allowForking": false,
                            "defaultBranchRef": null,
                            "dependabotYml": null,
                            "dependabotYaml": null,
                            "securityRoot": null,
                            "securityGithub": null,
                            "securityDocs": null,
                            "depReview": null,
                            "coGithub": null,
                            "coRoot": null,
                            "coDocs": null,
                            "workflows": null
                        }
                    }
                }),
            );
        mock = ok_rest_fixtures(mock, &full_name, true);
        repos.push(full_name);
    }

    let tracked = TrackingTransport::new(mock, Duration::from_millis(15));
    let inspector = RepoInspector::new(config);
    let result = inspector
        .inspect_repos(&tracked, &repos)
        .await
        .expect("inspect 18 repos");

    assert_eq!(result.scanned_repos.len(), 18);
    let peak_http = tracked.peak_http.load(Ordering::SeqCst);
    let peak_repo_meta = tracked.peak_repo_meta.load(Ordering::SeqCst);

    assert!(
        peak_http > 1 && peak_http <= 16,
        "expected concurrent HTTP in (1, 16], got {peak_http}"
    );
    assert!(
        peak_repo_meta > 1 && peak_repo_meta <= 6,
        "expected concurrent repo inspection in (1, 6], got {peak_repo_meta}"
    );
}

#[tokio::test]
async fn test_audit_and_details_emit_deterministic_sorted_output() {
    let build_mock = || {
        let mut alpha_repo = repo_json("acme/alpha", true, "User");
        alpha_repo["delete_branch_on_merge"] = json!(false);
        alpha_repo["allow_forking"] = json!(false);
        alpha_repo["fork"] = json!(true);

        let mock = MockTransport::new()
            .expect("mock transport")
            // acme/alpha: low-risk merge settings fix
            .with_http_json(Method::Get, "repos/acme/alpha", 200, alpha_repo)
            .with_graphql_json(
                200,
                json!({
                    "data": {
                        "repository": {
                            "isPrivate": true,
                            "allowForking": false,
                            "defaultBranchRef": { "name": "main" },
                            "dependabotYml": { "__typename": "Blob" },
                            "dependabotYaml": null,
                            "securityRoot": null,
                            "securityGithub": null,
                            "securityDocs": null,
                            "depReview": null,
                            "coGithub": null,
                            "coRoot": null,
                            "coDocs": null,
                            "workflows": { "entries": [] }
                        }
                    }
                }),
            );
        let mock = ok_rest_fixtures_with_rulesets(mock, "acme/alpha", true, 0, false);

        // acme/middle: own-confirm fix (immutable-releases disabled)
        let mut middle_repo = repo_json("acme/middle", true, "User");
        middle_repo["allow_forking"] = json!(false);
        middle_repo["fork"] = json!(true);
        let mock = mock
            .with_http_json(
                Method::Get,
                "repos/acme/middle",
                200,
                middle_repo,
            )
            .with_graphql_json(
                200,
                json!({
                    "data": {
                        "repository": {
                            "isPrivate": true,
                            "allowForking": false,
                            "defaultBranchRef": null,
                            "dependabotYml": null,
                            "dependabotYaml": null,
                            "securityRoot": null,
                            "securityGithub": null,
                            "securityDocs": null,
                            "depReview": null,
                            "coGithub": null,
                            "coRoot": null,
                            "coDocs": null,
                            "workflows": null
                        }
                    }
                }),
            )
            .with_http_json(Method::Get, "repos/acme/middle/actions/permissions", 200, json!({ "enabled": true, "sha_pinning_required": true }))
            .with_http_json(Method::Get, "repos/acme/middle/actions/permissions/workflow", 200, json!({ "default_workflow_permissions": "read", "can_approve_pull_request_reviews": false }))
            .with_http_json(Method::Get, "repos/acme/middle/actions/permissions/fork-pr-workflows-private-repos", 200, json!({ "run_workflows_from_fork_pull_requests": false }))
            .with_http_json(Method::Get, "repos/acme/middle/actions/permissions/fork-pr-workflows-private-repos", 200, json!({ "run_workflows_from_fork_pull_requests": false }))
            .with_http_json(Method::Get, "repos/acme/middle/environments?per_page=100", 200, json!({ "environments": [] }))
            .with_http_json(Method::Get, "repos/acme/middle/hash-algorithm", 200, json!({ "hash_algorithm": "sha256" }))
            .with_http_json(Method::Get, "repos/acme/middle/immutable-releases", 200, json!({ "enabled": false }))
            .with_http_json(Method::Get, "repos/acme/middle/vulnerability-alerts", 204, json!({}))
            .with_http_json(Method::Get, "repos/acme/middle/automated-security-fixes", 200, json!({ "enabled": true }))
            .with_http_json(Method::Get, "repos/acme/middle/branches/main/protection", 404, json!({ "message": "Branch not protected" }))
            .with_http_json(Method::Get, "repos/acme/middle/actions/workflows?per_page=100", 200, json!({ "workflows": [] }))
            .with_http_json(Method::Get, "repos/acme/middle/contents/.github/workflows/privacy-guard.yml", 404, json!({ "message": "Not Found" }))
            .with_http_json(Method::Get, "repos/acme/middle/pulls?state=open&head=acme:github-harden/privacy-guard", 200, json!([]))
            .with_http_json(Method::Get, "repos/acme/middle/pulls?state=closed&sort=updated&direction=desc&per_page=100", 200, json!([]));
        let mock = compliant_rulesets_fixtures(mock, "acme/middle", 0, false);

        // acme/zeta: manual report finding (missing dependabot.yml)
        let mut zeta_repo = repo_json("acme/zeta", true, "User");
        zeta_repo["allow_forking"] = json!(false);
        zeta_repo["fork"] = json!(true);
        let mock = mock
            .with_http_json(
                Method::Get,
                "repos/acme/zeta",
                200,
                zeta_repo,
            )
            .with_graphql_json(
                200,
                json!({
                    "data": {
                        "repository": {
                            "isPrivate": true,
                            "allowForking": false,
                            "defaultBranchRef": { "name": "main" },
                            "dependabotYml": null,
                            "dependabotYaml": null,
                            "securityRoot": null,
                            "securityGithub": null,
                            "securityDocs": null,
                            "depReview": null,
                            "coGithub": null,
                            "coRoot": null,
                            "coDocs": null,
                            "workflows": { "entries": [] }
                        }
                    }
                }),
            );
        ok_rest_fixtures_with_rulesets(mock, "acme/zeta", true, 0, false)
    };

    let inspector = RepoInspector::new(InspectorConfig {
        max_concurrent_repos: 1,
        ..Default::default()
    });

    let res_reverse = inspector
        .inspect_repos(
            &build_mock(),
            &[
                "acme/zeta".to_string(),
                "acme/middle".to_string(),
                "acme/alpha".to_string(),
            ],
        )
        .await
        .expect("inspect reverse order");

    let res_forward = inspector
        .inspect_repos(
            &build_mock(),
            &[
                "acme/alpha".to_string(),
                "acme/middle".to_string(),
                "acme/zeta".to_string(),
            ],
        )
        .await
        .expect("inspect forward order");

    assert_eq!(
        res_reverse.scanned_repos,
        vec!["acme/alpha", "acme/middle", "acme/zeta"]
    );

    let audit_rev = format_audit_output(&res_reverse, false);
    let audit_fwd = format_audit_output(&res_forward, false);
    assert_eq!(audit_rev, audit_fwd);
    assert!(audit_rev.contains("Fixes the tool can make (one question for all):"));
    assert!(audit_rev.contains("Fixes the tool makes after its own question (can stop a workflow):"));
    assert!(audit_rev.contains("For you to do:"));
    assert!(audit_rev.contains("Low-risk fixes: 1. Fixes with their own question: 1. For you to do: 1."));
    assert!(audit_rev.contains("Set by hand (GitHub has no API to read these settings):"));

    let details_rev = format_audit_output(&res_reverse, true);
    let details_fwd = format_audit_output(&res_forward, true);
    assert_eq!(details_rev, details_fwd);

    let pos_alpha = details_rev.find("Repository: acme/alpha").expect("alpha block");
    let pos_middle = details_rev.find("Repository: acme/middle").expect("middle block");
    let pos_zeta = details_rev.find("Repository: acme/zeta").expect("zeta block");
    assert!(pos_alpha < pos_middle && pos_middle < pos_zeta);
    assert!(details_rev.contains("Set by hand (GitHub has no API to read these settings):"));
}

#[tokio::test]
async fn test_inspector_plans_rulesets_checks_and_privacy_guard_end_to_end() {
    let full_name = "acme/wired";
    let mock = MockTransport::new()
        .expect("mock transport")
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}"),
            200,
            repo_json(full_name, false, "Organization"),
        )
        .with_graphql_json(
            200,
            json!({
                "data": {
                    "repository": {
                        "isPrivate": false,
                        "allowForking": true,
                        "defaultBranchRef": { "name": "main" },
                        "dependabotYml": { "__typename": "Blob" },
                        "dependabotYaml": null,
                        "securityRoot": { "__typename": "Blob" },
                        "securityGithub": null,
                        "securityDocs": null,
                        "depReview": { "__typename": "Blob" },
                        "coGithub": {
                            "__typename": "Blob",
                            "oid": "co1",
                            "byteSize": 30,
                            "isTruncated": false,
                            "text": "/.github/workflows/ @acme/sec\n"
                        },
                        "coRoot": null,
                        "coDocs": null,
                        "workflows": {
                            "entries": [
                                {
                                    "name": "ci.yml",
                                    "type": "blob",
                                    "object": {
                                        "oid": "ci1",
                                        "byteSize": 100,
                                        "isTruncated": false,
                                        "text": "name: CI\non:\n  pull_request:\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n"
                                    }
                                },
                                {
                                    "name": "deploy.yml",
                                    "type": "blob",
                                    "object": {
                                        "oid": "dep1",
                                        "byteSize": 80,
                                        "isTruncated": false,
                                        "text": "name: Deploy\non: [push]\njobs:\n  deploy:\n    environment: production\n"
                                    }
                                }
                            ]
                        }
                    }
                }
            }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/actions/permissions"),
            200,
            json!({ "enabled": true, "sha_pinning_required": true }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/actions/permissions/workflow"),
            200,
            json!({ "default_workflow_permissions": "read", "can_approve_pull_request_reviews": false }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/actions/permissions/fork-pr-contributor-approval"),
            200,
            json!({ "approval_policy": "all_external_contributors" }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/environments?per_page=100"),
            200,
            json!({
                "environments": [{
                    "name": "production",
                    "can_admins_bypass": true,
                    "protection_rules": []
                }]
            }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/environments/production/deployment-branch-policies"),
            200,
            json!({ "branch_policies": [] }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/hash-algorithm"),
            200,
            json!({ "hash_algorithm": "sha256" }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/immutable-releases"),
            200,
            json!({ "enabled": true }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/vulnerability-alerts"),
            204,
            json!({}),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/automated-security-fixes"),
            200,
            json!({ "enabled": true }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/private-vulnerability-reporting"),
            200,
            json!({ "enabled": true }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/code-scanning/default-setup"),
            200,
            json!({ "state": "configured", "languages": ["rust"] }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/rulesets?per_page=100"),
            200,
            json!([]),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/branches/main/protection"),
            404,
            json!({ "message": "Branch not protected" }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/actions/workflows?per_page=100"),
            200,
            json!({ "workflows": [{ "id": 10, "path": ".github/workflows/ci.yml", "state": "active" }] }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/actions/workflows/10"),
            200,
            json!({ "id": 10, "state": "active" }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/contents/.github/workflows/privacy-guard.yml"),
            404,
            json!({ "message": "Not Found" }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/pulls?state=open&head=acme:github-harden/privacy-guard"),
            200,
            json!([]),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/pulls?state=closed&sort=updated&direction=desc&per_page=100"),
            200,
            json!([{ "number": 42, "merged_at": "2026-01-01T00:00:00Z", "base": { "ref": "main" }, "head": { "sha": "abc123" } }]),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/commits/abc123/check-runs?per_page=100"),
            200,
            json!({ "check_runs": [{ "name": "test", "conclusion": "success", "app": { "id": 15368, "slug": "github-actions" }, "check_suite": { "id": 777 } }] }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/actions/runs?head_sha=abc123&per_page=100"),
            200,
            json!({ "workflow_runs": [{ "check_suite_id": 777, "event": "pull_request", "path": ".github/workflows/ci.yml@refs/heads/main", "workflow_id": 10 }] }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/commits/abc123/status"),
            200,
            json!({ "statuses": [] }),
        );

    let inspector = RepoInspector::new(InspectorConfig::default());
    let result = inspector
        .inspect_repos(&mock, &[full_name.to_string()])
        .await
        .expect("inspect wired repo");

    let records = result.store.records();
    assert!(
        records.iter().any(|r| r.text.contains("create ruleset agent-no-force-signed")),
        "expected standard ruleset plan, got: {records:?}"
    );
    assert!(
        records.iter().any(|r| r.text.contains(PR_RULESET)),
        "expected PR ruleset plan, got: {records:?}"
    );
    assert!(
        records.iter().any(|r| r.text.contains("agent-required-checks")),
        "expected required checks ruleset plan, got: {records:?}"
    );
    assert!(
        records.iter().any(|r| r.method.is_none()),
        "expected privacy guard PR plan, got: {records:?}"
    );
    let env_records: Vec<_> = records
        .iter()
        .filter(|r| r.path.contains("/environments/production"))
        .collect();
    assert!(!env_records.is_empty(), "expected production environment records");
    assert!(
        env_records.iter().all(|r| r.own == 7),
        "expected own == 7 for production environment changes, got: {env_records:?}"
    );
}

#[tokio::test]
async fn test_collect_via_rest_reports_non_404_branch_error() {
    let full_name = "acme/branch-err";
    let mock = MockTransport::new()
        .expect("mock transport")
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}"),
            200,
            repo_json(full_name, false, "Organization"),
        )
        .with_graphql_json(
            200,
            json!({
                "data": null,
                "errors": [{ "message": "GraphQL backend timeout" }]
            }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/contents/.github/workflows"),
            404,
            json!({ "message": "Not Found" }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/contents/.github/dependabot.yml"),
            404,
            json!({ "message": "Not Found" }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/contents/.github/dependabot.yaml"),
            404,
            json!({ "message": "Not Found" }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/contents/SECURITY.md"),
            404,
            json!({ "message": "Not Found" }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/contents/.github/SECURITY.md"),
            404,
            json!({ "message": "Not Found" }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/contents/docs/SECURITY.md"),
            404,
            json!({ "message": "Not Found" }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/contents/.github/workflows/dependency-review.yml"),
            404,
            json!({ "message": "Not Found" }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/contents/.github/CODEOWNERS"),
            404,
            json!({ "message": "Not Found" }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/contents/CODEOWNERS"),
            404,
            json!({ "message": "Not Found" }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/contents/docs/CODEOWNERS"),
            404,
            json!({ "message": "Not Found" }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/branches/main"),
            500,
            json!({ "message": "Internal Server Error" }),
        );
    let mock = ok_rest_fixtures(mock, full_name, false);

    let inspector = RepoInspector::new(InspectorConfig::default());
    let result = inspector
        .inspect_repos(&mock, &[full_name.to_string()])
        .await
        .expect("inspect repo with branch 500");

    let reports = result.store.reports();
    assert!(
        reports
            .iter()
            .any(|r| r == "acme/branch-err: cannot read branch main: Internal Server Error"),
        "expected non-404 branch error to be surfaced, got: {reports:?}"
    );
}

#[test]
fn test_inspector_owns_workflow_permissions_and_push_protection_defaults() {
    let wf = WorkflowPermissions::default();
    assert_eq!(wf.default_workflow_permissions, "read");
    assert!(!wf.can_approve_pull_request_reviews);

    assert_eq!(
        push_protection_body(),
        json!({
            "security_and_analysis": {
                "secret_scanning": { "status": "enabled" },
                "secret_scanning_push_protection": { "status": "enabled" }
            }
        })
    );
}

#[tokio::test]
async fn test_inspector_sha_pinning_and_immutable_releases_use_own_http_prompt_and_priority() {
    let full_name = "acme/sha-test";
    let mut repo = repo_json(full_name, true, "User");
    repo["allow_forking"] = json!(false);
    repo["fork"] = json!(true);

    let mock = MockTransport::new()
        .expect("mock transport")
        .with_http_json(Method::Get, format!("repos/{full_name}"), 200, repo)
        .with_graphql_json(
            200,
            json!({
                "data": {
                    "repository": {
                        "isPrivate": true,
                        "allowForking": false,
                        "defaultBranchRef": null,
                        "dependabotYml": null,
                        "dependabotYaml": null,
                        "securityRoot": null,
                        "securityGithub": null,
                        "securityDocs": null,
                        "depReview": null,
                        "coGithub": null,
                        "coRoot": null,
                        "coDocs": null,
                        "workflows": null
                    }
                }
            }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/actions/permissions"),
            200,
            json!({ "enabled": true, "sha_pinning_required": false }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/actions/permissions/workflow"),
            200,
            json!({ "default_workflow_permissions": "read", "can_approve_pull_request_reviews": false }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/actions/permissions/fork-pr-workflows-private-repos"),
            200,
            json!({ "run_workflows_from_fork_pull_requests": false }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/actions/permissions/fork-pr-workflows-private-repos"),
            200,
            json!({ "run_workflows_from_fork_pull_requests": false }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/environments?per_page=100"),
            200,
            json!({ "environments": [] }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/hash-algorithm"),
            200,
            json!({ "hash_algorithm": "sha256" }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/immutable-releases"),
            200,
            json!({ "enabled": false }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/vulnerability-alerts"),
            204,
            json!({}),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/automated-security-fixes"),
            200,
            json!({ "enabled": true }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/branches/main/protection"),
            404,
            json!({ "message": "Branch not protected" }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/actions/workflows?per_page=100"),
            200,
            json!({ "workflows": [] }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/contents/.github/workflows/privacy-guard.yml"),
            404,
            json!({ "message": "Not Found" }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/pulls?state=open&head=acme:github-harden/privacy-guard"),
            200,
            json!([]),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/pulls?state=closed&sort=updated&direction=desc&per_page=100"),
            200,
            json!([]),
        );
    let mock = compliant_rulesets_fixtures(mock, full_name, 0, false);

    let inspector = RepoInspector::new(InspectorConfig::default());
    let result = inspector
        .inspect_repos(&mock, &[full_name.to_string()])
        .await
        .expect("inspect repo");

    assert_eq!(result.store.counts(), (0, 2));

    let apply_mock = MockTransport::new()
        .expect("apply mock")
        .with_confirm_responses([false, false]);
    let report = result
        .store
        .apply(&apply_mock, ApplyMode::PerItem)
        .await
        .expect("apply");
    assert_eq!(report.applied_count, 0);
    assert_eq!(
        apply_mock.recorded_confirms(),
        vec![
            format!("Apply change for {full_name}?"),
            format!("Apply change for {full_name}?"),
        ]
    );
}
