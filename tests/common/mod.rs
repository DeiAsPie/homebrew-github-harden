#![allow(dead_code)]
// Fixtures shared by the test files. Each test binary uses a part of them.

use github_harden::plan_store::PlanStore;
use github_harden::rulesets::{CHECKS_RULESET, PR_RULESET, STANDARD_RULESETS};
use github_harden::transport::{Method, MockTransport};
use serde_json::json;

pub fn repo_json(full_name: &str, private: bool, owner_type: &str) -> serde_json::Value {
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
pub fn mock_ruleset_body(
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

pub fn compliant_rulesets_fixtures(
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

pub fn ok_rest_fixtures(mock: MockTransport, full_name: &str, private: bool) -> MockTransport {
    ok_rest_fixtures_with_rulesets(mock, full_name, private, 1, true)
}

pub fn ok_rest_fixtures_with_rulesets(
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

// Each finding of the store as one line: the owner name, then the text.
pub fn finding_sentences(store: &PlanStore) -> Vec<String> {
    store.findings().iter().map(|f| f.sentence()).collect()
}
