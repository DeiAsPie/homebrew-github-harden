use std::collections::BTreeMap;

use github_harden::checks::{GUARD_BRANCH, GUARD_PATH, GUARD_WORKFLOW};
use github_harden::plan_store::{ApplyMode, PlanAction, PlanStore, PlannedAction};
use github_harden::rulesets::{
    plan_org_rulesets, plan_repo_protection, RepoProtectionContext,
};
use github_harden::transport::{Method, MockTransport};
use serde_json::{json, Value};

mod common;
use common::finding_sentences;

#[tokio::test]
async fn test_unified_rulesets_diff_org_evaluate_promote_and_classic_warnings() {
    // 1. Organization rulesets:
    //    - agent-no-force-signed missing -> create in "evaluate" mode with repository_name ~ALL
    //    - agent-keep-default-branch exists in "evaluate" mode -> promote to "active"
    //    - agent-tags-no-move-no-delete exists in "active" mode with wider include "refs/tags/*" -> no change
    let org_mock = MockTransport::new()
        .expect("org mock")
        .with_http_json(
            Method::Get,
            "orgs/acme/rulesets?per_page=100",
            200,
            json!([
                { "id": 101 },
                { "id": 102 }
            ]),
        )
        .with_http_json(
            Method::Get,
            "orgs/acme/rulesets/101",
            200,
            json!({
                "id": 101,
                "name": "agent-keep-default-branch",
                "target": "branch",
                "enforcement": "evaluate",
                "bypass_actors": [],
                "conditions": {
                    "ref_name": { "include": ["~DEFAULT_BRANCH"], "exclude": [] },
                    "repository_name": { "include": ["~ALL"], "exclude": [] }
                },
                "rules": [{ "type": "deletion" }]
            }),
        )
        .with_http_json(
            Method::Get,
            "orgs/acme/rulesets/102",
            200,
            json!({
                "id": 102,
                "name": "agent-tags-no-move-no-delete",
                "target": "tag",
                "enforcement": "active",
                "bypass_actors": [],
                "conditions": {
                    "ref_name": { "include": ["refs/tags/*"], "exclude": [] },
                    "repository_name": { "include": ["~ALL"], "exclude": [] }
                },
                "rules": [{ "type": "deletion" }, { "type": "non_fast_forward" }]
            }),
        );

    let mut org_store = PlanStore::new();
    plan_org_rulesets(&org_mock, "acme", &mut org_store)
        .await
        .expect("plan org rulesets");

    let org_records = org_store.records();
    assert_eq!(org_records.len(), 2, "expected create + promote: {org_records:?}");

    let created = org_records
        .iter()
        .find(|r| r.method == Some(Method::Post))
        .expect("created org ruleset");
    assert_eq!(created.path, "orgs/acme/rulesets");
    let created_body = created.body.as_ref().expect("created body");
    assert_eq!(created_body["name"], "agent-no-force-signed");
    assert_eq!(created_body["enforcement"], "evaluate");
    assert_eq!(
        created_body["conditions"]["repository_name"]["include"],
        json!(["~ALL"])
    );

    let promoted = org_records
        .iter()
        .find(|r| r.method == Some(Method::Put))
        .expect("promoted org ruleset");
    assert_eq!(promoted.path, "orgs/acme/rulesets/101");
    let promoted_body = promoted.body.as_ref().expect("promoted body");
    assert_eq!(promoted_body["enforcement"], "active");

    // 2. Repository rulesets:
    //    - Classic branch protection present on main (coexists with rulesets -> warning)
    //    - Active Organization ruleset "agent-no-force-signed" -> skipped at repo level
    //    - Other ruleset "legacy-blocks" has required_linear_history -> unblocks=true, own=1
    //    - CODEOWNERS protects .github/workflows/** -> PR ruleset sets require_code_owner_review=true, approvals=1
    let repo_mock = MockTransport::new()
        .expect("repo mock")
        .with_http_json(
            Method::Get,
            "repos/acme/app/branches/main/protection",
            200,
            json!({
                "required_linear_history": { "enabled": false },
                "lock_branch": { "enabled": false },
                "required_pull_request_reviews": null,
                "required_conversation_resolution": { "enabled": true }
            }),
        )
        .with_http_json(
            Method::Get,
            "repos/acme/app/rulesets?per_page=100",
            200,
            json!([{ "id": 201 }, { "id": 202 }]),
        )
        .with_http_json(
            Method::Get,
            "repos/acme/app/rulesets/201",
            200,
            json!({
                "id": 201,
                "name": "agent-no-force-signed",
                "source_type": "Organization",
                "target": "branch",
                "enforcement": "active",
                "bypass_actors": [],
                "conditions": { "ref_name": { "include": ["~ALL"], "exclude": [] } },
                "rules": [{ "type": "non_fast_forward" }, { "type": "required_signatures" }]
            }),
        )
        .with_http_json(
            Method::Get,
            "repos/acme/app/rulesets/202",
            200,
            json!({
                "id": 202,
                "name": "legacy-blocks",
                "source_type": "Repository",
                "target": "branch",
                "enforcement": "active",
                "bypass_actors": [],
                "conditions": { "ref_name": { "include": ["~DEFAULT_BRANCH"], "exclude": [] } },
                "rules": [{ "type": "required_linear_history" }]
            }),
        );

    let mut repo_store = PlanStore::new();
    let outcome = plan_repo_protection(
        &repo_mock,
        &RepoProtectionContext {
            repo: "acme/app".to_string(),
            default_branch: "main".to_string(),
            has_branch: true,
            is_fork: false,
            is_private: false,
            allow_forking: true,
            is_org_owner: true,
            approvals: 1,
            require_codeowner_review: true,
            actions_enabled: Some(false),
            workflows: BTreeMap::new(),
            workflows_complete: true,
        },
        &mut repo_store,
    )
    .await
    .expect("plan repo protection");

    assert!(outcome.can_continue);
    assert!(outcome.blocked_by.is_none());

    // Classic protection warnings
    let reports = finding_sentences(&repo_store).join("\n");
    assert!(
        reports.contains("classic branch protection on main coexists with rulesets"),
        "expected classic coexistence warning, got: {reports}"
    );

    // Org-provided agent-no-force-signed should NOT be created at repo level
    assert!(
        !repo_store.records().iter().any(|r| {
            r.method == Some(Method::Post)
                && r.body
                    .as_ref()
                    .and_then(|b| b["name"].as_str())
                    == Some("agent-no-force-signed")
        }),
        "should not duplicate active org ruleset"
    );

    // PR ruleset created with require_code_owner_review: true and required_approving_review_count: 1
    let pr_rec = repo_store
        .records()
        .iter()
        .find(|r| {
            r.method == Some(Method::Post)
                && r.body.as_ref().and_then(|b| b["name"].as_str())
                    == Some("Protect default branch (merge commits only)")
        })
        .expect("PR ruleset created");
    assert_eq!(pr_rec.own, 2);
    let pr_rule = pr_rec.body.as_ref().unwrap()["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["type"] == "pull_request")
        .expect("pull_request rule");
    assert_eq!(pr_rule["parameters"]["required_approving_review_count"], 1);
    assert_eq!(pr_rule["parameters"]["require_last_push_approval"], true);
    assert_eq!(pr_rule["parameters"]["require_code_owner_review"], true);

    // Legacy ruleset fixed with unblocks=true, own=1, and required_linear_history removed
    let legacy_rec = repo_store
        .records()
        .iter()
        .find(|r| r.path == "repos/acme/app/rulesets/202")
        .expect("legacy ruleset update");
    assert_eq!(legacy_rec.own, 1);
    assert!(legacy_rec.unblocks);
    let legacy_rules = legacy_rec.body.as_ref().unwrap()["rules"]
        .as_array()
        .unwrap();
    assert!(
        !legacy_rules.iter().any(|r| r["type"] == "required_linear_history"),
        "required_linear_history must be removed"
    );
}

#[tokio::test]
async fn test_plan_repo_protection_parses_yaml_and_handles_merge_queue_strict_policy() {
    let ci_yaml = r#"
name: CI
on:
  pull_request:
    branches: [main]
jobs:
  lint:
    name: Lint
    runs-on: ubuntu-latest
    steps:
      - run: echo lint
  matrix-job:
    strategy:
      matrix:
        os: [ubuntu-latest, macos-latest]
    runs-on: ${{ matrix.os }}
    steps:
      - run: echo matrix
  gated:
    if: github.event_name == 'pull_request'
    runs-on: ubuntu-latest
    steps:
      - run: echo gated
"#;

    let mut workflows = BTreeMap::new();
    workflows.insert(".github/workflows/ci.yml".to_string(), ci_yaml.to_string());
    workflows.insert(
        GUARD_PATH.to_string(),
        GUARD_WORKFLOW.trim_end_matches('\n').to_string(),
    );

    let mock_no_mq = MockTransport::new()
        .expect("mock no mq")
        .with_http_json(
            Method::Get,
            "repos/acme/app/branches/main/protection",
            404,
            json!({ "message": "Branch not protected" }),
        )
        .with_http_json(
            Method::Get,
            "repos/acme/app/rulesets?per_page=100",
            200,
            json!([]),
        )
        .with_http_json(
            Method::Get,
            "repos/acme/app/actions/workflows/privacy-guard.yml",
            200,
            json!({ "state": "active" }),
        )
        .with_http_json(
            Method::Get,
            "repos/acme/app/pulls?state=closed&sort=updated&direction=desc&per_page=100",
            200,
            json!([
                {
                    "number": 99,
                    "merged_at": "2026-01-02T00:00:00Z",
                    "base": { "ref": "main" },
                    "head": { "sha": "botsha" },
                    "user": { "login": "github-actions[bot]" }
                },
                {
                    "number": 42,
                    "merged_at": "2026-01-01T00:00:00Z",
                    "base": { "ref": "main" },
                    "head": { "sha": "head42" },
                    "user": { "login": "alice" }
                }
            ]),
        )
        .with_http_json(
            Method::Get,
            "repos/acme/app/commits/head42/check-runs?per_page=100",
            200,
            json!({
                "check_runs": [
                    { "name": "Lint", "conclusion": "success", "app": { "slug": "github-actions", "id": 15368 }, "check_suite": { "id": 500 } },
                    { "name": "matrix-job (ubuntu-latest)", "conclusion": "success", "app": { "slug": "github-actions", "id": 15368 }, "check_suite": { "id": 500 } },
                    { "name": "gated", "conclusion": "success", "app": { "slug": "github-actions", "id": 15368 }, "check_suite": { "id": 500 } },
                    { "name": "guard-noreply-email", "conclusion": "success", "app": { "slug": "github-actions", "id": 15368 }, "check_suite": { "id": 501 } }
                ]
            }),
        )
        .with_http_json(
            Method::Get,
            "repos/acme/app/actions/runs?head_sha=head42&per_page=100",
            200,
            json!({
                "workflow_runs": [
                    { "check_suite_id": 500, "event": "pull_request", "path": ".github/workflows/ci.yml@refs/pull/42/merge", "workflow_id": 77 }
                ]
            }),
        )
        .with_http_json(
            Method::Get,
            "repos/acme/app/actions/workflows/77",
            200,
            json!({ "state": "active" }),
        );

    let mut store_no_mq = PlanStore::new();
    plan_repo_protection(
        &mock_no_mq,
        &RepoProtectionContext {
            repo: "acme/app".to_string(),
            default_branch: "main".to_string(),
            has_branch: true,
            is_fork: false,
            is_private: false,
            allow_forking: true,
            is_org_owner: true,
            approvals: 1,
            require_codeowner_review: false,
            actions_enabled: Some(true),
            workflows: workflows.clone(),
            workflows_complete: true,
        },
        &mut store_no_mq,
    )
    .await
    .expect("plan protection without merge_queue");

    let create_rec = store_no_mq
        .records()
        .iter()
        .find(|r| {
            r.method == Some(Method::Post)
                && r.path == "repos/acme/app/rulesets"
                && r.body
                    .as_ref()
                    .and_then(|b| b["name"].as_str())
                    == Some("agent-required-checks")
        })
        .expect("create agent-required-checks ruleset");
    let params = &create_rec.body.as_ref().unwrap()["rules"][0]["parameters"];
    assert_eq!(params["strict_required_status_checks_policy"], true);
    let contexts: Vec<&str> = params["required_status_checks"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["context"].as_str())
        .collect();
    assert!(contexts.contains(&"Lint"), "expected Lint in {contexts:?}");
    assert!(contexts.contains(&"guard-noreply-email"), "expected guard-noreply-email in {contexts:?}");
    assert!(contexts.contains(&"guard-no-write-all"), "expected guard-no-write-all in {contexts:?}");
    assert!(!contexts.contains(&"gated"), "if-conditional job must be excluded");
    assert!(
        !contexts.iter().any(|c| c.starts_with("matrix-job")),
        "matrix job must be excluded"
    );

    // Now test with an active merge_queue ruleset covering ~DEFAULT_BRANCH -> strict=false,
    // and private non-fork case (skips guard PR cleanly).
    let merge_queue_ruleset = json!({
        "id": 900,
        "name": "mq",
        "target": "branch",
        "enforcement": "active",
        "conditions": { "ref_name": { "include": ["~DEFAULT_BRANCH"], "exclude": [] } },
        "rules": [{ "type": "merge_queue" }]
    });
    let existing_checks_ruleset = json!({
        "id": 901,
        "name": "agent-required-checks",
        "source_type": "Repository",
        "target": "branch",
        "enforcement": "active",
        "bypass_actors": [],
        "conditions": { "ref_name": { "include": ["~DEFAULT_BRANCH"], "exclude": [] } },
        "rules": [{
            "type": "required_status_checks",
            "parameters": {
                "strict_required_status_checks_policy": true,
                "required_status_checks": [
                    { "context": "Lint", "integration_id": 15368 }
                ]
            }
        }]
    });

    let mut priv_workflows = BTreeMap::new();
    priv_workflows.insert(".github/workflows/ci.yml".to_string(), ci_yaml.to_string());

    let mock_mq_priv = MockTransport::new()
        .expect("mock mq priv")
        .with_http_json(
            Method::Get,
            "repos/acme/priv/branches/main/protection",
            404,
            json!({ "message": "Branch not protected" }),
        )
        .with_http_json(
            Method::Get,
            "repos/acme/priv/rulesets?per_page=100",
            200,
            json!([{ "id": 900 }, { "id": 901 }]),
        )
        .with_http_json(
            Method::Get,
            "repos/acme/priv/rulesets/900",
            200,
            merge_queue_ruleset,
        )
        .with_http_json(
            Method::Get,
            "repos/acme/priv/rulesets/901",
            200,
            existing_checks_ruleset,
        )
        .with_http_json(
            Method::Get,
            "orgs/acme",
            200,
            json!({ "members_can_fork_private_repositories": false }),
        )
        .with_http_json(
            Method::Get,
            "repos/acme/priv/actions/permissions/fork-pr-workflows-private-repos",
            200,
            json!({ "run_workflows_from_fork_pull_requests": false }),
        )
        .with_http_json(
            Method::Get,
            "repos/acme/priv/pulls?state=closed&sort=updated&direction=desc&per_page=100",
            200,
            json!([{
                "number": 42,
                "merged_at": "2026-01-01T00:00:00Z",
                "base": { "ref": "main" },
                "head": { "sha": "head42" },
                "user": { "login": "alice" }
            }]),
        )
        .with_http_json(
            Method::Get,
            "repos/acme/priv/commits/head42/check-runs?per_page=100",
            200,
            json!({
                "check_runs": [
                    { "name": "Lint", "conclusion": "success", "app": { "slug": "github-actions", "id": 15368 }, "check_suite": { "id": 500 } }
                ]
            }),
        )
        .with_http_json(
            Method::Get,
            "repos/acme/priv/actions/runs?head_sha=head42&per_page=100",
            200,
            json!({
                "workflow_runs": [
                    { "check_suite_id": 500, "event": "pull_request", "path": ".github/workflows/ci.yml", "workflow_id": 77 }
                ]
            }),
        )
        .with_http_json(
            Method::Get,
            "repos/acme/priv/actions/workflows/77",
            200,
            json!({ "state": "active" }),
        );

    let mut store_mq = PlanStore::new();
    plan_repo_protection(
        &mock_mq_priv,
        &RepoProtectionContext {
            repo: "acme/priv".to_string(),
            default_branch: "main".to_string(),
            has_branch: true,
            is_fork: false,
            is_private: true,
            allow_forking: false,
            is_org_owner: true,
            approvals: 1,
            require_codeowner_review: false,
            actions_enabled: Some(true),
            workflows: priv_workflows,
            workflows_complete: true,
        },
        &mut store_mq,
    )
    .await
    .expect("plan protection with merge_queue");

    assert!(
        !store_mq.records().iter().any(|r| r.method.is_none()),
        "private non-fork repo should skip guard PR cleanly"
    );
    let update_rec = store_mq
        .records()
        .iter()
        .find(|r| r.method == Some(Method::Put) && r.path == "repos/acme/priv/rulesets/901")
        .expect("update agent-required-checks with strict=false");
    let update_params = &update_rec.body.as_ref().unwrap()["rules"][0]["parameters"];
    assert_eq!(update_params["strict_required_status_checks_policy"], false);
    let kept_contexts: Vec<&str> = update_params["required_status_checks"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["context"].as_str())
        .collect();
    assert!(kept_contexts.contains(&"Lint"));
}

#[tokio::test]
async fn test_send_guard_creates_pr_and_reports_single_skipped_reason_on_failure() {
    let mut store = PlanStore::new();
    store.add_action(PlannedAction {
        action: PlanAction::PrivacyGuard {
            base_branch: "main".to_string(),
            workflow_path: GUARD_PATH.to_string(),
            branch_name: GUARD_BRANCH.to_string(),
            workflow_content: GUARD_WORKFLOW.to_string(),
        },
        repo: "acme/app".to_string(),
        text: format!("privacy guard: add {GUARD_PATH} with a pull request"),
        undo: None,
        why: None,
    });

    // 1. Happy path: creates branch, commits workflow via GraphQL, verifies noreply emails, opens PR.
    let ok_mock = MockTransport::new()
        .expect("ok mock")
        .with_confirm_responses([true, true])
        .with_http_json(
            Method::Get,
            "repos/acme/app/git/ref/heads/main",
            200,
            json!({ "object": { "sha": "base123" } }),
        )
        .with_http_json(
            Method::Post,
            "repos/acme/app/git/refs",
            201,
            json!({ "ref": "refs/heads/github-harden/privacy-guard", "object": { "sha": "base123" } }),
        )
        .with_graphql_json(
            200,
            json!({ "data": { "createCommitOnBranch": { "commit": { "oid": "commit456" } } } }),
        )
        .with_http_json(
            Method::Get,
            "repos/acme/app/commits/commit456",
            200,
            json!({
                "commit": {
                    "author": { "email": "123+alice@users.noreply.github.com" },
                    "committer": { "email": "noreply@github.com" }
                }
            }),
        )
        .with_http_json(
            Method::Post,
            "repos/acme/app/pulls",
            201,
            json!({ "number": 7, "html_url": "https://github.com/acme/app/pull/7" }),
        );

    let ok_report = store
        .apply(&ok_mock, ApplyMode::Grouped)
        .await
        .expect("apply guard ok");
    assert_eq!(ok_report.applied_count, 1);
    assert_eq!(ok_report.failed_count, 0);
    assert!(ok_report.skipped.is_empty());
    assert_eq!(
        ok_report.undo_commands,
        vec!["gh pr close 7 --repo acme/app --delete-branch".to_string()]
    );

    // 2. Failure path: missing workflow OAuth scope -> single clear SKIPPED reason (no duplicate).
    let fail_mock = MockTransport::new()
        .expect("fail mock")
        .with_confirm_responses([true, true])
        .with_http_json(
            Method::Get,
            "repos/acme/app/git/ref/heads/main",
            200,
            json!({ "object": { "sha": "base123" } }),
        )
        .with_http_json(
            Method::Post,
            "repos/acme/app/git/refs",
            201,
            json!({ "ref": "refs/heads/github-harden/privacy-guard", "object": { "sha": "base123" } }),
        )
        .with_graphql_json(
            403,
            json!({
                "message": "refusing to allow an OAuth App to create or update workflow `.github/workflows/privacy-guard.yml` without `workflow` scope"
            }),
        );

    let fail_report = store
        .apply(&fail_mock, ApplyMode::Grouped)
        .await
        .expect("apply guard fail");
    assert_eq!(fail_report.applied_count, 0);
    assert_eq!(fail_report.failed_count, 1);
    assert_eq!(
        fail_report.skipped.len(),
        1,
        "expected exactly one deduplicated SKIPPED entry, got: {:?}",
        fail_report.skipped
    );
    assert!(
        fail_report.skipped[0].contains("workflow") && fail_report.skipped[0].contains("scope"),
        "expected workflow scope reason in {:?}",
        fail_report.skipped[0]
    );
}

#[tokio::test]
async fn test_send_guard_asks_private_email_confirm_once_across_multiple_repos() {
    let mut store = PlanStore::new();
    for repo in ["acme/one", "acme/two"] {
        store.add_action(PlannedAction {
            action: PlanAction::PrivacyGuard {
                base_branch: "main".to_string(),
                workflow_path: GUARD_PATH.to_string(),
                branch_name: GUARD_BRANCH.to_string(),
                workflow_content: GUARD_WORKFLOW.to_string(),
            },
            repo: repo.to_string(),
            text: "privacy guard: add .github/workflows/privacy-guard.yml with a pull request"
                .to_string(),
            undo: None,
            why: Some("needs noreply guard".to_string()),
        });
    }

    // Only 2 confirm responses provided:
    // 1) "Add the privacy guard workflow to these 2 repositories with a pull request?"
    // 2) "Is \"Keep my email addresses private\" on for the account that writes? ..."
    // A second per-repo email confirm would fall back to false and fail acme/two.
    let mut mock = MockTransport::new()
        .expect("guard once mock")
        .with_confirm_responses([true, true]);
    for repo in ["acme/one", "acme/two"] {
        mock = mock
            .with_http_json(
                Method::Get,
                format!("repos/{repo}/git/ref/heads/main"),
                200,
                json!({ "object": { "sha": "base123" } }),
            )
            .with_http_json(
                Method::Post,
                format!("repos/{repo}/git/refs"),
                201,
                json!({ "ref": "refs/heads/github-harden/privacy-guard", "object": { "sha": "base123" } }),
            )
            .with_graphql_json(
                200,
                json!({ "data": { "createCommitOnBranch": { "commit": { "oid": "commit456" } } } }),
            )
            .with_http_json(
                Method::Get,
                format!("repos/{repo}/commits/commit456"),
                200,
                json!({ "commit": { "author": { "email": "123+alice@users.noreply.github.com" }, "committer": { "email": "noreply@github.com" } } }),
            )
            .with_http_json(
                Method::Post,
                format!("repos/{repo}/pulls"),
                201,
                json!({ "number": 8 }),
            );
    }

    let report = store
        .apply(&mock, ApplyMode::Grouped)
        .await
        .expect("apply guard for 2 repos");
    assert_eq!(report.applied_count, 2);
    assert_eq!(report.failed_count, 0);
    assert_eq!(mock.recorded_confirms().len(), 2);
}

/// Plans the protection of a repository that has the given rulesets, and returns
/// `strict_required_status_checks_policy` from the planned `agent-required-checks` ruleset.
async fn planned_strict_policy(case: &str, rulesets: &[Value]) -> bool {
    let ci_yaml = "name: CI\non:\n  pull_request:\n    branches: [main]\njobs:\n  lint:\n    name: Lint\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo lint\n";
    let mut workflows = BTreeMap::new();
    workflows.insert(".github/workflows/ci.yml".to_string(), ci_yaml.to_string());
    workflows.insert(
        GUARD_PATH.to_string(),
        GUARD_WORKFLOW.trim_end_matches('\n').to_string(),
    );

    let ids: Vec<Value> = rulesets.iter().map(|r| json!({ "id": r["id"] })).collect();
    let mut mock = MockTransport::new()
        .expect("mock")
        .with_http_json(
            Method::Get,
            "repos/acme/app/branches/main/protection",
            404,
            json!({ "message": "Branch not protected" }),
        )
        .with_http_json(
            Method::Get,
            "repos/acme/app/rulesets?per_page=100",
            200,
            json!(ids),
        )
        .with_http_json(
            Method::Get,
            "repos/acme/app/actions/workflows/privacy-guard.yml",
            200,
            json!({ "state": "active" }),
        )
        .with_http_json(
            Method::Get,
            "repos/acme/app/pulls?state=closed&sort=updated&direction=desc&per_page=100",
            200,
            json!([{
                "number": 42,
                "merged_at": "2026-01-01T00:00:00Z",
                "base": { "ref": "main" },
                "head": { "sha": "head42" },
                "user": { "login": "alice" }
            }]),
        )
        .with_http_json(
            Method::Get,
            "repos/acme/app/commits/head42/check-runs?per_page=100",
            200,
            json!({
                "check_runs": [
                    { "name": "Lint", "conclusion": "success", "app": { "slug": "github-actions", "id": 15368 }, "check_suite": { "id": 500 } },
                    { "name": "guard-noreply-email", "conclusion": "success", "app": { "slug": "github-actions", "id": 15368 }, "check_suite": { "id": 501 } }
                ]
            }),
        )
        .with_http_json(
            Method::Get,
            "repos/acme/app/actions/runs?head_sha=head42&per_page=100",
            200,
            json!({
                "workflow_runs": [
                    { "check_suite_id": 500, "event": "pull_request", "path": ".github/workflows/ci.yml@refs/pull/42/merge", "workflow_id": 77 }
                ]
            }),
        )
        .with_http_json(
            Method::Get,
            "repos/acme/app/actions/workflows/77",
            200,
            json!({ "state": "active" }),
        );
    for ruleset in rulesets {
        mock = mock.with_http_json(
            Method::Get,
            format!("repos/acme/app/rulesets/{}", ruleset["id"]),
            200,
            ruleset.clone(),
        );
    }

    let mut store = PlanStore::new();
    plan_repo_protection(
        &mock,
        &RepoProtectionContext {
            repo: "acme/app".to_string(),
            default_branch: "main".to_string(),
            has_branch: true,
            is_fork: false,
            is_private: false,
            allow_forking: true,
            is_org_owner: true,
            approvals: 1,
            require_codeowner_review: false,
            actions_enabled: Some(true),
            workflows,
            workflows_complete: true,
        },
        &mut store,
    )
    .await
    .unwrap_or_else(|e| panic!("{case}: plan repo protection: {e:?}"));

    let create_rec = store
        .records()
        .iter()
        .find(|r| {
            r.method == Some(Method::Post)
                && r.path == "repos/acme/app/rulesets"
                && r.body.as_ref().and_then(|b| b["name"].as_str())
                    == Some("agent-required-checks")
        })
        .unwrap_or_else(|| panic!("{case}: no agent-required-checks ruleset is planned"));
    create_rec.body.as_ref().unwrap()["rules"][0]["parameters"]
        ["strict_required_status_checks_policy"]
        .as_bool()
        .unwrap_or_else(|| panic!("{case}: the planned ruleset has no strict policy value"))
}

#[tokio::test]
async fn test_strict_required_status_checks_policy_matches_active_default_branch_merge_queue() {
    let merge_queue = |target: &str, enforcement: &str, include: &str| {
        json!({
            "id": 900,
            "name": "mq",
            "target": target,
            "enforcement": enforcement,
            "conditions": { "ref_name": { "include": [include], "exclude": [] } },
            "rules": [{ "type": "merge_queue" }]
        })
    };
    let cases: Vec<(&str, Vec<Value>, bool)> = vec![
        ("no ruleset", vec![], true),
        (
            "merge queue in evaluate mode",
            vec![merge_queue("branch", "evaluate", "~DEFAULT_BRANCH")],
            true,
        ),
        (
            "merge queue on a tag target",
            vec![merge_queue("tag", "active", "~ALL")],
            true,
        ),
        (
            "merge queue on a feature branch",
            vec![merge_queue("branch", "active", "refs/heads/feature")],
            true,
        ),
        (
            "active merge queue on ~ALL",
            vec![merge_queue("branch", "active", "~ALL")],
            false,
        ),
        (
            "active merge queue on ~DEFAULT_BRANCH",
            vec![merge_queue("branch", "active", "~DEFAULT_BRANCH")],
            false,
        ),
        (
            "active merge queue on refs/heads/main",
            vec![merge_queue("branch", "active", "refs/heads/main")],
            false,
        ),
    ];

    for (case, rulesets, expected) in cases {
        assert_eq!(
            planned_strict_policy(case, &rulesets).await,
            expected,
            "strict policy for case: {case}"
        );
    }
}

#[tokio::test]
async fn test_missing_guard_workflow_plans_check_removal_before_guard_pull_request() {
    let existing_checks_ruleset = json!({
        "id": 901,
        "name": "agent-required-checks",
        "source_type": "Repository",
        "target": "branch",
        "enforcement": "active",
        "bypass_actors": [],
        "conditions": { "ref_name": { "include": ["~DEFAULT_BRANCH"], "exclude": [] } },
        "rules": [{
            "type": "required_status_checks",
            "parameters": {
                "strict_required_status_checks_policy": true,
                "required_status_checks": [
                    { "context": "Lint", "integration_id": 15368 },
                    { "context": "guard-noreply-email", "integration_id": 15368 }
                ]
            }
        }]
    });
    let mock = MockTransport::new()
        .expect("mock")
        .with_http_json(
            Method::Get,
            "repos/acme/app/branches/main/protection",
            404,
            json!({ "message": "Branch not protected" }),
        )
        .with_http_json(
            Method::Get,
            "repos/acme/app/rulesets?per_page=100",
            200,
            json!([{ "id": 901 }]),
        )
        .with_http_json(
            Method::Get,
            "repos/acme/app/rulesets/901",
            200,
            existing_checks_ruleset,
        )
        .with_http_json(
            Method::Get,
            format!("repos/acme/app/pulls?state=open&head=acme:{GUARD_BRANCH}"),
            200,
            json!([]),
        );

    let mut store = PlanStore::new();
    plan_repo_protection(
        &mock,
        &RepoProtectionContext {
            repo: "acme/app".to_string(),
            default_branch: "main".to_string(),
            has_branch: true,
            is_fork: false,
            is_private: false,
            allow_forking: true,
            is_org_owner: true,
            approvals: 1,
            require_codeowner_review: false,
            actions_enabled: Some(true),
            workflows: BTreeMap::new(),
            workflows_complete: true,
        },
        &mut store,
    )
    .await
    .expect("plan repo protection");

    let texts: Vec<&str> = store.records().iter().map(|r| r.text.as_str()).collect();
    let removal = texts
        .iter()
        .position(|t| t.contains("remove the required checks guard-noreply-email"))
        .unwrap_or_else(|| panic!("no removal of the guard checks is planned: {texts:?}"));
    let guard_pr = texts
        .iter()
        .position(|t| t.starts_with("privacy guard: add "))
        .unwrap_or_else(|| panic!("no privacy guard pull request is planned: {texts:?}"));
    assert!(
        removal < guard_pr,
        "the removal of the guard checks must come before the guard pull request: {texts:?}"
    );
}
