use github_harden::plan_store::{ApplyMode, PlanMethod, PlanRecord, PlanStore};
use github_harden::policy::{
    managed_git_config_keys, strict_required_status_checks_policy, MergeSettings,
};
use github_harden::transport::{Method, MockTransport};
use serde_json::json;

#[tokio::test]
async fn test_plan_store_orders_unblockers_holds_blocked_and_tracks_undo() {
    let mut store = PlanStore::new();
    let merge_body = MergeSettings::default().to_json_value();

    // Record merge settings BEFORE the unblocker to verify priority/unblocker ordering
    // runs the unblocker first.
    store.add(PlanRecord {
        priority: 10,
        own: 0,
        method: PlanMethod::Http(Method::Patch),
        path: "repos/octocat/repo-a".to_string(),
        body: Some(merge_body.clone()),
        text: "merge settings (one PATCH): allow_auto_merge true -> false".to_string(),
        repo: "octocat/repo-a".to_string(),
        undo: Some("gh api --method PATCH repos/octocat/repo-a -f allow_auto_merge=true".to_string()),
        why: Some("Merge commits keep the true history.".to_string()),
        unblocks: false,
    });

    store.add(PlanRecord {
        priority: 1,
        own: 1,
        method: PlanMethod::Http(Method::Put),
        path: "repos/octocat/repo-a/rulesets/42".to_string(),
        body: Some(json!({ "name": "legacy-ruleset", "enforcement": "active" })),
        text: "update ruleset legacy-ruleset (id 42): allow merge commits".to_string(),
        repo: "octocat/repo-a".to_string(),
        undo: Some("gh api --method PUT repos/octocat/repo-a/rulesets/42 --input -".to_string()),
        why: Some("An older ruleset blocks merge commits.".to_string()),
        unblocks: true,
    });

    // Second repo whose unblocker fails -> its merge settings must be held.
    store.add(PlanRecord {
        priority: 10,
        own: 0,
        method: PlanMethod::Http(Method::Patch),
        path: "repos/octocat/repo-b".to_string(),
        body: Some(merge_body),
        text: "merge settings (one PATCH): delete_branch_on_merge false -> true".to_string(),
        repo: "octocat/repo-b".to_string(),
        undo: Some(
            "gh api --method PATCH repos/octocat/repo-b -f delete_branch_on_merge=false".to_string(),
        ),
        why: Some("Delete on merge removes stale branches.".to_string()),
        unblocks: false,
    });

    store.add(PlanRecord {
        priority: 1,
        own: 1,
        method: PlanMethod::Http(Method::Put),
        path: "repos/octocat/repo-b/rulesets/99".to_string(),
        body: Some(json!({ "name": "legacy-ruleset", "enforcement": "active" })),
        text: "update ruleset legacy-ruleset (id 99): allow merge commits".to_string(),
        repo: "octocat/repo-b".to_string(),
        undo: Some("gh api --method PUT repos/octocat/repo-b/rulesets/99 --input -".to_string()),
        why: Some("An older ruleset blocks merge commits.".to_string()),
        unblocks: true,
    });

    assert_eq!(store.counts(), (2, 2));

    // Grouped confirm: 1st confirm = low-risk group (true), 2nd confirm = own group (true).
    let mock = MockTransport::new()
        .expect("mock transport")
        .with_confirm_responses([true, true])
        .with_http_json(Method::Put, "repos/octocat/repo-a/rulesets/42", 200, json!({}))
        .with_http_json(
            Method::Put,
            "repos/octocat/repo-b/rulesets/99",
            422,
            json!({ "message": "Validation Failed" }),
        )
        .with_http_json(Method::Patch, "repos/octocat/repo-a", 200, json!({}));

    let report = store
        .apply(&mock, ApplyMode::Grouped)
        .await
        .expect("apply plan");

    assert_eq!(report.applied_count, 2);
    assert_eq!(report.failed_count, 1);
    assert!(report.held_repos.contains("octocat/repo-b"));
    assert!(!report.held_repos.contains("octocat/repo-a"));

    // Exact undo commands collected only for the 2 applied changes, in execution order:
    // unblocker for repo-a first, then merge settings for repo-a.
    assert_eq!(
        report.undo_commands,
        vec![
            "gh api --method PUT repos/octocat/repo-a/rulesets/42 --input -".to_string(),
            "gh api --method PATCH repos/octocat/repo-a -f allow_auto_merge=true".to_string(),
        ]
    );

    // Verify HTTP requests: repo-a unblocker before repo-a merge settings,
    // and repo-b merge settings was NEVER sent because its unblocker failed.
    let reqs = mock.recorded_requests();
    let paths: Vec<(Method, String)> = reqs.iter().map(|r| (r.method, r.path.clone())).collect();
    assert_eq!(
        paths,
        vec![
            (Method::Put, "repos/octocat/repo-a/rulesets/42".to_string()),
            (Method::Put, "repos/octocat/repo-b/rulesets/99".to_string()),
            (Method::Patch, "repos/octocat/repo-a".to_string()),
        ]
    );
}

#[test]
fn test_policy_defaults_keep_auto_merge_false_and_rerere_unset() {
    let defaults = MergeSettings::default();
    assert!(!defaults.allow_auto_merge);
    assert!(defaults.delete_branch_on_merge);
    assert!(defaults.allow_merge_commit);
    assert!(defaults.allow_squash_merge);
    assert!(defaults.allow_rebase_merge);
    assert!(defaults.allow_update_branch);

    let json_body = defaults.to_json_value();
    assert_eq!(json_body["allow_auto_merge"], json!(false));
    assert_eq!(json_body["delete_branch_on_merge"], json!(true));
    assert_eq!(json_body["allow_merge_commit"], json!(true));
    assert_eq!(json_body["allow_squash_merge"], json!(true));
    assert_eq!(json_body["allow_rebase_merge"], json!(true));
    assert!(json_body.get("rerere").is_none());
    assert!(json_body.get("rerere.enabled").is_none());

    assert!(
        !managed_git_config_keys()
            .iter()
            .any(|key| key.contains("rerere")),
        "rerere.enabled must never be set"
    );

    // Matching repo produces no diff.
    let compliant = json!({
        "allow_merge_commit": true,
        "allow_squash_merge": true,
        "allow_rebase_merge": true,
        "delete_branch_on_merge": true,
        "allow_update_branch": true,
        "allow_auto_merge": false
    });
    assert_eq!(defaults.diff_against(&compliant), None);

    // Non-compliant repo produces a diff.
    let non_compliant = json!({
        "allow_merge_commit": true,
        "allow_squash_merge": true,
        "allow_rebase_merge": true,
        "delete_branch_on_merge": false,
        "allow_update_branch": true,
        "allow_auto_merge": true
    });
    let diff = defaults
        .diff_against(&non_compliant)
        .expect("expected diff");
    assert!(diff.contains("allow_auto_merge true -> false"));
    assert!(diff.contains("delete_branch_on_merge false -> true"));

    // strict_required_status_checks_policy defaults to true.
    assert!(strict_required_status_checks_policy(&[], "main"));

    // An evaluate-only merge_queue ruleset keeps strict=true.
    let eval_mq = vec![json!({
        "target": "branch",
        "enforcement": "evaluate",
        "conditions": { "ref_name": { "include": ["~DEFAULT_BRANCH"] } },
        "rules": [{ "type": "merge_queue" }]
    })];
    assert!(strict_required_status_checks_policy(&eval_mq, "main"));

    // An active merge_queue ruleset covering the default branch sets strict=false.
    let active_mq = vec![json!({
        "target": "branch",
        "enforcement": "active",
        "conditions": { "ref_name": { "include": ["refs/heads/main"] } },
        "rules": [{ "type": "merge_queue" }]
    })];
    assert!(!strict_required_status_checks_policy(&active_mq, "main"));
}

#[tokio::test]
async fn test_plan_store_records_declined_low_and_own_items_in_skipped() {
    let mut store = PlanStore::new();
    let merge_body = MergeSettings::default().to_json_value();

    store.add(PlanRecord {
        priority: 10,
        own: 0,
        method: PlanMethod::Http(Method::Patch),
        path: "repos/octocat/repo-a".to_string(),
        body: Some(merge_body),
        text: "merge settings (one PATCH): allow_auto_merge true -> false".to_string(),
        repo: "octocat/repo-a".to_string(),
        undo: None,
        why: None,
        unblocks: false,
    });

    store.add(PlanRecord {
        priority: 1,
        own: 1,
        method: PlanMethod::Http(Method::Put),
        path: "repos/octocat/repo-a/rulesets/42".to_string(),
        body: Some(json!({ "name": "legacy-ruleset", "enforcement": "active" })),
        text: "update ruleset legacy-ruleset (id 42): allow merge commits".to_string(),
        repo: "octocat/repo-a".to_string(),
        undo: None,
        why: None,
        unblocks: true,
    });

    let grouped_mock = MockTransport::new()
        .expect("mock transport")
        .with_confirm_responses([false, false]);
    let grouped_report = store
        .apply(&grouped_mock, ApplyMode::Grouped)
        .await
        .expect("apply grouped");

    assert_eq!(grouped_report.applied_count, 0);
    assert!(grouped_report.held_repos.contains("octocat/repo-a"));
    assert_eq!(
        grouped_report.skipped,
        vec![
            "octocat/repo-a: update ruleset legacy-ruleset (id 42): allow merge commits"
                .to_string(),
            "octocat/repo-a: merge settings (one PATCH): allow_auto_merge true -> false"
                .to_string(),
        ]
    );

    let per_item_mock = MockTransport::new()
        .expect("mock transport")
        .with_confirm_responses([false, false]);
    let per_item_report = store
        .apply(&per_item_mock, ApplyMode::PerItem)
        .await
        .expect("apply per-item");

    assert_eq!(per_item_report.applied_count, 0);
    assert!(per_item_report.held_repos.contains("octocat/repo-a"));
    assert_eq!(per_item_report.skipped, grouped_report.skipped);
}
