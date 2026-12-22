use github_harden::findings::{Finding, Owner};
use github_harden::inspector::{format_audit_output, AuditResult};
use github_harden::plan_store::{
    ApplyMode, MergeSettings, PlanAction, PlanStore, PlannedAction, GUARD_BRANCH, GUARD_PATH,
    GUARD_WORKFLOW,
};
use github_harden::transport::{Method, MockTransport};
use serde_json::json;

#[tokio::test]
async fn test_plan_store_orders_unblockers_holds_blocked_and_tracks_undo() {
    let mut store = PlanStore::new();

    // Record merge settings BEFORE the unblocker to verify priority/unblocker ordering
    // runs the unblocker first.
    store.add_action(PlannedAction {
        action: PlanAction::MergeSettings(MergeSettings::default()),
        repo: "octocat/repo-a".to_string(),
        text: "merge settings (one PATCH): allow_auto_merge true -> false".to_string(),
        undo: Some("gh api --method PATCH repos/octocat/repo-a -f allow_auto_merge=true".to_string()),
        why: Some("Merge commits keep the true history.".to_string()),
    });

    store.add_action(PlannedAction {
        action: PlanAction::LegacyRuleset {
            path: "repos/octocat/repo-a/rulesets/42".to_string(),
            body: json!({ "name": "legacy-ruleset", "enforcement": "active" }),
            unblocks: true,
        },
        repo: "octocat/repo-a".to_string(),
        text: "update ruleset legacy-ruleset (id 42): allow merge commits".to_string(),
        undo: Some("gh api --method PUT repos/octocat/repo-a/rulesets/42 --input -".to_string()),
        why: Some("An older ruleset blocks merge commits.".to_string()),
    });

    // Second repo whose unblocker fails -> its merge settings must be held.
    store.add_action(PlannedAction {
        action: PlanAction::MergeSettings(MergeSettings::default()),
        repo: "octocat/repo-b".to_string(),
        text: "merge settings (one PATCH): delete_branch_on_merge false -> true".to_string(),
        undo: Some(
            "gh api --method PATCH repos/octocat/repo-b -f delete_branch_on_merge=false".to_string(),
        ),
        why: Some("Delete on merge removes stale branches.".to_string()),
    });

    store.add_action(PlannedAction {
        action: PlanAction::LegacyRuleset {
            path: "repos/octocat/repo-b/rulesets/99".to_string(),
            body: json!({ "name": "legacy-ruleset", "enforcement": "active" }),
            unblocks: true,
        },
        repo: "octocat/repo-b".to_string(),
        text: "update ruleset legacy-ruleset (id 99): allow merge commits".to_string(),
        undo: Some("gh api --method PUT repos/octocat/repo-b/rulesets/99 --input -".to_string()),
        why: Some("An older ruleset blocks merge commits.".to_string()),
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
fn test_merge_settings_defaults_keep_auto_merge_false() {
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
}

#[tokio::test]
async fn test_plan_store_records_declined_low_and_own_items_in_skipped() {
    let mut store = PlanStore::new();

    store.add_action(PlannedAction {
        action: PlanAction::MergeSettings(MergeSettings::default()),
        repo: "octocat/repo-a".to_string(),
        text: "merge settings (one PATCH): allow_auto_merge true -> false".to_string(),
        undo: None,
        why: None,
    });

    store.add_action(PlannedAction {
        action: PlanAction::LegacyRuleset {
            path: "repos/octocat/repo-a/rulesets/42".to_string(),
            body: json!({ "name": "legacy-ruleset", "enforcement": "active" }),
            unblocks: true,
        },
        repo: "octocat/repo-a".to_string(),
        text: "update ruleset legacy-ruleset (id 42): allow merge commits".to_string(),
        undo: None,
        why: None,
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

#[tokio::test]
async fn test_plan_action_orders_unblockers_holds_merge_settings_and_prompts_by_variant() {
    let mut store = PlanStore::new();
    let custom_merge = MergeSettings {
        allow_auto_merge: true,
        ..MergeSettings::default()
    };

    // Add MergeSettings BEFORE the unblocker, with non-default settings so hold detection
    // cannot rely on matching MergeSettings::default() JSON.
    store.add_action(PlannedAction {
        action: PlanAction::MergeSettings(custom_merge.clone()),
        repo: "octocat/repo-a".to_string(),
        text: "merge settings (one PATCH): delete_branch_on_merge false -> true".to_string(),
        undo: Some("gh api --method PATCH repos/octocat/repo-a -f delete_branch_on_merge=false".to_string()),
        why: None,
    });
    store.add_action(PlannedAction {
        action: PlanAction::LegacyRuleset {
            path: "repos/octocat/repo-a/rulesets/42".to_string(),
            body: json!({ "name": "legacy", "enforcement": "active" }),
            unblocks: true,
        },
        repo: "octocat/repo-a".to_string(),
        text: "update ruleset legacy (id 42): allow merge commits".to_string(),
        undo: None,
        why: None,
    });

    // Second repo: unblocker succeeds, so its MergeSettings must be applied.
    store.add_action(PlannedAction {
        action: PlanAction::MergeSettings(custom_merge),
        repo: "octocat/repo-b".to_string(),
        text: "merge settings (one PATCH): delete_branch_on_merge false -> true".to_string(),
        undo: None,
        why: None,
    });
    store.add_action(PlannedAction {
        action: PlanAction::LegacyRuleset {
            path: "repos/octocat/repo-b/rulesets/99".to_string(),
            body: json!({ "name": "legacy", "enforcement": "active" }),
            unblocks: true,
        },
        repo: "octocat/repo-b".to_string(),
        text: "update ruleset legacy (id 99): allow merge commits".to_string(),
        undo: None,
        why: None,
    });
    store.add_action(PlannedAction {
        action: PlanAction::DisableActions { runs_count: 3 },
        repo: "octocat/repo-c".to_string(),
        text: "Actions -> off (pull_request runs since 2026-01-01: 3)".to_string(),
        undo: None,
        why: None,
    });

    assert_eq!(store.counts(), (2, 3));

    // PerItem order (unblockers first, then priority):
    // 1. LegacyRuleset repo-a (unblocks: true, priority 1, declined -> holds repo-a MergeSettings)
    // 2. LegacyRuleset repo-b (unblocks: true, priority 1, accepted)
    // 3. DisableActions (unblocks: false, priority 0, accepted)
    // 4. Low-risk confirm (accepted -> applies repo-b MergeSettings, holds repo-a)
    let mock = MockTransport::new()
        .expect("mock transport")
        .with_confirm_responses([false, true, true, true])
        .with_http_json(
            Method::Put,
            "repos/octocat/repo-c/actions/permissions",
            200,
            json!({}),
        )
        .with_http_json(
            Method::Put,
            "repos/octocat/repo-b/rulesets/99",
            200,
            json!({}),
        )
        .with_http_json(Method::Patch, "repos/octocat/repo-b", 200, json!({}));

    let report = store
        .apply(&mock, ApplyMode::PerItem)
        .await
        .expect("apply plan actions");

    assert_eq!(report.applied_count, 3);
    assert_eq!(report.failed_count, 0);
    assert!(report.held_repos.contains("octocat/repo-a"));
    assert!(!report.held_repos.contains("octocat/repo-b"));
    assert!(report.skipped.iter().any(|s| {
        s == "not written: octocat/repo-a: merge settings, because an older ruleset still stops merge commits"
    }));

    assert_eq!(
        mock.recorded_confirms(),
        vec![
            "Change this older ruleset?".to_string(),
            "Change this older ruleset?".to_string(),
            "octocat/repo-c runs pull request checks. Turn its Actions off?".to_string(),
            "Write the 2 change(s) that need no own confirm?".to_string(),
        ]
    );
}

#[tokio::test]
async fn test_plan_action_privacy_guard_executes_pr_and_caches_email_confirm_across_repos() {
    let mut store = PlanStore::new();
    for repo in ["acme/app", "acme/lib"] {
        store.add_action(PlannedAction {
            action: PlanAction::PrivacyGuard {
                base_branch: "main".to_string(),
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

    let mut mock = MockTransport::new()
        .expect("mock transport")
        // 1st confirm: grouped own confirm; 2nd confirm: private email confirm (asked once across both repos).
        .with_confirm_responses([true, true]);

    for (repo, pr_num) in [("acme/app", 17_u64), ("acme/lib", 23_u64)] {
        mock = mock
            .with_http_json(
                Method::Get,
                format!("repos/{repo}/git/ref/heads/main"),
                200,
                json!({ "object": { "sha": "base-sha" } }),
            )
            .with_http_json(
                Method::Post,
                format!("repos/{repo}/git/refs"),
                201,
                json!({ "ref": format!("refs/heads/{GUARD_BRANCH}") }),
            )
            .with_graphql_json(
                200,
                json!({ "data": { "createCommitOnBranch": { "commit": { "oid": "commit-sha" } } } }),
            )
            .with_http_json(
                Method::Get,
                format!("repos/{repo}/commits/commit-sha"),
                200,
                json!({
                    "commit": {
                        "author": { "email": "123+octocat@users.noreply.github.com" },
                        "committer": { "email": "noreply@github.com" }
                    }
                }),
            )
            .with_http_json(
                Method::Post,
                format!("repos/{repo}/pulls"),
                201,
                json!({ "number": pr_num }),
            );
    }

    let report = store
        .apply(&mock, ApplyMode::Grouped)
        .await
        .expect("apply privacy guard actions");

    assert_eq!(report.applied_count, 2);
    assert_eq!(report.failed_count, 0);
    assert_eq!(
        report.undo_commands,
        vec![
            "gh pr close 17 --repo acme/app --delete-branch".to_string(),
            "gh pr close 23 --repo acme/lib --delete-branch".to_string(),
        ]
    );
    assert_eq!(
        mock.recorded_confirms(),
        vec![
            "Add the privacy guard workflow to these 2 repositories with a pull request?".to_string(),
            "Is \"Keep my email addresses private\" on for the account that writes? The commit of the privacy guard carries the email of that account (https://github.com/settings/emails).".to_string(),
        ]
    );
}

#[tokio::test]
async fn test_plan_action_remaining_variants_prompts_and_execution() {
    let mut store = PlanStore::new();
    store.add_action(PlannedAction {
        action: PlanAction::ProtectDefaultBranch {
            method: Method::Post,
            path: "repos/octocat/repo-a/rulesets".to_string(),
            body: json!({ "name": "pull-requests", "enforcement": "active" }),
            unblocks: false,
        },
        repo: "octocat/repo-a".to_string(),
        text: "create ruleset \"pull-requests\"".to_string(),
        undo: None,
        why: None,
    });
    store.add_action(PlannedAction {
        action: PlanAction::RequireStatusChecks {
            method: Method::Post,
            path: "repos/octocat/repo-a/rulesets".to_string(),
            body: json!({ "name": "required-checks", "enforcement": "active" }),
        },
        repo: "octocat/repo-a".to_string(),
        text: "create ruleset required-checks".to_string(),
        undo: None,
        why: None,
    });
    store.add_action(PlannedAction {
        action: PlanAction::UpdateProductionEnvironment {
            method: Method::Put,
            path: "repos/octocat/repo-a/environments/production".to_string(),
            body: json!({ "prevent_self_review": true }),
        },
        repo: "octocat/repo-a".to_string(),
        text: "environment production: reviewers".to_string(),
        undo: None,
        why: None,
    });
    store.add_action(PlannedAction {
        action: PlanAction::RemoveGuardChecks {
            ruleset_id: 55,
            body: json!({ "name": "required-checks", "rules": [] }),
        },
        repo: "octocat/repo-a".to_string(),
        text: "ruleset required-checks: remove guard checks".to_string(),
        undo: None,
        why: None,
    });

    let mock = MockTransport::new()
        .expect("mock transport")
        .with_confirm_responses([true, true, true, true])
        .with_http_json(Method::Post, "repos/octocat/repo-a/rulesets", 201, json!({}))
        .with_http_json(Method::Post, "repos/octocat/repo-a/rulesets", 201, json!({}))
        .with_http_json(
            Method::Put,
            "repos/octocat/repo-a/environments/production",
            200,
            json!({}),
        )
        .with_http_json(Method::Put, "repos/octocat/repo-a/rulesets/55", 200, json!({}));

    let report = store
        .apply(&mock, ApplyMode::PerItem)
        .await
        .expect("apply remaining variants");

    assert_eq!(report.applied_count, 4);
    assert_eq!(report.failed_count, 0);
    assert_eq!(
        mock.recorded_confirms(),
        vec![
            "This stops direct pushes to the default branch of octocat/repo-a. Write it?".to_string(),
            "Require these checks on octocat/repo-a?".to_string(),
            "Change the production environment of octocat/repo-a?".to_string(),
            "Remove the guard checks from the required checks of octocat/repo-a?".to_string(),
        ]
    );
}

#[test]
fn free_text_finding_prints_owner_and_text() {
    let mut store = PlanStore::new();
    store.add_finding(Finding::free_text(
        Owner::Repository("acme/app".to_string()),
        "the wiki is open to all users",
    ));
    store.add_finding(Finding::free_text(
        Owner::Organisation("acme".to_string()),
        "cannot read the two-factor requirement",
    ));
    let result = AuditResult {
        store,
        scanned_repos: vec!["acme".to_string(), "acme/app".to_string()],
    };

    let summary = format_audit_output(&result, false);
    assert!(
        summary.contains(concat!(
            "    1. acme/app:\n",
            "       - the wiki is open to all users\n",
            "    2. acme: cannot read the two-factor requirement\n",
            "       Verify after merging PRs: github-harden repo acme/app --details\n",
        )),
        "{summary}"
    );

    let details = format_audit_output(&result, true);
    assert!(
        details.contains(concat!(
            "\n  Repository: acme\n",
            "    1. cannot read the two-factor requirement\n",
            "       fix: needs you: the tool cannot write this\n",
            "\n  Repository: acme/app\n",
            "    2. the wiki is open to all users\n",
            "       fix: needs you: the tool cannot write this\n",
        )),
        "{details}"
    );
}
