use std::collections::HashMap;

use github_harden::app::{inspect_fork, inspect_org, run_app};
use github_harden::checks::GUARD_WORKFLOW;
use github_harden::cli::CommandMode;
use github_harden::plan_store::PlanStore;
use github_harden::transport::{ApiResponse, CommandOutput, Method, MockTransport, Transport};
use serde_json::json;

mod common;
use common::{finding_sentences, ok_rest_fixtures, repo_json};

fn ok_cmd(stdout: &str) -> CommandOutput {
    CommandOutput {
        status: 0,
        stdout: stdout.to_string(),
        stderr: String::new(),
    }
}

#[tokio::test]
async fn test_org_and_fork_inspection_and_audit_fix_flow() {
    // 1. Direct org inspection parity
    let org_transport = MockTransport::new()
        .unwrap()
        .with_http_json(
            Method::Get,
            "user/memberships/orgs/acme",
            200,
            json!({ "state": "active", "role": "admin" }),
        )
        .with_http_json(
            Method::Get,
            "orgs/acme",
            200,
            json!({
                "default_repository_permission": "write",
                "members_can_fork_private_repositories": true,
                "members_can_create_public_repositories": false,
                "two_factor_requirement_enabled": false
            }),
        )
        .with_http_json(
            Method::Get,
            "orgs/acme/actions/permissions/workflow",
            200,
            json!({
                "default_workflow_permissions": "write",
                "can_approve_pull_request_reviews": true
            }),
        )
        .with_http_json(
            Method::Get,
            "orgs/acme/code-security/configurations/defaults",
            200,
            json!([]),
        )
        .with_http_json(
            Method::Get,
            "orgs/acme/code-security/configurations?target_type=global",
            200,
            json!([
                { "id": 10, "name": "Custom" },
                { "id": 42, "name": "GitHub recommended" }
            ]),
        )
        .with_http_json(
            Method::Get,
            "orgs/acme/rulesets?per_page=100",
            403,
            json!({ "message": "Upgrade to GitHub Enterprise" }),
        );

    let mut org_store = PlanStore::new();
    inspect_org(&org_transport, "acme", &mut org_store)
        .await
        .expect("inspect_org");

    assert_eq!(org_store.records().len(), 3);
    assert!(org_store
        .records()
        .iter()
        .any(|r| r.path == "orgs/acme" && r.text.contains("organisation settings:")));
    assert!(org_store
        .records()
        .iter()
        .any(|r| r.path == "orgs/acme/actions/permissions/workflow"));
    assert!(org_store
        .records()
        .iter()
        .any(|r| r.path == "orgs/acme/code-security/configurations/42/defaults"));
    assert!(finding_sentences(&org_store)
        .iter()
        .any(|r| r.contains("two-factor sign-in is not required")
            && r.contains("https://github.com/organizations/acme/settings/security")));

    // 2. Direct fork inspection parity
    let fork_transport = MockTransport::new()
        .unwrap()
        .with_http_json(
            Method::Get,
            "repos/alice/my-fork",
            200,
            json!({
                "fork": true,
                "archived": false,
                "permissions": { "admin": true }
            }),
        )
        .with_http_json(
            Method::Get,
            "repos/alice/my-fork/automated-security-fixes",
            200,
            json!({ "enabled": true }),
        )
        .with_http_json(
            Method::Get,
            "repos/alice/my-fork/actions/permissions",
            200,
            json!({
                "enabled": true,
                "allowed_actions": "all",
                "sha_pinning_required": false
            }),
        )
        .with_http_json(
            Method::Get,
            "repos/alice/my-fork/actions/runs?event=pull_request&created=%3E%3D2026-01-01&per_page=1",
            200,
            json!({ "total_count": 3 }),
        )
        .with_http_json(
            Method::Get,
            "repos/alice/my-fork/pulls?state=open&per_page=100",
            200,
            json!([
                { "number": 7, "user": { "login": "dependabot[bot]" } }
            ]),
        );

    let mut fork_store = PlanStore::new();
    inspect_fork(&fork_transport, "alice/my-fork", "2026-01-01", &mut fork_store)
        .await
        .expect("inspect_fork");

    assert_eq!(fork_store.records().len(), 2);
    let dep_rec = fork_store
        .records()
        .iter()
        .find(|r| r.path == "repos/alice/my-fork/automated-security-fixes")
        .expect("dependabot off record");
    assert_eq!(dep_rec.own, 0);

    let act_rec = fork_store
        .records()
        .iter()
        .find(|r| r.path == "repos/alice/my-fork/actions/permissions")
        .expect("actions off record");
    assert_eq!(act_rec.own, 1);
    assert!(act_rec.text.contains("pull_request runs since 2026-01-01: 3"));
    assert!(finding_sentences(&fork_store)
        .iter()
        .any(|r| r.contains("open Dependabot pull requests: 1")));

    // 3. Full interactive audit + fix flow via run_app
    let transport = MockTransport::new()
        .unwrap()
        .with_interactive(true)
        .with_env("GH_TOKEN", "tok-alice")
        .with_command_output("git", &["config", "get", "user.name"], ok_cmd("alice\n"))
        // resolve_account_token + aud_confirm_account
        .with_http_json(
            Method::Get,
            "user",
            200,
            json!({ "login": "alice", "type": "User", "name": "Alice" }),
        )
        .with_http_json(
            Method::Get,
            "user",
            200,
            json!({ "login": "alice", "type": "User", "name": "Alice" }),
        )
        // audit_list: orgs (admin), orgs (member), repos
        .with_http_json(
            Method::Get,
            "user/memberships/orgs?state=active&per_page=100&page=1",
            200,
            json!([{ "state": "active", "role": "admin", "organization": { "login": "acme" } }]),
        )
        .with_http_json(
            Method::Get,
            "user/repos?affiliation=owner,collaborator,organization_member&per_page=100&page=1",
            200,
            json!([
                {
                    "full_name": "alice/my-fork",
                    "fork": true,
                    "archived": false,
                    "permissions": { "admin": true },
                    "owner": { "login": "alice" }
                }
            ]),
        )
        // audit_account: resolve_account_token(user), user, user/emails, user/keys, user/ssh_signing_keys, local git probes
        .with_http_json(
            Method::Get,
            "user",
            200,
            json!({ "login": "alice", "two_factor_authentication": true }),
        )
        .with_http_json(
            Method::Get,
            "user",
            200,
            json!({ "login": "alice", "two_factor_authentication": true }),
        )
        .with_http_json(
            Method::Get,
            "user",
            200,
            json!({ "login": "alice", "two_factor_authentication": true }),
        )
        .with_http_json(
            Method::Get,
            "user",
            200,
            json!({ "login": "alice", "two_factor_authentication": true }),
        )
        .with_http_json(
            Method::Get,
            "user/emails",
            200,
            json!([{ "email": "alice@users.noreply.github.com", "primary": true, "visibility": "private" }]),
        )
        .with_http_json(Method::Get, "user/keys", 200, json!([]))
        .with_http_json(Method::Get, "user/ssh_signing_keys", 200, json!([]))
        .with_command_output("git", &["config", "get", "user.name"], ok_cmd("alice\n"))
        .with_command_output("git", &["config", "get", "user.email"], ok_cmd("1+alice@users.noreply.github.com\n"))
        .with_command_output("git", &["config", "get", "user.signingkey"], ok_cmd("~/.ssh/id_ed25519.pub\n"))
        .with_command_output("git", &["config", "get", "gpg.format"], ok_cmd("ssh\n"))
        .with_command_output("git", &["config", "get", "commit.gpgsign"], ok_cmd("true\n"))
        .with_command_output("git", &["config", "get", "--type=path", "gpg.ssh.allowedSignersFile"], ok_cmd("~/.config/git/allowed_signers\n"))
        .with_command_output("git", &["config", "get", "hook.private-email.command"], ok_cmd("true\n"))
        .with_command_output("git", &["config", "get", "--type=bool", "hook.private-email.enabled"], ok_cmd("true\n"))
        .with_command_output("git", &["config", "get", "--all", "hook.private-email.event"], ok_cmd("pre-commit\npre-push\n"))
        .with_command_output("git", &["config", "get", "fetch.prune"], ok_cmd("true\n"))
        .with_command_output("git", &["config", "get", "push.autoSetupRemote"], ok_cmd("true\n"))
        .with_command_output("git", &["config", "get", "transfer.fsckObjects"], ok_cmd("true\n"))
        .with_command_output("git", &["config", "get", "fetch.writeCommitGraph"], ok_cmd("true\n"))
        .with_command_output("git", &["config", "get", "core.fsmonitor"], ok_cmd("true\n"))
        .with_command_output("git", &["config", "get", "pull.ff"], ok_cmd("only\n"))
        .with_command_output("git", &["config", "get", "tag.gpgsign"], ok_cmd("true\n"))
        // inspect_org("acme")
        .with_http_json(
            Method::Get,
            "user/memberships/orgs/acme",
            200,
            json!({ "state": "active", "role": "admin" }),
        )
        .with_http_json(
            Method::Get,
            "orgs/acme",
            200,
            json!({
                "default_repository_permission": "read",
                "members_can_fork_private_repositories": false,
                "members_can_create_public_repositories": false,
                "two_factor_requirement_enabled": true
            }),
        )
        .with_http_json(
            Method::Get,
            "orgs/acme/actions/permissions/workflow",
            200,
            json!({
                "default_workflow_permissions": "write",
                "can_approve_pull_request_reviews": false
            }),
        )
        .with_http_json(
            Method::Get,
            "orgs/acme/code-security/configurations/defaults",
            200,
            json!([{ "default_for_new_repos": "all", "configuration": { "name": "GitHub recommended" } }]),
        )
        .with_http_json(
            Method::Get,
            "orgs/acme/rulesets?per_page=100",
            403,
            json!({ "message": "Upgrade to GitHub Enterprise" }),
        )
        // inspect_fork("alice/my-fork")
        .with_http_json(
            Method::Get,
            "repos/alice/my-fork",
            200,
            json!({ "fork": true, "archived": false, "permissions": { "admin": true } }),
        )
        .with_http_json(
            Method::Get,
            "repos/alice/my-fork/automated-security-fixes",
            200,
            json!({ "enabled": true }),
        )
        .with_http_json(
            Method::Get,
            "repos/alice/my-fork/actions/permissions",
            200,
            json!({ "enabled": false }),
        )
        .with_http_json(
            Method::Get,
            "repos/alice/my-fork/pulls?state=open&per_page=100",
            200,
            json!([]),
        )
        // Apply writes (PUT orgs/acme/actions/permissions/workflow, DELETE repos/alice/my-fork/automated-security-fixes)
        .with_http_json(Method::Put, "orgs/acme/actions/permissions/workflow", 200, json!({}))
        .with_http_response(
            Method::Delete,
            "repos/alice/my-fork/automated-security-fixes",
            ApiResponse {
                status: 204,
                headers: HashMap::new(),
                body: String::new(),
            },
        )
        // Read back after apply (re-inspect)
        .with_http_json(
            Method::Get,
            "user/memberships/orgs/acme",
            200,
            json!({ "state": "active", "role": "admin" }),
        )
        .with_http_json(
            Method::Get,
            "orgs/acme",
            200,
            json!({
                "default_repository_permission": "read",
                "members_can_fork_private_repositories": false,
                "members_can_create_public_repositories": false,
                "two_factor_requirement_enabled": true
            }),
        )
        .with_http_json(
            Method::Get,
            "orgs/acme/actions/permissions/workflow",
            200,
            json!({
                "default_workflow_permissions": "read",
                "can_approve_pull_request_reviews": false
            }),
        )
        .with_http_json(
            Method::Get,
            "orgs/acme/code-security/configurations/defaults",
            200,
            json!([{ "default_for_new_repos": "all", "configuration": { "name": "GitHub recommended" } }]),
        )
        .with_http_json(
            Method::Get,
            "orgs/acme/rulesets?per_page=100",
            403,
            json!({ "message": "Upgrade to GitHub Enterprise" }),
        )
        .with_http_json(
            Method::Get,
            "repos/alice/my-fork",
            200,
            json!({ "fork": true, "archived": false, "permissions": { "admin": true } }),
        )
        .with_http_json(
            Method::Get,
            "repos/alice/my-fork/automated-security-fixes",
            404,
            json!({ "message": "Not Found" }),
        )
        .with_http_json(
            Method::Get,
            "repos/alice/my-fork/actions/permissions",
            200,
            json!({ "enabled": false }),
        )
        .with_http_json(
            Method::Get,
            "repos/alice/my-fork/pulls?state=open&per_page=100",
            200,
            json!([]),
        )
        // Confirms: 1) Scan with alice? -> true; 2) Write low-risk changes? -> true; 3) Run account setup? -> false
        .with_confirm_responses([true, true, false]);

    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_app(
        &transport,
        CommandMode::Audit {
            details: false,
            non_interactive: false,
        },
        &mut out,
        &mut err,
    )
    .await
    .expect("run_app");

    assert_eq!(code, 0);
    let stdout = String::from_utf8_lossy(&out);
    assert!(stdout.contains("Fixes the tool can make"));
    assert!(stdout.contains("To undo (as alice): 2 commands"));

    assert!(stdout.contains("Reading back what is still different..."));
    let reqs = transport.recorded_requests();
    for path in ["orgs/acme", "repos/alice/my-fork"] {
        let reads = reqs
            .iter()
            .filter(|r| r.method == Method::Get && r.path == path)
            .count();
        assert!(
            reads >= 2,
            "expected the read-back to read {path} again, got {reads} read(s)"
        );
    }
}

#[tokio::test]
async fn test_non_interactive_audit_exits_1_on_findings_and_0_when_clean() {
    let transport = MockTransport::new()
        .unwrap()
        .with_interactive(false)
        .with_env("GH_TOKEN", "tok-alice")
        .with_command_output("git", &["config", "get", "user.name"], ok_cmd("alice\n"))
        .with_http_json(
            Method::Get,
            "user",
            200,
            json!({ "login": "alice", "type": "User" }),
        )
        .with_http_json(
            Method::Get,
            "user",
            200,
            json!({ "login": "alice", "type": "User" }),
        )
        .with_http_json(
            Method::Get,
            "user/memberships/orgs?state=active&per_page=100&page=1",
            200,
            json!([]),
        )
        .with_http_json(
            Method::Get,
            "user/repos?affiliation=owner,collaborator,organization_member&per_page=100&page=1",
            200,
            json!([
                {
                    "full_name": "alice/my-fork",
                    "fork": true,
                    "archived": false,
                    "permissions": { "admin": true },
                    "owner": { "login": "alice" }
                }
            ]),
        )
        .with_http_json(
            Method::Get,
            "user",
            200,
            json!({ "login": "alice", "two_factor_authentication": true }),
        )
        .with_http_json(
            Method::Get,
            "user",
            200,
            json!({ "login": "alice", "two_factor_authentication": true }),
        )
        .with_http_json(
            Method::Get,
            "user/emails",
            200,
            json!([{ "email": "alice@users.noreply.github.com", "primary": true, "visibility": "private" }]),
        )
        .with_http_json(Method::Get, "user/keys", 200, json!([]))
        .with_http_json(Method::Get, "user/ssh_signing_keys", 200, json!([]))
        .with_command_output("git", &["config", "get", "user.name"], ok_cmd("alice\n"))
        .with_command_output("git", &["config", "get", "user.email"], ok_cmd("1+alice@users.noreply.github.com\n"))
        .with_command_output("git", &["config", "get", "user.signingkey"], ok_cmd("~/.ssh/id_ed25519.pub\n"))
        .with_command_output("git", &["config", "get", "gpg.format"], ok_cmd("ssh\n"))
        .with_command_output("git", &["config", "get", "commit.gpgsign"], ok_cmd("true\n"))
        .with_command_output("git", &["config", "get", "--type=path", "gpg.ssh.allowedSignersFile"], ok_cmd("~/.config/git/allowed_signers\n"))
        .with_command_output("git", &["config", "get", "hook.private-email.command"], ok_cmd("true\n"))
        .with_command_output("git", &["config", "get", "--type=bool", "hook.private-email.enabled"], ok_cmd("true\n"))
        .with_command_output("git", &["config", "get", "--all", "hook.private-email.event"], ok_cmd("pre-commit\npre-push\n"))
        .with_command_output("git", &["config", "get", "fetch.prune"], ok_cmd("true\n"))
        .with_command_output("git", &["config", "get", "push.autoSetupRemote"], ok_cmd("true\n"))
        .with_command_output("git", &["config", "get", "transfer.fsckObjects"], ok_cmd("true\n"))
        .with_command_output("git", &["config", "get", "fetch.writeCommitGraph"], ok_cmd("true\n"))
        .with_command_output("git", &["config", "get", "core.fsmonitor"], ok_cmd("true\n"))
        .with_command_output("git", &["config", "get", "pull.ff"], ok_cmd("only\n"))
        .with_command_output("git", &["config", "get", "tag.gpgsign"], ok_cmd("true\n"))
        // Fork has automated-security-fixes enabled -> 1 finding -> exit 1
        .with_http_json(
            Method::Get,
            "repos/alice/my-fork",
            200,
            json!({ "fork": true, "archived": false, "permissions": { "admin": true } }),
        )
        .with_http_json(
            Method::Get,
            "repos/alice/my-fork/automated-security-fixes",
            200,
            json!({ "enabled": true }),
        )
        .with_http_json(
            Method::Get,
            "repos/alice/my-fork/actions/permissions",
            200,
            json!({ "enabled": false }),
        )
        .with_http_json(
            Method::Get,
            "repos/alice/my-fork/pulls?state=open&per_page=100",
            200,
            json!([]),
        );

    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_app(
        &transport,
        CommandMode::Audit {
            details: true,
            non_interactive: true,
        },
        &mut out,
        &mut err,
    )
    .await
    .expect("run_app");

    assert_eq!(code, 1);
    let stdout = String::from_utf8_lossy(&out);
    assert!(stdout.contains("Repository: alice/my-fork"));
    assert!(stdout.contains("Dependabot security updates -> off"));
}

#[tokio::test]
async fn test_subcommands_help_org_and_forks() {
    let transport = MockTransport::new().unwrap();
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_app(&transport, CommandMode::Help, &mut out, &mut err)
        .await
        .expect("help");
    assert_eq!(code, 0);
    assert!(String::from_utf8_lossy(&out).contains("usage: github-harden"));

    // Non-interactive `org` with clean org returns 0
    let org_transport = MockTransport::new()
        .unwrap()
        .with_interactive(false)
        .with_env("GH_TOKEN", "tok-alice")
        .with_command_output("git", &["config", "get", "user.name"], ok_cmd("alice\n"))
        .with_http_json(Method::Get, "user", 200, json!({ "login": "alice" }))
        .with_http_json(Method::Get, "user", 200, json!({ "login": "alice" }))
        .with_http_json(
            Method::Get,
            "user/memberships/orgs/acme",
            200,
            json!({ "state": "active", "role": "admin" }),
        )
        .with_http_json(
            Method::Get,
            "orgs/acme",
            200,
            json!({
                "default_repository_permission": "read",
                "members_can_fork_private_repositories": false,
                "members_can_create_public_repositories": false,
                "two_factor_requirement_enabled": true
            }),
        )
        .with_http_json(
            Method::Get,
            "orgs/acme/actions/permissions/workflow",
            200,
            json!({
                "default_workflow_permissions": "read",
                "can_approve_pull_request_reviews": false
            }),
        )
        .with_http_json(
            Method::Get,
            "orgs/acme/code-security/configurations/defaults",
            200,
            json!([{ "default_for_new_repos": "all", "configuration": { "name": "GitHub recommended" } }]),
        )
        .with_http_json(
            Method::Get,
            "orgs/acme/rulesets?per_page=100",
            403,
            json!({ "message": "Upgrade to GitHub Enterprise" }),
        );

    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_app(
        &org_transport,
        CommandMode::Org {
            details: false,
            orgs: vec!["acme".to_string()],
        },
        &mut out,
        &mut err,
    )
    .await
    .expect("org");
    assert_eq!(code, 0);
}

#[tokio::test]
async fn test_audit_paginates_org_memberships_and_user_repos() {
    let orgs_page1: Vec<_> = (0..100)
        .map(|i| json!({ "state": "active", "role": "member", "organization": { "login": format!("member-org-{i:03}") } }))
        .collect();
    let repos_page1: Vec<_> = (0..100)
        .map(|i| {
            json!({
                "full_name": format!("other/repo-{i:03}"),
                "fork": false,
                "archived": false,
                "permissions": { "admin": false },
                "owner": { "login": "other" }
            })
        })
        .collect();

    let mock = MockTransport::new()
        .unwrap()
        .with_env("GH_TOKEN", "tok-alice")
        .with_command_output("git", &["config", "get", "user.name"], ok_cmd("alice"))
        .with_http_json(
            Method::Get,
            "user",
            200,
            json!({ "login": "alice", "type": "User" }),
        )
        .with_http_json(
            Method::Get,
            "user",
            200,
            json!({ "login": "alice", "type": "User" }),
        )
        .with_http_json(
            Method::Get,
            "user/memberships/orgs?state=active&per_page=100&page=1",
            200,
            json!(orgs_page1),
        )
        .with_http_json(
            Method::Get,
            "user/memberships/orgs?state=active&per_page=100&page=2",
            200,
            json!([{ "state": "active", "role": "admin", "organization": { "login": "page2-org" } }]),
        )
        .with_http_json(
            Method::Get,
            "user/repos?affiliation=owner,collaborator,organization_member&per_page=100&page=1",
            200,
            json!(repos_page1),
        )
        .with_http_json(
            Method::Get,
            "user/repos?affiliation=owner,collaborator,organization_member&per_page=100&page=2",
            200,
            json!([{
                "full_name": "alice/page2-fork",
                "fork": true,
                "archived": false,
                "permissions": { "admin": true },
                "owner": { "login": "alice" }
            }]),
        )
        // audit_account (clean): resolve_account_token + audit_account Get user
        .with_http_json(
            Method::Get,
            "user",
            200,
            json!({ "login": "alice", "type": "User" }),
        )
        .with_http_json(
            Method::Get,
            "user",
            200,
            json!({ "login": "alice", "two_factor_authentication": true }),
        )
        .with_http_json(
            Method::Get,
            "user/emails",
            200,
            json!([{ "email": "1+alice@users.noreply.github.com", "primary": true, "visibility": "private" }]),
        )
        .with_http_json(
            Method::Get,
            "user/keys",
            200,
            json!([{ "key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest" }]),
        )
        .with_http_json(
            Method::Get,
            "user/ssh_signing_keys",
            200,
            json!([{ "key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest" }]),
        )
        .with_command_output("git", &["config", "get", "user.name"], ok_cmd("alice"))
        .with_command_output(
            "git",
            &["config", "get", "user.email"],
            ok_cmd("1+alice@users.noreply.github.com"),
        )
        .with_command_output(
            "git",
            &["config", "get", "user.signingkey"],
            ok_cmd("~/.ssh/id_ed25519.pub"),
        )
        .with_command_output("git", &["config", "get", "gpg.format"], ok_cmd("ssh"))
        .with_command_output("git", &["config", "get", "commit.gpgsign"], ok_cmd("true"))
        .with_command_output(
            "git",
            &["config", "get", "--type=path", "gpg.ssh.allowedSignersFile"],
            ok_cmd("~/.ssh/allowed_signers"),
        )
        .with_command_output("git", &["config", "get", "fetch.prune"], ok_cmd("true"))
        .with_command_output("git", &["config", "get", "push.autoSetupRemote"], ok_cmd("true"))
        .with_command_output("git", &["config", "get", "transfer.fsckObjects"], ok_cmd("true"))
        .with_command_output("git", &["config", "get", "fetch.writeCommitGraph"], ok_cmd("true"))
        .with_command_output("git", &["config", "get", "core.fsmonitor"], ok_cmd("true"))
        .with_command_output("git", &["config", "get", "pull.ff"], ok_cmd("only"))
        .with_command_output("git", &["config", "get", "tag.gpgsign"], ok_cmd("true"))
        .with_command_output(
            "git",
            &["config", "get", "hook.private-email.command"],
            ok_cmd(""),
        )
        // inspect_org for page2-org (clean)
        .with_http_json(
            Method::Get,
            "user/memberships/orgs/page2-org",
            200,
            json!({ "state": "active", "role": "admin" }),
        )
        .with_http_json(
            Method::Get,
            "orgs/page2-org",
            200,
            json!({
                "default_repository_permission": "read",
                "members_can_fork_private_repositories": false,
                "members_can_create_public_repositories": false,
                "two_factor_requirement_enabled": true
            }),
        )
        .with_http_json(
            Method::Get,
            "orgs/page2-org/actions/permissions/workflow",
            200,
            json!({
                "default_workflow_permissions": "read",
                "can_approve_pull_request_reviews": false
            }),
        )
        .with_http_json(
            Method::Get,
            "orgs/page2-org/code-security/configurations/defaults",
            200,
            json!([{ "configuration": { "id": 1 } }]),
        )
        .with_http_json(
            Method::Get,
            "orgs/page2-org/rulesets?per_page=100",
            200,
            json!([]),
        )
        // inspect_fork for alice/page2-fork (clean)
        .with_http_json(
            Method::Get,
            "repos/alice/page2-fork",
            200,
            json!({
                "fork": true,
                "archived": false,
                "permissions": { "admin": true }
            }),
        )
        .with_http_json(
            Method::Get,
            "repos/alice/page2-fork/automated-security-fixes",
            200,
            json!({ "enabled": true }),
        )
        .with_http_json(
            Method::Get,
            "repos/alice/page2-fork/actions/permissions",
            200,
            json!({ "enabled": false }),
        )
        .with_http_json(
            Method::Get,
            "repos/alice/page2-fork/pulls?state=open&per_page=100",
            200,
            json!([]),
        );

    mock.write_file(
        &mock.home_dir().join(".ssh/id_ed25519.pub"),
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest alice\n",
    )
    .await
    .unwrap();
    mock.write_file(
        &mock.home_dir().join(".ssh/allowed_signers"),
        "1+alice@users.noreply.github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest\n",
    )
    .await
    .unwrap();

    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_app(
        &mock,
        CommandMode::Audit {
            details: false,
            non_interactive: true,
        },
        &mut out,
        &mut err,
    )
    .await
    .expect("paginated audit");
    assert!(code == 0 || code == 1);

    let reqs = mock.recorded_requests();
    assert!(
        reqs.iter()
            .any(|r| r.path == "orgs/page2-org"),
        "expected page 2 org to be inspected"
    );
    assert!(
        reqs.iter()
            .any(|r| r.path == "repos/alice/page2-fork"),
        "expected page 2 fork to be inspected"
    );
}

#[tokio::test]
async fn test_run_app_propagates_account_wizard_error() {
    let mock = MockTransport::new()
        .unwrap()
        .with_interactive(true)
        .with_env("GH_TOKEN", "tok-alice")
        .with_command_output("git", &["config", "get", "user.name"], ok_cmd("alice"))
        .with_http_json(
            Method::Get,
            "user",
            200,
            json!({ "login": "alice", "type": "User" }),
        )
        .with_http_json(
            Method::Get,
            "user",
            200,
            json!({ "login": "alice", "type": "User" }),
        )
        .with_http_json(
            Method::Get,
            "user/memberships/orgs?state=active&per_page=100&page=1",
            200,
            json!([]),
        )
        .with_http_json(
            Method::Get,
            "user/repos?affiliation=owner,collaborator,organization_member&per_page=100&page=1",
            200,
            json!([]),
        )
        // audit_account finds an actionable issue (no SSH key file)
        .with_http_json(
            Method::Get,
            "user",
            200,
            json!({ "login": "alice", "two_factor_authentication": true }),
        )
        .with_http_json(
            Method::Get,
            "user/emails",
            200,
            json!([{ "email": "1+alice@users.noreply.github.com", "primary": true, "visibility": "private" }]),
        )
        .with_http_json(Method::Get, "user/keys", 200, json!([]))
        .with_http_json(Method::Get, "user/ssh_signing_keys", 200, json!([]))
        .with_command_output("git", &["config", "get", "user.name"], ok_cmd("alice"))
        .with_command_output(
            "git",
            &["config", "get", "user.email"],
            ok_cmd("1+alice@users.noreply.github.com"),
        )
        .with_command_output("git", &["config", "get", "user.signingkey"], ok_cmd(""))
        .with_command_output("git", &["config", "get", "gpg.format"], ok_cmd("ssh"))
        .with_command_output("git", &["config", "get", "commit.gpgsign"], ok_cmd("true"))
        .with_command_output(
            "git",
            &["config", "get", "--type=path", "gpg.ssh.allowedSignersFile"],
            ok_cmd("~/.ssh/allowed_signers"),
        )
        .with_command_output("git", &["config", "get", "fetch.prune"], ok_cmd("true"))
        .with_command_output("git", &["config", "get", "push.autoSetupRemote"], ok_cmd("true"))
        .with_command_output("git", &["config", "get", "transfer.fsckObjects"], ok_cmd("true"))
        .with_command_output("git", &["config", "get", "fetch.writeCommitGraph"], ok_cmd("true"))
        .with_command_output("git", &["config", "get", "core.fsmonitor"], ok_cmd("true"))
        .with_command_output("git", &["config", "get", "pull.ff"], ok_cmd("only"))
        .with_command_output("git", &["config", "get", "tag.gpgsign"], ok_cmd("true"))
        .with_command_output(
            "git",
            &["config", "get", "hook.private-email.command"],
            ok_cmd(""),
        )
        // Confirm running account_wizard, then provide an invalid login to trigger AccountError::InvalidLogin
        .with_confirm_responses([true])
        .with_prompt_responses(["invalid login!"]);

    let mut out = Vec::new();
    let mut err = Vec::new();
    let res = run_app(
        &mock,
        CommandMode::Audit {
            details: false,
            non_interactive: false,
        },
        &mut out,
        &mut err,
    )
    .await;

    assert!(
        res.is_err(),
        "expected run_app to propagate account_wizard error, got: {res:?}"
    );
}

const KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest";
const HOOK_FILE: &str = "~/.config/git/hooks/pre-push/private-email.bash";

fn listed_repo(full_name: &str, fork: bool) -> serde_json::Value {
    json!({
        "full_name": full_name,
        "fork": fork,
        "archived": false,
        "permissions": { "admin": true },
        "owner": { "login": "alice" }
    })
}

// The account alice with no account finding and no organisation. One call
// gives the replies for one scan of the account.
fn account_scan_fixtures(mut mock: MockTransport, user_repos: serde_json::Value) -> MockTransport {
    mock = mock
        .with_http_json(
            Method::Get,
            "user/memberships/orgs?state=active&per_page=100&page=1",
            200,
            json!([]),
        )
        .with_http_json(
            Method::Get,
            "user/repos?affiliation=owner,collaborator,organization_member&per_page=100&page=1",
            200,
            user_repos,
        )
        .with_http_json(
            Method::Get,
            "user/emails",
            200,
            json!([{ "email": "1+alice@users.noreply.github.com", "primary": true, "visibility": "private" }]),
        )
        .with_http_json(Method::Get, "user/keys", 200, json!([{ "key": KEY }]))
        .with_http_json(Method::Get, "user/ssh_signing_keys", 200, json!([{ "key": KEY }]));
    // The scan reads the user and the git login two times before the account
    // audit, and the account audit reads the user two times more.
    for _ in 0..2 {
        mock = mock
            .with_http_json(Method::Get, "user", 200, json!({ "login": "alice", "type": "User" }))
            .with_command_output("git", &["config", "get", "user.name"], ok_cmd("alice\n"));
    }
    for _ in 0..2 {
        mock = mock.with_http_json(
            Method::Get,
            "user",
            200,
            json!({ "login": "alice", "two_factor_authentication": true }),
        );
    }
    let hook_command = format!("bash {HOOK_FILE}");
    for (args, value) in [
        (&["config", "get", "user.email"][..], "1+alice@users.noreply.github.com"),
        (&["config", "get", "user.signingkey"], "~/.ssh/work-github-alice.pub"),
        (&["config", "get", "gpg.format"], "ssh"),
        (&["config", "get", "commit.gpgsign"], "true"),
        (&["config", "get", "--type=path", "gpg.ssh.allowedSignersFile"], "~/.ssh/allowed_signers"),
        (&["config", "get", "hook.private-email.command"], hook_command.as_str()),
        (&["config", "get", "--type=bool", "hook.private-email.enabled"], "true"),
        (&["config", "get", "--all", "hook.private-email.event"], "pre-commit\npre-push"),
        (&["config", "get", "fetch.prune"], "true"),
        (&["config", "get", "push.autoSetupRemote"], "true"),
        (&["config", "get", "transfer.fsckObjects"], "true"),
        (&["config", "get", "fetch.writeCommitGraph"], "true"),
        (&["config", "get", "core.fsmonitor"], "true"),
        (&["config", "get", "pull.ff"], "only"),
        (&["config", "get", "tag.gpgsign"], "true"),
    ] {
        mock = mock.with_command_output("git", args, ok_cmd(&format!("{value}\n")));
    }
    mock
}

async fn write_account_files(mock: &MockTransport) {
    let home = mock.home_dir();
    for (path, contents) in [
        (".ssh/work-github-alice.pub", format!("{KEY} alice\n")),
        (
            ".ssh/allowed_signers",
            format!("1+alice@users.noreply.github.com {KEY}\n"),
        ),
        (HOOK_FILE.trim_start_matches("~/"), "#!/bin/bash\n".to_string()),
    ] {
        mock.write_file(&home.join(path), &contents).await.unwrap();
    }
}

// Which of the files that an audit looks for are in the repository.
#[derive(Clone, Copy)]
struct RepoFiles {
    dependabot: bool,
    security_policy: bool,
    dependency_review: bool,
}

const ALL_FILES: RepoFiles = RepoFiles {
    dependabot: true,
    security_policy: true,
    dependency_review: true,
};

const NO_FILES: RepoFiles = RepoFiles {
    dependabot: false,
    security_policy: false,
    dependency_review: false,
};

// One scan of a public repository of alice that follows each recommended
// setting. A reply that a test adds before this call is read first.
fn owned_repo_scan_fixtures(
    mock: MockTransport,
    full_name: &str,
    repo: serde_json::Value,
    files: RepoFiles,
) -> MockTransport {
    let blob = |present: bool| {
        if present {
            json!({ "__typename": "Blob" })
        } else {
            serde_json::Value::Null
        }
    };
    let mock = mock
        .with_http_json(Method::Get, format!("repos/{full_name}"), 200, repo)
        .with_graphql_json(
            200,
            json!({ "data": { "repository": {
                "isPrivate": false,
                "allowForking": true,
                "defaultBranchRef": { "name": "main" },
                "dependabotYml": blob(files.dependabot),
                "dependabotYaml": null,
                "securityRoot": blob(files.security_policy),
                "securityGithub": null,
                "securityDocs": null,
                "depReview": blob(files.dependency_review),
                "coGithub": null,
                "coRoot": null,
                "coDocs": null,
                "workflows": { "entries": [{
                    "name": "privacy-guard.yml",
                    "type": "blob",
                    "object": {
                        "oid": "ghi789",
                        "byteSize": GUARD_WORKFLOW.len(),
                        "isTruncated": false,
                        "text": GUARD_WORKFLOW
                    }
                }] }
            } } }),
        )
        .with_http_json(
            Method::Get,
            format!("repos/{full_name}/actions/workflows/privacy-guard.yml"),
            200,
            json!({ "state": "active" }),
        );
    ok_rest_fixtures(mock, full_name, false)
}

fn alice_mock() -> MockTransport {
    MockTransport::new().unwrap().with_env("GH_TOKEN", "tok-alice")
}

async fn run_audit(mock: &MockTransport) -> (i32, String) {
    write_account_files(mock).await;
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_app(
        mock,
        CommandMode::Audit {
            details: false,
            non_interactive: !mock.is_interactive(),
        },
        &mut out,
        &mut err,
    )
    .await
    .expect("run_app");
    // Exit code 1 is an audit with findings that is not in a terminal.
    let notice = if code == 1 {
        "stdin is not a terminal: nothing is written. Run github-harden in a terminal to fix.\n"
    } else {
        ""
    };
    assert_eq!(String::from_utf8(err).expect("utf-8 notice"), notice);
    (code, String::from_utf8(out).expect("utf-8 output"))
}

// An audit, not in a terminal, of alice with the one repository alice/app.
// `first_replies` adds the replies that make the state of the case.
async fn audit_one_repo(
    first_replies: impl FnOnce(MockTransport) -> MockTransport,
    repo: serde_json::Value,
    files: RepoFiles,
) -> (i32, String) {
    let mock = account_scan_fixtures(alice_mock(), json!([listed_repo("alice/app", false)]));
    let mock = owned_repo_scan_fixtures(first_replies(mock), "alice/app", repo, files);
    run_audit(&mock).await
}

fn sha1_hash(mock: MockTransport) -> MockTransport {
    mock.with_http_json(
        Method::Get,
        "repos/alice/app/hash-algorithm",
        200,
        json!({ "hash_algorithm": "sha1" }),
    )
}

// The last merged pull request has the check "Lint", and no workflow run is
// known for it.
fn check_with_no_workflow_run(mock: MockTransport) -> MockTransport {
    mock.with_http_json(
        Method::Get,
        "repos/alice/app/pulls?state=closed&sort=updated&direction=desc&per_page=100",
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
        "repos/alice/app/commits/head42/check-runs?per_page=100",
        200,
        json!({ "check_runs": [{
            "name": "Lint",
            "conclusion": "success",
            "app": { "slug": "github-actions", "id": 15368 },
            "check_suite": { "id": 500 }
        }] }),
    )
    .with_http_json(
        Method::Get,
        "repos/alice/app/actions/runs?head_sha=head42&per_page=100",
        200,
        json!({ "workflow_runs": [] }),
    )
}

// An audit of alice with one fork that has two open Dependabot pull requests.
async fn audit_fork_with_dependabot_pull_requests() -> (i32, String) {
    let mock = account_scan_fixtures(alice_mock(), json!([listed_repo("alice/my-fork", true)]))
        .with_http_json(
            Method::Get,
            "repos/alice/my-fork",
            200,
            json!({ "fork": true, "archived": false, "permissions": { "admin": true } }),
        )
        .with_http_json(
            Method::Get,
            "repos/alice/my-fork/automated-security-fixes",
            200,
            json!({ "enabled": false }),
        )
        .with_http_json(
            Method::Get,
            "repos/alice/my-fork/actions/permissions",
            200,
            json!({ "enabled": false }),
        )
        .with_http_json(
            Method::Get,
            "repos/alice/my-fork/pulls?state=open&per_page=100",
            200,
            json!([
                { "user": { "login": "dependabot[bot]" } },
                { "user": { "login": "dependabot[bot]" } },
                { "user": { "login": "bob" } }
            ]),
        );
    run_audit(&mock).await
}

fn app_repo() -> serde_json::Value {
    repo_json("alice/app", false, "User")
}

fn app_repo_that_keeps_merged_branches() -> serde_json::Value {
    let mut repo = app_repo();
    repo["delete_branch_on_merge"] = json!(false);
    repo
}

fn classic_branch_lock(mock: MockTransport) -> MockTransport {
    mock.with_http_json(
        Method::Get,
        "repos/alice/app/branches/main/protection",
        200,
        json!({ "lock_branch": { "enabled": true } }),
    )
}

// In a terminal: the tool writes the merge settings of alice/app, then reads
// the repository back.
async fn audit_that_applies_merge_settings() -> (i32, String) {
    let mock = account_scan_fixtures(
        alice_mock()
            .with_interactive(true)
            .with_confirm_responses([true, true]),
        json!([listed_repo("alice/app", false)]),
    );
    let mock = owned_repo_scan_fixtures(
        mock,
        "alice/app",
        app_repo_that_keeps_merged_branches(),
        NO_FILES,
    )
    .with_http_json(Method::Patch, "repos/alice/app", 200, json!({}));
    let mock = owned_repo_scan_fixtures(mock, "alice/app", app_repo(), NO_FILES);
    run_audit(&mock).await
}

const ACCOUNT_LINE: &str = "  GitHub account: alice (User) (taken from git config user.name)\n";

const CLEAN_AUDIT: &str = concat!(
    "  GitHub account: alice (User) (taken from git config user.name)\n",
    "  All settings follow the recommended practice. Nothing to do.\n",
    "  Set by hand (GitHub has no API to read these settings):\n",
    "    - \"Block command line pushes that expose my email\": https://github.com/settings/emails\n",
    "    - \"Flag unsigned commits as unverified\": https://github.com/settings/keys\n",
);

const SCANNED_ONE_REPO: &str = concat!(
    "  Account: alice\n",
    "  Scanned: 0 organisation(s) that you own, 0 as a member, 1 repositories, 0 fork(s).\n",
);

const FOR_YOU_TO_DO: &str =
    "\n  For you to do (copy-paste into an agent to fix via PR, or do by hand):\n";

const MISSING_FILE_HINTS: &str = concat!(
    "       - Add .github/dependabot.yml (version: 2) with weekly updates for every package ecosystem in the repo plus github-actions via PR.\n",
    "       - Add SECURITY.md directing vulnerability reports to https://github.com/alice/app/security/advisories/new via PR.\n",
    "       - Add .github/workflows/dependency-review.yml on pull_request running actions/dependency-review-action pinned to its full commit SHA via PR.\n",
    "       Verify after merging PRs: github-harden repo alice/app --details\n",
);

const AUDIT_TAIL: &str = concat!(
    "The reason for each fix and the list per repository: github-harden --details\n",
    "Set by hand (GitHub has no API to read these settings):\n",
    "  - \"Block command line pushes that expose my email\": https://github.com/settings/emails\n",
    "  - \"Flag unsigned commits as unverified\": https://github.com/settings/keys\n",
);

// The findings of alice/app when the three files are missing and no other
// setting differs.
fn missing_file_findings() -> String {
    [
        FOR_YOU_TO_DO,
        "    1. alice/app:\n",
        MISSING_FILE_HINTS,
        "\nFindings: 3 in 1 group(s). Low-risk fixes: 0. Fixes with their own question: 0. For you to do: 3.\n",
        AUDIT_TAIL,
    ]
    .concat()
}

// Each case has only the named finding, so the audit prints the text of an
// audit with no finding. The prune rule for merge settings that the classic
// branch lock holds is in audit_extends_classic_protection_finding.
#[tokio::test]
async fn audit_hides_informational_findings() {
    let cases = [
        (
            "git hash algorithm",
            audit_one_repo(sha1_hash, app_repo(), ALL_FILES).await,
        ),
        (
            "required checks skipped",
            audit_one_repo(|mock| mock, app_repo(), ALL_FILES).await,
        ),
        (
            "required checks not required",
            audit_one_repo(check_with_no_workflow_run, app_repo(), ALL_FILES).await,
        ),
        (
            "open Dependabot pull requests",
            audit_fork_with_dependabot_pull_requests().await,
        ),
    ];

    for (finding, (code, printed)) in cases {
        assert_eq!(printed, CLEAN_AUDIT, "{finding}");
        assert_eq!(code, 0, "{finding}");
    }
}

#[tokio::test]
async fn audit_extends_classic_protection_finding() {
    let (code, printed) = audit_one_repo(
        classic_branch_lock,
        app_repo_that_keeps_merged_branches(),
        ALL_FILES,
    )
    .await;

    let expected = [
        ACCOUNT_LINE,
        SCANNED_ONE_REPO,
        FOR_YOU_TO_DO,
        "    1. alice/app:\n",
        "       - classic protection locks main: no pull request can merge, and merge settings stay unchanged: https://github.com/alice/app/settings/branches\n",
        "       - classic branch protection on main coexists with rulesets: verify rulesets cover its rules, then delete classic protection to avoid rule conflicts: https://github.com/alice/app/settings/branches\n",
        "       Verify after merging PRs: github-harden repo alice/app --details\n",
        "\nFindings: 2 in 1 group(s). Low-risk fixes: 0. Fixes with their own question: 0. For you to do: 2.\n",
        AUDIT_TAIL,
    ]
    .concat();
    assert_eq!(printed, expected);
    assert_eq!(code, 1);
}

#[tokio::test]
async fn audit_prints_agent_hint_for_each_missing_file() {
    let (code, printed) = audit_one_repo(|mock| mock, app_repo(), NO_FILES).await;

    let expected = [ACCOUNT_LINE, SCANNED_ONE_REPO, &missing_file_findings()].concat();
    assert_eq!(printed, expected);
    assert_eq!(code, 1);
}

#[tokio::test]
async fn audit_readback_matches_new_audit() {
    let (applied_code, applied) = audit_that_applies_merge_settings().await;
    // The state that the apply leaves, read by a new audit.
    let (new_code, new_audit) = audit_one_repo(|mock| mock, app_repo(), NO_FILES).await;

    let findings_after_apply = missing_file_findings();
    let expected_applied = [
        ACCOUNT_LINE,
        SCANNED_ONE_REPO,
        "\n  Fixes the tool can make (one question for all):\n",
        "    1. merge settings (one PATCH): delete_branch_on_merge false -> true - alice/app\n",
        FOR_YOU_TO_DO,
        "    2. alice/app:\n",
        MISSING_FILE_HINTS,
        "\nFindings: 4 in 2 group(s). Low-risk fixes: 1. Fixes with their own question: 0. For you to do: 3.\n",
        AUDIT_TAIL,
        "  Reading back what is still different...\n",
        &findings_after_apply,
    ]
    .concat();
    assert_eq!(applied, expected_applied);
    assert_eq!(applied_code, 0);

    let expected_new = [ACCOUNT_LINE, SCANNED_ONE_REPO, &findings_after_apply].concat();
    assert_eq!(new_audit, expected_new);
    assert_eq!(new_code, 1);
}

// The organisation acme, which alice owns. An audit of it gives three
// findings: the cover of the default security configuration, the rulesets
// that cannot be read, and two-factor sign-in that is not required.
fn owned_org_fixtures(mock: MockTransport) -> MockTransport {
    mock.with_http_json(
        Method::Get,
        "user/memberships/orgs?state=active&per_page=100&page=1",
        200,
        json!([{ "state": "active", "role": "admin", "organization": { "login": "acme" } }]),
    )
    .with_http_json(
        Method::Get,
        "user/memberships/orgs/acme",
        200,
        json!({ "state": "active", "role": "admin" }),
    )
    .with_http_json(
        Method::Get,
        "orgs/acme",
        200,
        json!({
            "default_repository_permission": "read",
            "members_can_fork_private_repositories": false,
            "members_can_create_public_repositories": false,
            "two_factor_requirement_enabled": false
        }),
    )
    .with_http_json(
        Method::Get,
        "orgs/acme/actions/permissions/workflow",
        200,
        json!({
            "default_workflow_permissions": "read",
            "can_approve_pull_request_reviews": false
        }),
    )
    .with_http_json(
        Method::Get,
        "orgs/acme/code-security/configurations/defaults",
        200,
        json!([{ "configuration": { "id": 1 } }]),
    )
    .with_http_json(
        Method::Get,
        "orgs/acme/rulesets?per_page=100",
        500,
        json!({ "message": "Server Error" }),
    )
}

#[tokio::test]
async fn audit_groups_findings_by_repository() {
    let mock = account_scan_fixtures(
        alice_mock(),
        json!([listed_repo("alice/app", false), listed_repo("alice/lib", false)]),
    )
    .with_http_json(
        Method::Get,
        "repos/alice/lib/branches/main/protection",
        200,
        json!({ "lock_branch": { "enabled": true } }),
    );
    let mock = owned_repo_scan_fixtures(mock, "alice/app", app_repo(), NO_FILES);
    let mock = owned_repo_scan_fixtures(
        mock,
        "alice/lib",
        repo_json("alice/lib", false, "User"),
        NO_FILES,
    );

    let (code, printed) = run_audit(&mock).await;

    let expected = [
        ACCOUNT_LINE,
        "  Account: alice\n",
        "  Scanned: 0 organisation(s) that you own, 0 as a member, 2 repositories, 0 fork(s).\n",
        FOR_YOU_TO_DO,
        "    1. alice/app:\n",
        "       - Add .github/dependabot.yml (version: 2) with weekly updates for every package ecosystem in the repo plus github-actions via PR.\n",
        "       - Add SECURITY.md directing vulnerability reports to https://github.com/alice/app/security/advisories/new via PR.\n",
        "       - Add .github/workflows/dependency-review.yml on pull_request running actions/dependency-review-action pinned to its full commit SHA via PR.\n",
        "    2. alice/lib:\n",
        "       - Add .github/dependabot.yml (version: 2) with weekly updates for every package ecosystem in the repo plus github-actions via PR.\n",
        "       - Add SECURITY.md directing vulnerability reports to https://github.com/alice/lib/security/advisories/new via PR.\n",
        "       - Add .github/workflows/dependency-review.yml on pull_request running actions/dependency-review-action pinned to its full commit SHA via PR.\n",
        "       - classic protection locks main: no pull request can merge, and merge settings stay unchanged: https://github.com/alice/lib/settings/branches\n",
        "       - classic branch protection on main coexists with rulesets: verify rulesets cover its rules, then delete classic protection to avoid rule conflicts: https://github.com/alice/lib/settings/branches\n",
        "       Verify after merging PRs: github-harden repo alice/app alice/lib --details\n",
        "\nFindings: 8 in 2 group(s). Low-risk fixes: 0. Fixes with their own question: 0. For you to do: 8.\n",
        AUDIT_TAIL,
    ]
    .concat();
    assert_eq!(printed, expected);
    assert_eq!(code, 1);
}

#[tokio::test]
async fn audit_keeps_order_of_findings_without_repository() {
    let mock = account_scan_fixtures(
        owned_org_fixtures(alice_mock()),
        json!([listed_repo("alice/app", false)]),
    );
    let mock = owned_repo_scan_fixtures(mock, "alice/app", app_repo(), NO_FILES);

    let (code, printed) = run_audit(&mock).await;

    let expected = [
        ACCOUNT_LINE,
        "  Account: alice\n",
        "  Scanned: 1 organisation(s) that you own, 0 as a member, 1 repositories, 0 fork(s).\n",
        FOR_YOU_TO_DO,
        "    1. alice/app:\n",
        "       - Add .github/dependabot.yml (version: 2) with weekly updates for every package ecosystem in the repo plus github-actions via PR.\n",
        "       - Add SECURITY.md directing vulnerability reports to https://github.com/alice/app/security/advisories/new via PR.\n",
        "       - Add .github/workflows/dependency-review.yml on pull_request running actions/dependency-review-action pinned to its full commit SHA via PR.\n",
        "    2. acme: a default security configuration covers only unknown (unknown) repositories: check it at https://github.com/organizations/acme/settings/security_products\n",
        "    3. acme: cannot read the organisation rulesets: Server Error\n",
        "    4. acme: two-factor sign-in is not required: GitHub gives no API to set it: https://github.com/organizations/acme/settings/security\n",
        "       Verify after merging PRs: github-harden repo alice/app --details\n",
        "\nFindings: 6 in 4 group(s). Low-risk fixes: 0. Fixes with their own question: 0. For you to do: 6.\n",
        AUDIT_TAIL,
    ]
    .concat();
    assert_eq!(printed, expected);
    assert_eq!(code, 1);
}

// The prune step drops the held merge settings only for the classic branch
// lock. For classic linear history the finding stays.
#[tokio::test]
async fn audit_shows_merge_settings_held_by_linear_history() {
    let (code, printed) = audit_one_repo(
        |mock| {
            mock.with_http_json(
                Method::Get,
                "repos/alice/app/branches/main/protection",
                200,
                json!({ "required_linear_history": { "enabled": true } }),
            )
        },
        app_repo_that_keeps_merged_branches(),
        ALL_FILES,
    )
    .await;

    let expected = [
        ACCOUNT_LINE,
        SCANNED_ONE_REPO,
        FOR_YOU_TO_DO,
        "    1. alice/app:\n",
        "       - classic protection requires linear history (this stops merge commits): https://github.com/alice/app/settings/branches\n",
        "       - classic branch protection on main coexists with rulesets: verify rulesets cover its rules, then delete classic protection to avoid rule conflicts: https://github.com/alice/app/settings/branches\n",
        "       - merge settings are not changed, because of classic linear history\n",
        "       Verify after merging PRs: github-harden repo alice/app --details\n",
        "\nFindings: 3 in 1 group(s). Low-risk fixes: 0. Fixes with their own question: 0. For you to do: 3.\n",
        AUDIT_TAIL,
    ]
    .concat();
    assert_eq!(printed, expected);
    assert_eq!(code, 1);
}
