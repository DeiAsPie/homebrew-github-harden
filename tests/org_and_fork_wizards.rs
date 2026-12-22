use std::collections::HashMap;

use github_harden::app::{inspect_fork, inspect_org, run_app};
use github_harden::cli::CommandMode;
use github_harden::plan_store::PlanStore;
use github_harden::transport::{ApiResponse, CommandOutput, Method, MockTransport, Transport};
use serde_json::json;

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
    assert!(org_store
        .reports()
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
    assert!(fork_store
        .reports()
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
