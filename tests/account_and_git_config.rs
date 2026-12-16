use github_harden::account::{account_wizard, audit_account};
use github_harden::transport::{CommandOutput, Method, MockTransport, Transport};
use serde_json::json;

fn ok_out(stdout: &str) -> CommandOutput {
    CommandOutput {
        status: 0,
        stdout: stdout.to_string(),
        stderr: String::new(),
    }
}

fn err_out(status: i32) -> CommandOutput {
    CommandOutput {
        status,
        stdout: String::new(),
        stderr: String::new(),
    }
}

#[tokio::test]
async fn test_account_audit_and_includeif_gitdir_glob_matching_and_warning() {
    // 1. Account audit detects 2FA off, public email, missing SSH key, and git config gaps.
    let audit_transport = MockTransport::new()
        .expect("mock transport")
        .with_env("GH_TOKEN", "tok-octo")
        .with_http_json(Method::Get, "user", 200, json!({"login": "octocat"}))
        .with_http_json(
            Method::Get,
            "user",
            200,
            json!({"login": "octocat", "two_factor_authentication": false}),
        )
        .with_http_json(
            Method::Get,
            "user/emails",
            200,
            json!([{"email": "octocat@example.com", "primary": true, "visibility": "public"}]),
        )
        .with_http_json(Method::Get, "user/keys", 200, json!([]))
        .with_http_json(Method::Get, "user/ssh_signing_keys", 200, json!([]))
        .with_command_output("git", &["config", "get", "user.name"], ok_out("other"))
        .with_command_output(
            "git",
            &["config", "get", "user.email"],
            ok_out("octocat@example.com"),
        )
        .with_command_output("git", &["config", "get", "user.signingkey"], err_out(1))
        .with_command_output("git", &["config", "get", "gpg.format"], err_out(1))
        .with_command_output("git", &["config", "get", "commit.gpgsign"], err_out(1))
        .with_command_output(
            "git",
            &["config", "get", "--type=path", "gpg.ssh.allowedSignersFile"],
            err_out(1),
        )
        .with_command_output(
            "git",
            &["config", "get", "hook.private-email.command"],
            err_out(1),
        )
        .with_command_output("git", &["config", "get", "fetch.prune"], ok_out("true"))
        .with_command_output("git", &["config", "get", "push.autoSetupRemote"], err_out(1))
        .with_command_output("git", &["config", "get", "transfer.fsckObjects"], ok_out("true"))
        .with_command_output("git", &["config", "get", "fetch.writeCommitGraph"], ok_out("true"))
        .with_command_output("git", &["config", "get", "core.fsmonitor"], ok_out("true"))
        .with_command_output("git", &["config", "get", "pull.ff"], ok_out("only"))
        .with_command_output("git", &["config", "get", "tag.gpgsign"], ok_out("true"));

    let audit = audit_account(&audit_transport, "octocat")
        .await
        .expect("audit_account succeeds");
    let texts: Vec<&str> = audit.findings.iter().map(|f| f.text.as_str()).collect();
    assert!(texts.iter().any(|t| t.contains("two-factor authentication is off")));
    assert!(texts.iter().any(|t| t.contains("primary email address is not private")));
    assert!(texts.iter().any(|t| t.contains("no SSH key file")));
    assert!(texts.iter().any(|t| t.contains("git user.name is \"other\", not octocat")));
    assert!(texts.iter().any(|t| t.contains("is not a GitHub noreply address")));
    assert!(texts.iter().any(|t| t.contains("git push.autoSetupRemote is \"unset\", not true")));

    // 2. Wizard matches existing `includeIf "gitdir:~/work/**".path` without writing a new includeIf,
    //    and for a new folder `~/personal` writes `includeIf.gitdir:~/personal/.path` and warns
    //    before creating the new identity file.
    let wizard_existing = MockTransport::new()
        .expect("mock transport")
        .with_interactive(true)
        .with_env("GH_TOKEN", "tok-octo")
        .with_prompt_responses([
            "octocat",                       // GitHub login
            "~/.ssh/work-github-octocat",    // Private key file
            "~/work",                        // Folder for repositories
            "1+octocat@users.noreply.github.com", // Commit email
        ])
        .with_confirm_responses([
            true, // SSH key already exists? No -> we pre-create .pub below; this is vigilant mode confirm
            true, // Email privacy confirm
            true, // Write git config changes
            true, // Set allowedSignersFile
            true, // Append allowed signers
        ])
        .with_http_json(Method::Get, "user", 200, json!({"login": "octocat"}))
        .with_http_json(Method::Get, "user/keys", 200, json!([{"key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey"}]))
        .with_http_json(Method::Get, "user/ssh_signing_keys", 200, json!([{"key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey"}]))
        .with_http_json(
            Method::Get,
            "user",
            200,
            json!({"login": "octocat", "id": 1, "two_factor_authentication": true}),
        )
        .with_http_json(Method::Get, "user/keys", 200, json!([{"key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey"}]))
        .with_http_json(Method::Get, "user/ssh_signing_keys", 200, json!([{"key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey"}]))
        .with_http_json(Method::Get, "user/keys", 200, json!([{"key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey"}]))
        .with_http_json(Method::Get, "user/ssh_signing_keys", 200, json!([{"key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey"}]))
        .with_command_output("git", &["config", "get", "user.name"], ok_out(""))
        .with_command_output("git", &["config", "get", "--global", "user.name"], ok_out("global-user"))
        .with_command_output(
            "git",
            &[
                "config",
                "get",
                "--global",
                "--all",
                "--show-names",
                "--regexp",
                "^includeif\\..*\\.path$",
            ],
            ok_out("includeif.gitdir:~/work/**.path ~/.gitconfig-work\n"),
        );

    let work_id_file = wizard_existing.home_dir().join(".gitconfig-work");
    let pub_key_path = wizard_existing.home_dir().join(".ssh/work-github-octocat.pub");
    wizard_existing
        .write_file(&pub_key_path, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey octocat\n")
        .await
        .expect("write pub key");
    wizard_existing
        .write_file(&work_id_file, "[user]\n\tname = octocat\n")
        .await
        .expect("write existing work id file");

    let work_id_str = work_id_file.to_string_lossy().to_string();
    let wizard_existing = wizard_existing
        .with_command_output(
            "git",
            &["config", "get", "--file", &work_id_str, "user.email"],
            ok_out(""),
        )
        .with_command_output(
            "git",
            &["config", "get", "--file", &work_id_str, "user.name"],
            ok_out("octocat"),
        )
        .with_command_output(
            "git",
            &["config", "get", "--file", &work_id_str, "user.email"],
            ok_out(""),
        )
        .with_command_output(
            "git",
            &["config", "get", "--file", &work_id_str, "user.signingkey"],
            ok_out(""),
        )
        .with_command_output(
            "git",
            &[
                "config",
                "set",
                "--file",
                &work_id_str,
                "user.email",
                "1+octocat@users.noreply.github.com",
            ],
            ok_out(""),
        )
        .with_command_output(
            "git",
            &[
                "config",
                "set",
                "--file",
                &work_id_str,
                "user.signingkey",
                "~/.ssh/work-github-octocat.pub",
            ],
            ok_out(""),
        )
        .with_command_output("git", &["config", "get", "--global", "gpg.format"], ok_out("ssh"))
        .with_command_output("git", &["config", "get", "--global", "commit.gpgsign"], ok_out("true"))
        .with_command_output("git", &["config", "get", "--global", "fetch.prune"], ok_out("true"))
        .with_command_output("git", &["config", "get", "--global", "push.autoSetupRemote"], ok_out("true"))
        .with_command_output("git", &["config", "get", "--global", "transfer.fsckObjects"], ok_out("true"))
        .with_command_output("git", &["config", "get", "--global", "fetch.writeCommitGraph"], ok_out("true"))
        .with_command_output("git", &["config", "get", "--global", "core.fsmonitor"], ok_out("true"))
        .with_command_output("git", &["config", "get", "--global", "pull.ff"], ok_out("only"))
        .with_command_output("git", &["config", "get", "--global", "tag.gpgsign"], ok_out("true"))
        .with_command_output(
            "git",
            &["config", "get", "--type=path", "gpg.ssh.allowedSignersFile"],
            ok_out(""),
        )
        .with_command_output(
            "git",
            &[
                "config",
                "set",
                "--global",
                "gpg.ssh.allowedSignersFile",
                "~/.ssh/allowed_signers",
            ],
            ok_out(""),
        )
        .with_command_output(
            "ssh",
            &["-G", "github.com"],
            ok_out("hostname github.com\nidentityfile ~/.ssh/id_ed25519\n"),
        )
        .with_command_output(
            "ssh",
            &[
                "-T",
                "-F",
                "/dev/null",
                "-o",
                "IdentitiesOnly=yes",
                "-i",
                pub_key_path.to_string_lossy().as_ref(),
                "git@github.com",
            ],
            CommandOutput {
                status: 1,
                stdout: String::new(),
                stderr: "Hi octocat! You've successfully authenticated.\n".to_string(),
            },
        )
        .with_command_output(
            "git",
            &["config", "get", "--file", &work_id_str, "user.name"],
            ok_out("octocat"),
        )
        .with_command_output(
            "git",
            &["config", "get", "--file", &work_id_str, "user.email"],
            ok_out("1+octocat@users.noreply.github.com"),
        )
        .with_command_output(
            "git",
            &["config", "get", "--file", &work_id_str, "user.signingkey"],
            ok_out("~/.ssh/work-github-octocat.pub"),
        );

    let report = account_wizard(&wizard_existing)
        .await
        .expect("wizard with existing gitdir:**");
    assert_eq!(report.include_if_written, None);
    assert!(report.warnings.is_empty());

    // 3. New folder without existing includeIf: writes `gitdir:<folder>/` and warns before creating new file.
    let wizard_new = MockTransport::new()
        .expect("mock transport")
        .with_interactive(true)
        .with_env("GH_TOKEN", "tok-octo")
        .with_prompt_responses([
            "octocat",
            "~/.ssh/personal-github-octocat",
            "~/personal",
            "~/.gitconfig-personal",
            "1+octocat@users.noreply.github.com",
        ])
        .with_confirm_responses([
            true, // vigilant mode
            true, // email privacy
            true, // write git config changes
            false, // do not set allowedSignersFile
        ])
        .with_http_json(Method::Get, "user", 200, json!({"login": "octocat"}))
        .with_http_json(Method::Get, "user/keys", 200, json!([{"key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey"}]))
        .with_http_json(Method::Get, "user/ssh_signing_keys", 200, json!([{"key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey"}]))
        .with_http_json(
            Method::Get,
            "user",
            200,
            json!({"login": "octocat", "id": 1, "two_factor_authentication": true}),
        )
        .with_http_json(Method::Get, "user/keys", 200, json!([{"key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey"}]))
        .with_http_json(Method::Get, "user/ssh_signing_keys", 200, json!([{"key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey"}]))
        .with_http_json(Method::Get, "user/keys", 200, json!([{"key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey"}]))
        .with_http_json(Method::Get, "user/ssh_signing_keys", 200, json!([{"key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey"}]))
        .with_command_output("git", &["config", "get", "user.name"], ok_out(""))
        .with_command_output("git", &["config", "get", "--global", "user.name"], ok_out("global-user"))
        .with_command_output(
            "git",
            &[
                "config",
                "get",
                "--global",
                "--all",
                "--show-names",
                "--regexp",
                "^includeif\\..*\\.path$",
            ],
            ok_out(""),
        );

    let personal_id_file = wizard_new.home_dir().join(".gitconfig-personal");
    let personal_pub = wizard_new
        .home_dir()
        .join(".ssh/personal-github-octocat.pub");
    wizard_new
        .write_file(
            &personal_pub,
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey octocat\n",
        )
        .await
        .expect("write pub key");

    let personal_id_str = personal_id_file.to_string_lossy().to_string();
    let wizard_new = wizard_new
        .with_command_output(
            "git",
            &["config", "get", "--file", &personal_id_str, "user.email"],
            err_out(1),
        )
        .with_command_output(
            "git",
            &["config", "get", "--file", &personal_id_str, "user.name"],
            err_out(1),
        )
        .with_command_output(
            "git",
            &["config", "get", "--file", &personal_id_str, "user.email"],
            err_out(1),
        )
        .with_command_output(
            "git",
            &["config", "get", "--file", &personal_id_str, "user.signingkey"],
            err_out(1),
        )
        .with_command_output(
            "git",
            &["config", "set", "--file", &personal_id_str, "user.name", "octocat"],
            ok_out(""),
        )
        .with_command_output(
            "git",
            &[
                "config",
                "set",
                "--file",
                &personal_id_str,
                "user.email",
                "1+octocat@users.noreply.github.com",
            ],
            ok_out(""),
        )
        .with_command_output(
            "git",
            &[
                "config",
                "set",
                "--file",
                &personal_id_str,
                "user.signingkey",
                "~/.ssh/personal-github-octocat.pub",
            ],
            ok_out(""),
        )
        .with_command_output(
            "git",
            &[
                "config",
                "set",
                "--global",
                "includeIf.gitdir:~/personal/.path",
                "~/.gitconfig-personal",
            ],
            ok_out(""),
        )
        .with_command_output("git", &["config", "get", "--global", "gpg.format"], ok_out("ssh"))
        .with_command_output("git", &["config", "get", "--global", "commit.gpgsign"], ok_out("true"))
        .with_command_output("git", &["config", "get", "--global", "fetch.prune"], ok_out("true"))
        .with_command_output("git", &["config", "get", "--global", "push.autoSetupRemote"], ok_out("true"))
        .with_command_output("git", &["config", "get", "--global", "transfer.fsckObjects"], ok_out("true"))
        .with_command_output("git", &["config", "get", "--global", "fetch.writeCommitGraph"], ok_out("true"))
        .with_command_output("git", &["config", "get", "--global", "core.fsmonitor"], ok_out("true"))
        .with_command_output("git", &["config", "get", "--global", "pull.ff"], ok_out("only"))
        .with_command_output("git", &["config", "get", "--global", "tag.gpgsign"], ok_out("true"))
        .with_command_output(
            "git",
            &["config", "get", "--type=path", "gpg.ssh.allowedSignersFile"],
            err_out(1),
        )
        .with_command_output(
            "ssh",
            &["-G", "github.com"],
            ok_out("hostname github.com\nidentityfile ~/.ssh/id_ed25519\n"),
        )
        .with_command_output(
            "ssh",
            &[
                "-T",
                "-F",
                "/dev/null",
                "-o",
                "IdentitiesOnly=yes",
                "-i",
                personal_pub.to_string_lossy().as_ref(),
                "git@github.com",
            ],
            CommandOutput {
                status: 1,
                stdout: String::new(),
                stderr: "Hi octocat! You've successfully authenticated.\n".to_string(),
            },
        )
        .with_command_output(
            "git",
            &["config", "get", "--file", &personal_id_str, "user.name"],
            ok_out("octocat"),
        )
        .with_command_output(
            "git",
            &["config", "get", "--file", &personal_id_str, "user.email"],
            ok_out("1+octocat@users.noreply.github.com"),
        )
        .with_command_output(
            "git",
            &["config", "get", "--file", &personal_id_str, "user.signingkey"],
            ok_out("~/.ssh/personal-github-octocat.pub"),
        );

    let new_report = account_wizard(&wizard_new)
        .await
        .expect("wizard with new includeIf");
    assert_eq!(
        new_report.include_if_written.as_deref(),
        Some("gitdir:~/personal/")
    );
    assert!(
        new_report
            .warnings
            .iter()
            .any(|w| w.contains("Create new file") && w.contains(".gitconfig-personal")),
        "expected warning before creating new identity file, got: {:?}",
        new_report.warnings
    );
    assert!(
        wizard_new
            .recorded_confirms()
            .iter()
            .any(|c| c.contains("Create new file") && c.contains(".gitconfig-personal")),
        "expected confirm prompt to include new identity file warning, got: {:?}",
        wizard_new.recorded_confirms()
    );
}

#[tokio::test]
async fn test_account_audit_clean_when_compliant() {
    let t = MockTransport::new()
        .expect("mock transport")
        .with_env("GH_TOKEN", "tok-octo");

    let pub_key = t.home_dir().join(".ssh/work-github-octocat.pub");
    t.write_file(
        &pub_key,
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey octocat\n",
    )
    .await
    .expect("write pub key");
    let signers = t.home_dir().join(".ssh/allowed_signers");
    t.write_file(
        &signers,
        "1+octocat@users.noreply.github.com namespaces=\"git\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey\n",
    )
    .await
    .expect("write allowed_signers");
    let hook_file = t
        .home_dir()
        .join(".config/git/hooks/pre-push/private-email.bash");
    t.write_file(&hook_file, "#!/usr/bin/env bash\n")
        .await
        .expect("write hook file");

    let signers_str = signers.to_string_lossy().to_string();
    let t = t
        .with_http_json(Method::Get, "user", 200, json!({"login": "octocat"}))
        .with_http_json(
            Method::Get,
            "user",
            200,
            json!({"login": "octocat", "two_factor_authentication": true}),
        )
        .with_http_json(
            Method::Get,
            "user/emails",
            200,
            json!([{"email": "octocat@example.com", "primary": true, "visibility": "private"}]),
        )
        .with_http_json(
            Method::Get,
            "user/keys",
            200,
            json!([{"key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey"}]),
        )
        .with_http_json(
            Method::Get,
            "user/ssh_signing_keys",
            200,
            json!([{"key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey"}]),
        )
        .with_command_output("git", &["config", "get", "user.name"], ok_out("octocat"))
        .with_command_output(
            "git",
            &["config", "get", "user.email"],
            ok_out("1+octocat@users.noreply.github.com"),
        )
        .with_command_output(
            "git",
            &["config", "get", "user.signingkey"],
            ok_out("~/.ssh/work-github-octocat.pub"),
        )
        .with_command_output("git", &["config", "get", "gpg.format"], ok_out("ssh"))
        .with_command_output("git", &["config", "get", "commit.gpgsign"], ok_out("true"))
        .with_command_output(
            "git",
            &["config", "get", "--type=path", "gpg.ssh.allowedSignersFile"],
            ok_out(&signers_str),
        )
        .with_command_output(
            "git",
            &["config", "get", "hook.private-email.command"],
            ok_out("bash ~/.config/git/hooks/pre-push/private-email.bash"),
        )
        .with_command_output(
            "git",
            &["config", "get", "--type=bool", "hook.private-email.enabled"],
            ok_out("true"),
        )
        .with_command_output(
            "git",
            &["config", "get", "--all", "hook.private-email.event"],
            ok_out("pre-push\n"),
        )
        .with_command_output("git", &["config", "get", "fetch.prune"], ok_out("true"))
        .with_command_output("git", &["config", "get", "push.autoSetupRemote"], ok_out("true"))
        .with_command_output("git", &["config", "get", "transfer.fsckObjects"], ok_out("true"))
        .with_command_output("git", &["config", "get", "fetch.writeCommitGraph"], ok_out("true"))
        .with_command_output("git", &["config", "get", "core.fsmonitor"], ok_out("true"))
        .with_command_output("git", &["config", "get", "pull.ff"], ok_out("only"))
        .with_command_output("git", &["config", "get", "tag.gpgsign"], ok_out("true"));

    let report = audit_account(&t, "octocat")
        .await
        .expect("audit_account succeeds");
    assert!(report.findings.is_empty(), "findings: {:?}", report.findings);
    assert!(report.not_checked.is_empty());
}

#[tokio::test]
async fn test_account_wizard_matches_ssh_config_host() {
    let t = MockTransport::new()
        .expect("mock transport")
        .with_interactive(true)
        .with_env("GH_TOKEN", "tok-octo")
        .with_prompt_responses([
            "octocat",
            "~/.ssh/work-github-octocat",
            "1+octocat@users.noreply.github.com",
        ])
        .with_confirm_responses([
            true, // vigilant mode
            true, // email privacy
            true, // append allowed signers
        ]);

    let pub_key = t.home_dir().join(".ssh/work-github-octocat.pub");
    t.write_file(
        &pub_key,
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey octocat\n",
    )
    .await
    .expect("write pub key");
    let ssh_cfg = t.home_dir().join(".ssh/config");
    t.write_file(
        &ssh_cfg,
        "Host github-work\n  HostName github.com\n  IdentityFile ~/.ssh/work-github-octocat\n",
    )
    .await
    .expect("write ssh config");
    let signers = t.home_dir().join(".ssh/allowed_signers");
    let signers_str = signers.to_string_lossy().to_string();
    let global_cfg = t.home_dir().join(".gitconfig");
    t.write_file(&global_cfg, "[user]\n\tname = octocat\n")
        .await
        .expect("write global gitconfig");
    let global_cfg_str = global_cfg.to_string_lossy().to_string();

    let t = t
        .with_http_json(Method::Get, "user", 200, json!({"login": "octocat"}))
        .with_http_json(
            Method::Get,
            "user/keys",
            200,
            json!([{"key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey"}]),
        )
        .with_http_json(
            Method::Get,
            "user/ssh_signing_keys",
            200,
            json!([{"key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey"}]),
        )
        .with_http_json(
            Method::Get,
            "user",
            200,
            json!({"login": "octocat", "id": 1, "two_factor_authentication": true}),
        )
        .with_http_json(
            Method::Get,
            "user/keys",
            200,
            json!([{"key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey"}]),
        )
        .with_http_json(
            Method::Get,
            "user/ssh_signing_keys",
            200,
            json!([{"key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey"}]),
        )
        .with_http_json(
            Method::Get,
            "user/keys",
            200,
            json!([{"key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey"}]),
        )
        .with_http_json(
            Method::Get,
            "user/ssh_signing_keys",
            200,
            json!([{"key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey"}]),
        )
        .with_command_output("git", &["config", "get", "user.name"], ok_out("octocat"))
        .with_command_output("git", &["config", "get", "--global", "user.name"], ok_out("octocat"))
        .with_command_output(
            "git",
            &["config", "get", "--file", &global_cfg_str, "user.email"],
            ok_out("1+octocat@users.noreply.github.com"),
        )
        .with_command_output(
            "git",
            &["config", "get", "--file", &global_cfg_str, "user.name"],
            ok_out("octocat"),
        )
        .with_command_output(
            "git",
            &["config", "get", "--file", &global_cfg_str, "user.email"],
            ok_out("1+octocat@users.noreply.github.com"),
        )
        .with_command_output(
            "git",
            &["config", "get", "--file", &global_cfg_str, "user.signingkey"],
            ok_out("~/.ssh/work-github-octocat.pub"),
        )
        .with_command_output("git", &["config", "get", "--global", "gpg.format"], ok_out("ssh"))
        .with_command_output("git", &["config", "get", "--global", "commit.gpgsign"], ok_out("true"))
        .with_command_output("git", &["config", "get", "--global", "fetch.prune"], ok_out("true"))
        .with_command_output("git", &["config", "get", "--global", "push.autoSetupRemote"], ok_out("true"))
        .with_command_output("git", &["config", "get", "--global", "transfer.fsckObjects"], ok_out("true"))
        .with_command_output("git", &["config", "get", "--global", "fetch.writeCommitGraph"], ok_out("true"))
        .with_command_output("git", &["config", "get", "--global", "core.fsmonitor"], ok_out("true"))
        .with_command_output("git", &["config", "get", "--global", "pull.ff"], ok_out("only"))
        .with_command_output("git", &["config", "get", "--global", "tag.gpgsign"], ok_out("true"))
        .with_command_output(
            "git",
            &["config", "get", "--type=path", "gpg.ssh.allowedSignersFile"],
            ok_out(&signers_str),
        )
        .with_command_output(
            "ssh",
            &["-G", "github.com"],
            ok_out("hostname github.com\nidentityfile ~/.ssh/id_ed25519\n"),
        )
        .with_command_output(
            "ssh",
            &["-G", "github-work"],
            ok_out("hostname github.com\nidentityfile ~/.ssh/work-github-octocat\n"),
        )
        .with_command_output(
            "ssh",
            &["-T", "git@github-work"],
            CommandOutput {
                status: 1,
                stdout: String::new(),
                stderr: "Hi octocat! You've successfully authenticated.\n".to_string(),
            },
        )
        .with_command_output(
            "git",
            &["config", "get", "--file", &global_cfg_str, "user.name"],
            ok_out("octocat"),
        )
        .with_command_output(
            "git",
            &["config", "get", "--file", &global_cfg_str, "user.email"],
            ok_out("1+octocat@users.noreply.github.com"),
        )
        .with_command_output(
            "git",
            &["config", "get", "--file", &global_cfg_str, "user.signingkey"],
            ok_out("~/.ssh/work-github-octocat.pub"),
        );

    let report = account_wizard(&t).await.expect("wizard succeeds");
    assert_eq!(report.ssh_hosts_tested, vec!["github-work".to_string()]);
    assert!(report.still_to_do.is_empty(), "still_to_do: {:?}", report.still_to_do);
    let written_signers = t.read_file(&signers).await.expect("allowed_signers written");
    assert!(written_signers.contains("1+octocat@users.noreply.github.com namespaces=\"git\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey"));
}
