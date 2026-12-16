use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::Deserialize;
use thiserror::Error;

use crate::auth::{resolve_account_token, AuthError};
use crate::transport::{ApiRequest, Method, Transport, TransportError};

const GIT_DEFAULTS: &[(&str, &str, &str)] = &[
    (
        "fetch.prune",
        "true",
        "Stale remote-tracking branches stay locally after remote branches are deleted on merge.",
    ),
    (
        "push.autoSetupRemote",
        "true",
        "Pushing a new branch fails without --set-upstream.",
    ),
    (
        "transfer.fsckObjects",
        "true",
        "Corrupt or malformed Git objects are not verified on fetch and receive.",
    ),
    (
        "fetch.writeCommitGraph",
        "true",
        "Commit-graph files are not written on fetch, slowing git log and merge-base.",
    ),
    (
        "core.fsmonitor",
        "true",
        "git status scans every file in large worktrees instead of using a file-system monitor.",
    ),
    (
        "pull.ff",
        "only",
        "git pull can create accidental merge commits instead of failing or fast-forwarding.",
    ),
    (
        "tag.gpgsign",
        "true",
        "Tags can be created unsigned, which rulesets or verification reject.",
    ),
];

/// A single finding produced by `audit_account`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountFinding {
    pub text: String,
    pub why: String,
    pub fix: String,
    pub url: Option<String>,
}

/// Read-only audit result for a GitHub account and local Git/SSH configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccountAuditReport {
    pub findings: Vec<AccountFinding>,
    pub not_checked: Vec<String>,
}

/// Summary of actions taken and remaining items from `account_wizard`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccountWizardReport {
    pub login: String,
    pub identity_file: PathBuf,
    pub include_if_written: Option<String>,
    pub warnings: Vec<String>,
    pub changed_files: Vec<PathBuf>,
    pub still_to_do: Vec<String>,
    pub ssh_hosts_tested: Vec<String>,
}

#[derive(Debug, Error)]
pub enum AccountError {
    #[error("account wizard requires an interactive terminal")]
    NotInteractive,
    #[error("invalid GitHub login: {0}")]
    InvalidLogin(String),
    #[error("invalid path: {0}")]
    InvalidPath(String),
    #[error("invalid public key in {path}: {reason}")]
    InvalidPublicKey { path: String, reason: String },
    #[error("invalid email address: {0}")]
    InvalidEmail(String),
    #[error("auth error: {0}")]
    Auth(#[from] AuthError),
    #[error("transport error: {0}")]
    Transport(#[from] TransportError),
}

#[derive(Debug, Deserialize)]
struct UserProfile {
    id: Option<u64>,
    two_factor_authentication: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct EmailEntry {
    primary: bool,
    visibility: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SshKeyEntry {
    key: String,
}

pub(crate) fn tilde(home: &Path, path: &Path) -> String {
    if let Ok(rel) = path.strip_prefix(home) {
        if rel.as_os_str().is_empty() {
            "~".to_string()
        } else {
            format!("~/{}", rel.display())
        }
    } else {
        path.display().to_string()
    }
}

fn untilde(home: &Path, raw: &str) -> PathBuf {
    if raw == "~" {
        home.to_path_buf()
    } else if let Some(rest) = raw.strip_prefix("~/") {
        home.join(rest)
    } else {
        PathBuf::from(raw)
    }
}

pub(crate) fn is_valid_login(login: &str) -> bool {
    !login.is_empty()
        && login
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn is_valid_email(email: &str) -> bool {
    let Some((local, domain)) = email.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && !email.contains(char::is_whitespace)
        && !email.contains(',')
        && !domain.contains('@')
}

fn extract_pub_blob(contents: &str) -> Option<String> {
    let line = contents.lines().find(|l| !l.trim().is_empty())?;
    let mut parts = line.split_whitespace();
    let algo = parts.next()?;
    let b64 = parts.next()?;
    Some(format!("{algo} {b64}"))
}

fn is_valid_pub_blob(blob: &str) -> bool {
    let Some((algo, b64)) = blob.split_once(' ') else {
        return false;
    };
    let algo_ok = (algo.starts_with("ssh-") || algo.starts_with("ecdsa-") || algo.starts_with("sk-"))
        && algo.len() > 4
        && algo
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'@' | b'.' | b'-'));
    let b64_trimmed = b64.trim_end_matches('=');
    let b64_ok = b64_trimmed.starts_with("AAAA")
        && b64_trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'));
    algo_ok && b64_ok
}

fn has_signer(contents: &str, email: &str, blob: &str) -> bool {
    let key_part = blob.split_once(' ').map(|(_, k)| k).unwrap_or(blob);
    contents.lines().any(|line| {
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            return false;
        }
        let Some(principals) = trimmed.split_whitespace().next() else {
            return false;
        };
        principals.split(',').any(|p| p == email) && trimmed.contains(key_part)
    })
}

fn find_github_pub_key(home: &Path, login: &str) -> Option<PathBuf> {
    let ssh_dir = home.join(".ssh");
    let suffix = format!("-github-{login}.pub");
    let entries = std::fs::read_dir(&ssh_dir).ok()?;
    let mut matches: Vec<PathBuf> = entries
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|path| {
            path.is_file()
                && path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.ends_with(&suffix))
        })
        .collect();
    matches.sort();
    matches.into_iter().next()
}

async fn api_get(
    transport: &dyn Transport,
    token: &str,
    path: &str,
) -> Result<crate::transport::ApiResponse, TransportError> {
    let req = ApiRequest::new(Method::Get, path).with_token(token);
    transport.request(req).await
}

async fn has_github_key(
    transport: &dyn Transport,
    token: &str,
    endpoint: &str,
    blob: &str,
) -> Result<Option<bool>, TransportError> {
    let resp = api_get(transport, token, endpoint).await?;
    if !resp.is_success() {
        return Ok(None);
    }
    let keys: Vec<SshKeyEntry> = resp.json()?;
    Ok(Some(keys.iter().any(|k| k.key.trim() == blob)))
}

pub(crate) async fn git_get(
    transport: &dyn Transport,
    args: &[&str],
) -> Result<String, TransportError> {
    let mut full_args = Vec::with_capacity(2 + args.len());
    full_args.push("config");
    full_args.push("get");
    full_args.extend_from_slice(args);
    let out = transport.run_command("git", &full_args, &[], &[]).await?;
    if out.status == 0 {
        Ok(out.stdout.trim_end_matches(['\r', '\n']).to_string())
    } else {
        Ok(String::new())
    }
}

async fn collect_identity_diffs(
    transport: &dyn Transport,
    home: &Path,
    id_file: &str,
    login: &str,
    email: &str,
    pub_tilde: &str,
    stop_on_first: bool,
) -> Result<Vec<(&'static str, String)>, TransportError> {
    let mut diffs = Vec::new();
    for (key, want) in [
        ("user.name", login),
        ("user.email", email),
        ("user.signingkey", pub_tilde),
    ] {
        let cur = git_get(transport, &["--file", id_file, key]).await?;
        if untilde(home, &cur) != untilde(home, want) {
            diffs.push((key, want.to_string()));
            if stop_on_first {
                break;
            }
        }
    }
    Ok(diffs)
}

async fn git_get_all(
    transport: &dyn Transport,
    args: &[&str],
) -> Result<Vec<String>, TransportError> {
    let mut full_args = Vec::with_capacity(2 + args.len());
    full_args.push("config");
    full_args.push("get");
    full_args.extend_from_slice(args);
    let out = transport.run_command("git", &full_args, &[], &[]).await?;
    if out.status == 0 {
        Ok(out
            .stdout
            .lines()
            .map(|l| l.trim_end_matches('\r').to_string())
            .collect())
    } else {
        Ok(Vec::new())
    }
}

async fn git_set(transport: &dyn Transport, args: &[&str]) -> Result<(), TransportError> {
    let mut full_args = Vec::with_capacity(2 + args.len());
    full_args.push("config");
    full_args.push("set");
    full_args.extend_from_slice(args);
    let out = transport.run_command("git", &full_args, &[], &[]).await?;
    if out.status == 0 {
        Ok(())
    } else {
        Err(TransportError::CommandFailed {
            program: "git".to_string(),
            message: out.stderr,
        })
    }
}

fn parse_include_if_entries(
    home: &Path,
    lines: &[String],
) -> (BTreeMap<PathBuf, String>, Option<(String, String)>) {
    let mut map: BTreeMap<PathBuf, String> = BTreeMap::new();
    let mut first_entry: Option<(String, String)> = None;

    for line in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((name, path)) = trimmed.split_once(char::is_whitespace) else {
            continue;
        };
        let path = path.trim().to_string();
        let lower = name.to_ascii_lowercase();
        let entry = lower
            .strip_prefix("includeif.")
            .unwrap_or(&lower)
            .strip_suffix(".path")
            .unwrap_or(&lower);
        let entry = match entry.split_once(':') {
            Some((prefix, rest)) if prefix == "gitdir" || prefix == "gitdir/i" => rest,
            _ => entry,
        };
        let entry = entry.strip_suffix("/**").unwrap_or(entry);
        let entry = entry.strip_suffix('/').unwrap_or(entry);
        let norm_dir = untilde(home, entry);
        if first_entry.is_none() {
            let base = norm_dir
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default()
                .to_string();
            if !base.is_empty() {
                first_entry = Some((base, path.clone()));
            }
        }
        map.entry(norm_dir).or_insert(path);
    }

    (map, first_entry)
}

async fn prompt_with_default(
    transport: &dyn Transport,
    question: &str,
    default: &str,
) -> Result<String, TransportError> {
    let answer = transport.prompt(question).await?;
    let trimmed = answer.trim();
    if trimmed.is_empty() {
        Ok(default.to_string())
    } else {
        Ok(trimmed.to_string())
    }
}

/// Inspect GitHub account security settings, SSH keys, and local Git configuration without mutating state.
pub async fn audit_account(
    transport: &dyn Transport,
    login: &str,
) -> Result<AccountAuditReport, AccountError> {
    let auth = resolve_account_token(transport, login).await?;
    let token = &auth.token;
    let home = transport.home_dir();
    let mut report = AccountAuditReport::default();

    let user_resp = api_get(transport, token, "user").await?;
    if user_resp.is_success() {
        let profile: UserProfile = user_resp.json()?;
        match profile.two_factor_authentication {
            Some(true) => {}
            Some(false) => report.findings.push(AccountFinding {
                text: "two-factor authentication is off".to_string(),
                why: "A stolen password then opens the account and every repository it can write."
                    .to_string(),
                fix: "turn it on in the browser (the account flow opens the page)".to_string(),
                url: Some("https://github.com/settings/security".to_string()),
            }),
            None => report
                .not_checked
                .push("two-factor sign-in (gh cannot read it)".to_string()),
        }
    } else {
        report
            .not_checked
            .push("two-factor sign-in (gh cannot read it)".to_string());
    }

    let emails_resp = api_get(transport, token, "user/emails").await?;
    if emails_resp.is_success() {
        let emails: Vec<EmailEntry> = emails_resp.json()?;
        let vis = emails
            .into_iter()
            .find(|e| e.primary)
            .and_then(|e| e.visibility)
            .unwrap_or_else(|| "none".to_string());
        if vis != "private" {
            report.findings.push(AccountFinding {
                text: format!("your primary email address is not private (visibility: {vis})"),
                why: "It then shows in public commits and gets collected for spam.".to_string(),
                fix: "turn on \"Keep my email addresses private\" in the browser (the account flow opens the page)".to_string(),
                url: Some("https://github.com/settings/emails".to_string()),
            });
        }
    } else {
        report
            .not_checked
            .push("email privacy (gh cannot read it: scope user:email)".to_string());
    }

    let keys_resp = api_get(transport, token, "user/keys").await?;
    let signing_resp = api_get(transport, token, "user/ssh_signing_keys").await?;
    let mut blob_opt: Option<String> = None;

    if !keys_resp.is_success() || !signing_resp.is_success() {
        report.findings.push(AccountFinding {
            text: "the gh login cannot read the SSH keys".to_string(),
            why: "Without the scopes admin:public_key and admin:ssh_signing_key nobody can check or add your keys here.".to_string(),
            fix: "gh auth refresh adds the scopes (the account flow asks first)".to_string(),
            url: None,
        });
    } else if let Some(pub_path) = find_github_pub_key(&home, login) {
        let contents = transport.read_file(&pub_path).await?;
        let blob = extract_pub_blob(&contents).unwrap_or_default();
        if !is_valid_pub_blob(&blob) {
            report.findings.push(AccountFinding {
                text: format!("{} is not a public key", pub_path.display()),
                why: "GitHub cannot use it.".to_string(),
                fix: "by hand: replace that file with your public key".to_string(),
                url: None,
            });
        } else {
            let auth_keys: Vec<SshKeyEntry> = keys_resp.json()?;
            let sign_keys: Vec<SshKeyEntry> = signing_resp.json()?;
            let filename = pub_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default();

            for (kind, list, why) in [
                (
                    "authentication",
                    &auth_keys,
                    "GitHub cannot let this key sign in without it.",
                ),
                (
                    "signing",
                    &sign_keys,
                    "GitHub cannot mark your commits Verified without it.",
                ),
            ] {
                if !list.iter().any(|k| k.key.trim() == blob) {
                    report.findings.push(AccountFinding {
                        text: format!("the key {filename} is not on GitHub as a key for {kind}"),
                        why: why.to_string(),
                        fix: "the account flow adds it with gh ssh-key add".to_string(),
                        url: None,
                    });
                }
            }
            blob_opt = Some(blob);
        }
    } else {
        report.findings.push(AccountFinding {
            text: format!("no SSH key file ~/.ssh/*-github-{login}.pub"),
            why: "A commit needs a key of this account to be signed, and a push needs one to sign in.".to_string(),
            fix: "the account flow makes an ed25519 key and adds it to GitHub for sign in and for signing".to_string(),
            url: None,
        });
    }

    let name = git_get(transport, &["user.name"]).await?;
    if name != login {
        let shown = if name.is_empty() { "unset" } else { &name };
        report.findings.push(AccountFinding {
            text: format!("git user.name is \"{shown}\", not {login}"),
            why: "Commits then carry a name that is not your GitHub login.".to_string(),
            fix: "the account flow sets it in the identity file of the folder".to_string(),
            url: None,
        });
    }

    let email = git_get(transport, &["user.email"]).await?;
    if email.is_empty() {
        report.findings.push(AccountFinding {
            text: "git user.email is not set in this folder".to_string(),
            why: "A commit then carries a guessed address.".to_string(),
            fix: "the account flow sets the GitHub noreply address".to_string(),
            url: None,
        });
    } else if !email.ends_with("@users.noreply.github.com") {
        report.findings.push(AccountFinding {
            text: format!("git commit email {email} is not a GitHub noreply address"),
            why: "Each public commit shows this address.".to_string(),
            fix: "the account flow sets the GitHub noreply address".to_string(),
            url: None,
        });
    }

    if git_get(transport, &["user.signingkey"]).await?.is_empty() {
        report.findings.push(AccountFinding {
            text: "git user.signingkey is not set".to_string(),
            why: "Git then has no key to sign commits with.".to_string(),
            fix: "the account flow sets it to your public key".to_string(),
            url: None,
        });
    }

    let fmt = git_get(transport, &["gpg.format"]).await?;
    let sign = git_get(transport, &["commit.gpgsign"]).await?;
    if fmt != "ssh" || sign != "true" {
        let fmt_shown = if fmt.is_empty() { "unset" } else { &fmt };
        let sign_shown = if sign.is_empty() { "unset" } else { &sign };
        report.findings.push(AccountFinding {
            text: format!(
                "commits are not signed with SSH (gpg.format {fmt_shown}, commit.gpgsign {sign_shown})"
            ),
            why: "The rulesets refuse unsigned commits, and anyone can fake an author name."
                .to_string(),
            fix: "by hand: git config --global gpg.format ssh; git config --global commit.gpgsign true"
                .to_string(),
            url: None,
        });
    }

    let signers = git_get(transport, &["--type=path", "gpg.ssh.allowedSignersFile"]).await?;
    if signers.is_empty() {
        report.findings.push(AccountFinding {
            text: "gpg.ssh.allowedSignersFile is not set".to_string(),
            why: "Git cannot verify a signature on this laptop without it.".to_string(),
            fix: "the account flow sets it to ~/.ssh/allowed_signers".to_string(),
            url: None,
        });
    } else if let Some(blob) = blob_opt.as_deref().filter(|_| !email.is_empty()) {
        let signers_path = untilde(&home, &signers);
        let exists_and_has = match transport.read_file(&signers_path).await {
            Ok(contents) => has_signer(&contents, &email, blob),
            Err(_) => false,
        };
        if !exists_and_has {
            report.findings.push(AccountFinding {
                text: format!("your key is not in {signers}"),
                why: "git log cannot show your own signed commits as good.".to_string(),
                fix: "the account flow appends the line".to_string(),
                url: None,
            });
        }
    }

    audit_private_email_hook(transport, &home, &mut report).await?;

    for &(key, want, why) in GIT_DEFAULTS {
        let cur = git_get(transport, &[key]).await?;
        if cur != want {
            let shown = if cur.is_empty() { "unset" } else { &cur };
            report.findings.push(AccountFinding {
                text: format!("git {key} is \"{shown}\", not {want}"),
                why: why.to_string(),
                fix: format!("the account flow sets {key}={want} in ~/.gitconfig"),
                url: None,
            });
        }
    }

    Ok(report)
}

async fn audit_private_email_hook(
    transport: &dyn Transport,
    home: &Path,
    report: &mut AccountAuditReport,
) -> Result<(), TransportError> {
    let hook_cmd = git_get(transport, &["hook.private-email.command"]).await?;
    let hook_file = hook_cmd
        .split_whitespace()
        .last()
        .filter(|s| !s.is_empty())
        .unwrap_or("~/.config/git/hooks/pre-push/private-email.bash");
    let hook_path = untilde(home, hook_file);

    if hook_cmd.is_empty() {
        let mut entry = "git config set --file ~/.config/git/hooks/hooks.gitconfig hook.private-email.command 'bash ~/.config/git/hooks/pre-push/private-email.bash'; git config set --file ~/.config/git/hooks/hooks.gitconfig hook.private-email.event pre-push".to_string();
        if !hook_path.is_file() {
            entry = format!("install the file first: {hook_file}; only as the step after it: {entry}");
        }
        report.findings.push(AccountFinding {
            text: "no private email check on push (git hook private-email)".to_string(),
            why: "GitHub cannot check each commit for a private email before it receives it."
                .to_string(),
            fix: format!("by hand: {entry}"),
            url: None,
        });
        return Ok(());
    }

    let enabled = git_get(transport, &["--type=bool", "hook.private-email.enabled"]).await?;
    let events = git_get_all(transport, &["--all", "hook.private-email.event"]).await?;
    let mut pre_push_on = false;
    for ev in events {
        if ev.is_empty() {
            pre_push_on = false;
        } else if ev == "pre-push" {
            pre_push_on = true;
        }
    }

    let mut off_parts = Vec::new();
    let mut step_parts = Vec::new();
    if enabled == "false" {
        off_parts.push("enabled is false");
        step_parts.push("set it to true in the file that this names: git config get --show-origin --all hook.private-email.enabled");
    }
    if !pre_push_on {
        off_parts.push("event is not pre-push");
        step_parts.push("add pre-push in the file that this names: git config get --show-origin --all hook.private-email.event");
    }

    if !off_parts.is_empty() {
        let mut steps = step_parts.join("; ");
        if !hook_path.is_file() {
            steps = format!("install the file first: {hook_file}; only as the step after it: {steps}");
        }
        report.findings.push(AccountFinding {
            text: "the private email hook entry does not run on push".to_string(),
            why: format!(
                "Its {}, so no push is checked for a private email.",
                off_parts.join(" and ")
            ),
            fix: format!("by hand: {steps}"),
            url: None,
        });
    } else if !hook_path.is_file() {
        report.findings.push(AccountFinding {
            text: "the private email hook has no file, so each push fails".to_string(),
            why: "Git runs the hook entry on each push, and the file that it names is not there."
                .to_string(),
            fix: format!("by hand: install the file first: {hook_file}"),
            url: None,
        });
    }

    Ok(())
}

/// Interactive wizard to inspect and configure `gh` login, SSH keys, `~/.gitconfig`,
/// `includeIf` folder identity files, allowed signers, and SSH connectivity.
pub async fn account_wizard(
    transport: &dyn Transport,
) -> Result<AccountWizardReport, AccountError> {
    if !transport.is_interactive() {
        return Err(AccountError::NotInteractive);
    }

    let home = transport.home_dir();
    let default_login = git_get(transport, &["user.name"]).await?;
    let login = prompt_with_default(transport, "GitHub login:", &default_login).await?;
    if !is_valid_login(&login) {
        return Err(AccountError::InvalidLogin(login));
    }

    let mut report = AccountWizardReport {
        login: login.clone(),
        ..Default::default()
    };

    let scope_args = "admin:public_key,admin:ssh_signing_key";
    let auth = match resolve_account_token(transport, &login).await {
        Ok(auth) => auth,
        Err(_) => {
            if !transport
                .confirm(&format!("Run gh auth login for {login} now?"))
                .await?
            {
                return Err(AccountError::Auth(AuthError::NoTokenForAccount { login }));
            }
            transport
                .run_command(
                    "gh",
                    &[
                        "auth",
                        "login",
                        "--hostname",
                        "github.com",
                        "--git-protocol",
                        "ssh",
                        "--web",
                        "--skip-ssh-key",
                        "--scopes",
                        scope_args,
                    ],
                    &[],
                    &["GH_TOKEN", "GITHUB_TOKEN"],
                )
                .await?;
            resolve_account_token(transport, &login).await?
        }
    };
    let mut token = auth.token;

    let keys_ok = api_get(transport, &token, "user/keys").await?.is_success();
    let sign_ok = api_get(transport, &token, "user/ssh_signing_keys")
        .await?
        .is_success();
    if (!keys_ok || !sign_ok)
        && transport
            .confirm(&format!(
                "Add these scopes to the gh login of {login} (gh auth refresh)?"
            ))
            .await?
    {
        transport
            .run_command(
                "gh",
                &["auth", "switch", "--hostname", "github.com", "--user", &login],
                &[],
                &["GH_TOKEN", "GITHUB_TOKEN"],
            )
            .await?;
        transport
            .run_command(
                "gh",
                &["auth", "refresh", "--hostname", "github.com", "--scopes", scope_args],
                &[],
                &["GH_TOKEN", "GITHUB_TOKEN"],
            )
            .await?;
        token = resolve_account_token(transport, &login).await?.token;
    }

    let user_resp = api_get(transport, &token, "user").await?;
    let profile: Option<UserProfile> = if user_resp.is_success() {
        Some(user_resp.json()?)
    } else {
        None
    };
    let two_fa = profile.as_ref().and_then(|p| p.two_factor_authentication);
    if two_fa != Some(true) {
        let msg = if two_fa.is_none() {
            format!(
                "gh cannot read this. Does \"Two-factor authentication\" at https://github.com/settings/security say it is on for {login}?"
            )
        } else {
            "Is two-factor authentication on now?".to_string()
        };
        if !transport.confirm(&msg).await? {
            report
                .still_to_do
                .push("two-factor authentication: https://github.com/settings/security".to_string());
        }
    }

    let existing_pub = find_github_pub_key(&home, &login);
    let default_keyfile = existing_pub
        .as_deref()
        .map(|p| {
            let s = tilde(&home, p);
            s.strip_suffix(".pub").unwrap_or(&s).to_string()
        })
        .unwrap_or_else(|| format!("~/.ssh/work-github-{login}"));
    let keyfile_input =
        prompt_with_default(transport, "Private key file:", &default_keyfile).await?;
    let keyfile_raw = keyfile_input.strip_suffix(".pub").unwrap_or(&keyfile_input);
    let keyfile = untilde(&home, keyfile_raw);
    if !keyfile.is_absolute() {
        return Err(AccountError::InvalidPath(
            "give a full path or a path that starts with ~/".to_string(),
        ));
    }
    let pub_path = PathBuf::from(format!("{}.pub", keyfile.display()));

    if !pub_path.is_file() {
        if keyfile.exists() {
            return Err(AccountError::InvalidPath(format!(
                "{} exists without {}. Make the .pub file, then run this again.",
                keyfile.display(),
                pub_path.display()
            )));
        }
        if !transport.confirm("Make a new ed25519 key there?").await? {
            return Err(AccountError::InvalidPath("no key: stopped".to_string()));
        }
        let keyfile_str = keyfile.to_string_lossy().to_string();
        transport
            .run_command(
                "ssh-keygen",
                &["-t", "ed25519", "-C", &login, "-f", &keyfile_str],
                &[],
                &[],
            )
            .await?;
        let _ = transport
            .run_command("ssh-add", &[&keyfile_str], &[], &[])
            .await;
        report.changed_files.push(pub_path.clone());
    }

    let pub_contents = transport.read_file(&pub_path).await?;
    let blob = extract_pub_blob(&pub_contents).ok_or_else(|| AccountError::InvalidPublicKey {
        path: pub_path.display().to_string(),
        reason: "empty public key file".to_string(),
    })?;
    if !is_valid_pub_blob(&blob) {
        return Err(AccountError::InvalidPublicKey {
            path: pub_path.display().to_string(),
            reason: "malformed public key".to_string(),
        });
    }

    let hostname = transport
        .env_var("HOSTNAME")
        .unwrap_or_else(|| "linux".to_string());
    let pub_str = pub_path.to_string_lossy().to_string();
    for (kind, endpoint) in [
        ("authentication", "user/keys"),
        ("signing", "user/ssh_signing_keys"),
    ] {
        if matches!(
            has_github_key(transport, &token, endpoint, &blob).await?,
            Some(false)
        ) && transport
            .confirm(&format!("Add {pub_str} to {login} as a key for {kind}?"))
            .await?
        {
            let title = format!("{hostname} {kind}");
            let _ = transport
                .run_command(
                    "gh",
                    &["ssh-key", "add", &pub_str, "--type", kind, "--title", &title],
                    &[],
                    &[],
                )
                .await;
        }
    }

    if !transport
        .confirm("Is \"Flag unsigned commits as unverified\" selected?")
        .await?
    {
        report
            .still_to_do
            .push("vigilant mode: https://github.com/settings/keys".to_string());
    }

    if !transport.confirm("Are both options selected?").await?
        && !transport.confirm("Are both options on now?").await?
    {
        report
            .still_to_do
            .push("email privacy: https://github.com/settings/emails".to_string());
    }

    let global_name = git_get(transport, &["--global", "user.name"]).await?;
    let mut base = String::new();
    let mut pending_cond: Option<String> = None;

    let id_file = if global_name == login {
        home.join(".gitconfig")
    } else {
        let include_lines = git_get_all(
            transport,
            &[
                "--global",
                "--all",
                "--show-names",
                "--regexp",
                r"^includeif\..*\.path$",
            ],
        )
        .await?;
        let (inc_paths, first_entry) = parse_include_if_entries(&home, &include_lines);

        let folder_raw = transport
            .prompt(&format!("Folder for the repositories of {login}:"))
            .await?;
        let folder_trimmed = folder_raw.trim().trim_end_matches('/');
        if folder_trimmed.is_empty() {
            return Err(AccountError::InvalidPath(
                "a folder is necessary".to_string(),
            ));
        }
        let folder = untilde(&home, folder_trimmed);
        if !folder.is_absolute() {
            return Err(AccountError::InvalidPath(
                "give a full path or a path that starts with ~/".to_string(),
            ));
        }
        base = folder
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_string();

        let chosen_id_file = if let Some(existing_path) = inc_paths.get(&folder) {
            existing_path.clone()
        } else {
            pending_cond = Some(format!("gitdir:{}/", tilde(&home, &folder)));
            let default_id_file = match first_entry {
                Some((old_base, old_path)) if old_path.contains(&old_base) => {
                    old_path.replace(&old_base, &base)
                }
                _ => format!("~/.gitconfig-{base}"),
            };
            prompt_with_default(transport, "Identity file:", &default_id_file).await?
        };
        let resolved = untilde(&home, &chosen_id_file);
        if resolved.is_absolute() {
            resolved
        } else {
            home.join(resolved)
        }
    };
    report.identity_file = id_file.clone();
    let id_file_str = id_file.to_string_lossy().to_string();

    let mut default_email = git_get(transport, &["--file", &id_file_str, "user.email"]).await?;
    if default_email.is_empty() {
        if let Some(id) = profile.as_ref().and_then(|p| p.id) {
            default_email = format!("{id}+{login}@users.noreply.github.com");
        }
    }
    let email = prompt_with_default(transport, "Commit email:", &default_email).await?;
    if !is_valid_email(&email) {
        return Err(AccountError::InvalidEmail(email));
    }

    let pub_tilde = tilde(&home, &pub_path);
    let diffs = collect_identity_diffs(
        transport,
        &home,
        &id_file_str,
        &login,
        &email,
        &pub_tilde,
        false,
    )
    .await?;

    if !diffs.is_empty() || pending_cond.is_some() {
        let confirm_msg = if !id_file.exists() {
            let warning = format!("Create new file {}", id_file.display());
            report.warnings.push(warning.clone());
            format!("{warning}. Write these git config changes?")
        } else {
            "Write these git config changes?".to_string()
        };
        if transport.confirm(&confirm_msg).await? {
            for (key, want) in &diffs {
                git_set(transport, &["--file", &id_file_str, key, want]).await?;
            }
            if let Some(cond) = &pending_cond {
                let inc_key = format!("includeIf.{cond}.path");
                let id_tilde = tilde(&home, &id_file);
                git_set(transport, &["--global", &inc_key, &id_tilde]).await?;
                report.include_if_written = Some(cond.clone());
            }
            report.changed_files.push(id_file.clone());
            report.changed_files.push(home.join(".gitconfig"));
        } else {
            report
                .still_to_do
                .push(format!("git identity in {}", id_file.display()));
        }
    }

    let gpg_fmt = git_get(transport, &["--global", "gpg.format"]).await?;
    let gpg_sign = git_get(transport, &["--global", "commit.gpgsign"]).await?;
    if gpg_fmt != "ssh" || gpg_sign != "true" {
        report.still_to_do.push(
            "set gpg.format=ssh and commit.gpgsign=true in ~/.gitconfig: the rulesets refuse unsigned commits".to_string(),
        );
    }

    let mut defaults_diff = Vec::new();
    for &(key, want, _) in GIT_DEFAULTS {
        let cur = git_get(transport, &["--global", key]).await?;
        if cur != want {
            defaults_diff.push((key, want));
        }
    }
    if !defaults_diff.is_empty() {
        if transport
            .confirm("Set these global Git defaults in ~/.gitconfig?")
            .await?
        {
            for (key, want) in &defaults_diff {
                git_set(transport, &["--global", key, want]).await?;
            }
            report.changed_files.push(home.join(".gitconfig"));
        } else {
            report
                .still_to_do
                .push("global Git defaults in ~/.gitconfig".to_string());
        }
    }

    let mut signers = git_get(transport, &["--type=path", "gpg.ssh.allowedSignersFile"]).await?;
    if signers.is_empty()
        && transport
            .confirm("Set it to ~/.ssh/allowed_signers?")
            .await?
    {
        git_set(
            transport,
            &[
                "--global",
                "gpg.ssh.allowedSignersFile",
                "~/.ssh/allowed_signers",
            ],
        )
        .await?;
        signers = home
            .join(".ssh/allowed_signers")
            .to_string_lossy()
            .to_string();
        report.changed_files.push(home.join(".gitconfig"));
    }

    if signers.is_empty() {
        report
            .still_to_do
            .push("gpg.ssh.allowedSignersFile is not set".to_string());
    } else {
        let signers_path = untilde(&home, &signers);
        let existing_signers = transport
            .read_file(&signers_path)
            .await
            .unwrap_or_default();
        if !has_signer(&existing_signers, &email, &blob)
            && transport.confirm("Append this line?").await?
        {
            let line = format!("{email} namespaces=\"git\" {blob}\n");
            let mut updated = existing_signers;
            if !updated.is_empty() && !updated.ends_with('\n') {
                updated.push('\n');
            }
            updated.push_str(&line);
            transport.write_file(&signers_path, &updated).await?;
            report.changed_files.push(signers_path);
        }
    }

    let matching_hosts = find_matching_ssh_hosts(transport, &home, &keyfile).await?;
    if matching_hosts.is_empty() {
        let mut args = vec!["-T", "-F", "/dev/null", "-o", "IdentitiesOnly=yes"];
        let keyfile_str = keyfile.to_string_lossy().to_string();
        if keyfile.exists() {
            args.push("-i");
            args.push(&keyfile_str);
        }
        args.push("-i");
        args.push(&pub_str);
        args.push("git@github.com");
        if !run_ssh_test(transport, &args, &login).await? {
            report
                .still_to_do
                .push(format!("SSH test with {}", keyfile.display()));
        }
        if global_name != login && !base.is_empty() {
            report.still_to_do.push(format!(
                "add to ~/.ssh/config: Host github-{base} / HostName github.com / User git / IdentityFile {} / IdentitiesOnly yes",
                tilde(&home, &keyfile)
            ));
        }
    } else {
        for host in matching_hosts {
            let target = format!("git@{host}");
            report.ssh_hosts_tested.push(host.clone());
            if !run_ssh_test(transport, &["-T", &target], &login).await? {
                report.still_to_do.push(format!("SSH test with {target}"));
            }
        }
    }

    if !matches!(
        has_github_key(transport, &token, "user/keys", &blob).await?,
        Some(true)
    ) {
        report
            .still_to_do
            .push("authentication key on GitHub: https://github.com/settings/keys".to_string());
    }
    if !matches!(
        has_github_key(transport, &token, "user/ssh_signing_keys", &blob).await?,
        Some(true)
    ) {
        report
            .still_to_do
            .push("signing key on GitHub: https://github.com/settings/keys".to_string());
    }
    if !collect_identity_diffs(
        transport,
        &home,
        &id_file_str,
        &login,
        &email,
        &pub_tilde,
        true,
    )
    .await?
    .is_empty()
    {
        report
            .still_to_do
            .push(format!("git identity values in {} are different", id_file.display()));
    }

    Ok(report)
}

async fn find_matching_ssh_hosts(
    transport: &dyn Transport,
    home: &Path,
    keyfile: &Path,
) -> Result<Vec<String>, TransportError> {
    let mut candidates = vec!["github.com".to_string()];
    let mut seen: BTreeSet<String> = candidates.iter().cloned().collect();

    if let Ok(ssh_config) = transport.read_file(&home.join(".ssh/config")).await {
        for line in ssh_config.lines() {
            let mut parts = line.split_whitespace();
            let Some(first) = parts.next() else {
                continue;
            };
            if !first.eq_ignore_ascii_case("host") {
                continue;
            }
            for tok in parts {
                if !tok.contains(['*', '?', '!']) && seen.insert(tok.to_string()) {
                    candidates.push(tok.to_string());
                }
            }
        }
    }

    let mut matched = Vec::new();
    for host in candidates {
        let out = transport
            .run_command("ssh", &["-G", &host], &[], &[])
            .await?;
        if out.status != 0 {
            continue;
        }
        let is_github = out.stdout.lines().any(|line| {
            let l = line.trim();
            l == "hostname github.com" || l == "hostname ssh.github.com"
        });
        if !is_github {
            continue;
        }
        let has_id = out.stdout.lines().any(|line| {
            if let Some(raw_path) = line.trim().strip_prefix("identityfile ") {
                let p = untilde(home, raw_path.trim());
                let p_str = p.to_string_lossy();
                let stripped = PathBuf::from(p_str.strip_suffix(".pub").unwrap_or(&p_str));
                stripped == keyfile
            } else {
                false
            }
        });
        if has_id {
            matched.push(host);
        }
    }

    Ok(matched)
}

async fn run_ssh_test(
    transport: &dyn Transport,
    args: &[&str],
    login: &str,
) -> Result<bool, TransportError> {
    let out = transport.run_command("ssh", args, &[], &[]).await?;
    let combined = format!("{}\n{}", out.stdout, out.stderr).to_ascii_lowercase();
    let expected = format!("hi {}!", login.to_ascii_lowercase());
    Ok(combined.contains(&expected))
}
