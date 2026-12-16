use std::collections::BTreeSet;

use serde_json::{json, Value};

use crate::fetcher::api_error_message;
use crate::plan_store::{PlanAction, PlanStore, PlannedAction};
use crate::transport::{ApiRequest, Method, Transport, TransportError};

pub const STANDARD_RULESETS: [&str; 3] = [
    "agent-no-force-signed",
    "agent-keep-default-branch",
    "agent-tags-no-move-no-delete",
];
pub const PR_RULESET: &str = "Protect default branch (merge commits only)";
pub const CHECKS_RULESET: &str = "agent-required-checks";

#[derive(Debug, Clone)]
pub struct RulesetContext {
    pub repo: String,
    pub default_branch: String,
    pub has_branch: bool,
    pub is_fork: bool,
    pub approvals: u64,
    pub require_codeowner_review: bool,
}

#[derive(Debug, Clone, Default)]
pub struct RulesetOutcome {
    pub can_continue: bool,
    pub rulesets: Vec<Value>,
    pub blocked_by: Option<String>,
}

pub fn pr_rule_json(approvals: u64, require_codeowner_review: bool) -> Value {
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
    })
}

fn is_active_default_branch_ruleset_with_rule(
    ruleset: &Value,
    default_branch: &str,
    rule_type: &str,
) -> bool {
    let default_ref = format!("refs/heads/{default_branch}");
    ruleset.get("target").and_then(Value::as_str) == Some("branch")
        && ruleset.get("enforcement").and_then(Value::as_str) == Some("active")
        && ruleset
            .pointer("/conditions/ref_name/include")
            .and_then(Value::as_array)
            .is_some_and(|includes| {
                includes.iter().filter_map(Value::as_str).any(|pattern| {
                    pattern == "~ALL" || pattern == "~DEFAULT_BRANCH" || pattern == default_ref
                })
            })
        && ruleset
            .get("rules")
            .and_then(Value::as_array)
            .is_some_and(|rules| {
                rules
                    .iter()
                    .any(|rule| rule.get("type").and_then(Value::as_str) == Some(rule_type))
            })
}

/// Determine `strict_required_status_checks_policy` for a repository's default branch.
///
/// Defaults to `true`, and returns `false` only when an active branch ruleset
/// covering the default branch includes a `merge_queue` rule.
pub fn strict_required_status_checks_policy(rulesets: &[Value], default_branch: &str) -> bool {
    !rulesets
        .iter()
        .any(|ruleset| is_active_default_branch_ruleset_with_rule(ruleset, default_branch, "merge_queue"))
}

fn classic_protection_json(approvals: u64, require_codeowner_review: bool) -> Value {
    json!({
        "required_status_checks": null,
        "enforce_admins": true,
        "required_pull_request_reviews": {
            "required_approving_review_count": approvals,
            "dismiss_stale_reviews": true,
            "require_code_owner_reviews": require_codeowner_review,
            "require_last_push_approval": approvals > 0
        },
        "required_conversation_resolution": true,
        "restrictions": null,
        "allow_force_pushes": false,
        "allow_deletions": false
    })
}

pub fn build_ruleset_body(
    name: &str,
    custom_rules: Option<Vec<Value>>,
    enforcement: &str,
    repo_include: Option<&str>,
    approvals: u64,
    require_codeowner_review: bool,
) -> Value {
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
                pr_rule_json(approvals, require_codeowner_review),
            ]
        }
        n if n == CHECKS_RULESET => {
            include = "~DEFAULT_BRANCH";
            custom_rules.unwrap_or_default()
        }
        _ => custom_rules.unwrap_or_default(),
    };

    let mut conditions = json!({
        "ref_name": { "include": [include], "exclude": [] }
    });
    if let Some(repo_inc) = repo_include.filter(|s| !s.is_empty()) {
        conditions["repository_name"] = json!({ "include": [repo_inc], "exclude": [] });
    }

    json!({
        "name": name,
        "target": target,
        "enforcement": enforcement,
        "bypass_actors": [],
        "conditions": conditions,
        "rules": rules
    })
}

fn sorted_strings(arr: Option<&Vec<Value>>) -> Vec<String> {
    let mut out: Vec<String> = arr
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(ToOwned::to_owned))
        .collect();
    out.sort();
    out
}

fn sorted_rule_types(ruleset: &Value) -> Vec<String> {
    let mut out: Vec<String> = ruleset
        .get("rules")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|r| r.get("type").and_then(Value::as_str).map(ToOwned::to_owned))
        .collect();
    out.sort();
    out
}

fn glob_matches(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_p = Some(pi);
            star_t = ti;
            pi += 1;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

pub fn pattern_covers(existing: &str, wanted: &str) -> bool {
    if existing == "~ALL" || existing == wanted {
        return true;
    }
    if wanted == "~DEFAULT_BRANCH"
        && matches!(
            existing,
            "refs/heads/*" | "refs/heads/**" | "refs/heads/**/*"
        )
    {
        return true;
    }
    existing.starts_with("refs/") && wanted.starts_with("refs/") && glob_matches(existing, wanted)
}

pub fn keep_wider_include(existing: &Value, mut wanted_body: Value) -> Value {
    let existing_inc = sorted_strings(existing.pointer("/conditions/ref_name/include").and_then(Value::as_array));
    let wanted_inc = sorted_strings(
        wanted_body
            .pointer("/conditions/ref_name/include")
            .and_then(Value::as_array),
    );
    if wanted_inc.len() == 1
        && existing_inc != wanted_inc
        && existing_inc.iter().any(|p| pattern_covers(p, &wanted_inc[0]))
    {
        let raw_existing = existing
            .pointer("/conditions/ref_name/include")
            .cloned()
            .unwrap_or_else(|| json!([]));
        wanted_body["conditions"]["ref_name"]["include"] = raw_existing;
    }
    wanted_body
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RulesetShape {
    target: String,
    enforcement: String,
    bypass: Vec<Value>,
    include: Vec<String>,
    exclude: Vec<String>,
    repo_include: Vec<String>,
    repo_exclude: Vec<String>,
    rules: Vec<String>,
}

fn extract_shape(rs: &Value) -> RulesetShape {
    RulesetShape {
        target: rs
            .get("target")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        enforcement: rs
            .get("enforcement")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        bypass: rs
            .get("bypass_actors")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default(),
        include: sorted_strings(rs.pointer("/conditions/ref_name/include").and_then(Value::as_array)),
        exclude: sorted_strings(rs.pointer("/conditions/ref_name/exclude").and_then(Value::as_array)),
        repo_include: sorted_strings(
            rs.pointer("/conditions/repository_name/include")
                .and_then(Value::as_array),
        ),
        repo_exclude: sorted_strings(
            rs.pointer("/conditions/repository_name/exclude")
                .and_then(Value::as_array),
        ),
        rules: sorted_rule_types(rs),
    }
}

pub fn diff_standard_shape(existing: &Value, wanted: &Value) -> Option<String> {
    let mut a = extract_shape(existing);
    let b = extract_shape(wanted);
    if b.include.len() == 1 && a.include.iter().any(|p| pattern_covers(p, &b.include[0])) {
        a.include = b.include.clone();
    }

    let mut diffs = Vec::new();
    if a.target != b.target {
        diffs.push(format!("target {} -> {}", json!(a.target), json!(b.target)));
    }
    if a.enforcement != b.enforcement {
        diffs.push(format!(
            "enforcement {} -> {}",
            json!(a.enforcement),
            json!(b.enforcement)
        ));
    }
    if a.bypass != b.bypass {
        diffs.push(format!("bypass {} -> {}", json!(a.bypass), json!(b.bypass)));
    }
    if a.include != b.include {
        diffs.push(format!("include {} -> {}", json!(a.include), json!(b.include)));
    }
    if a.exclude != b.exclude {
        diffs.push(format!("exclude {} -> {}", json!(a.exclude), json!(b.exclude)));
    }
    if a.repo_include != b.repo_include {
        diffs.push(format!(
            "repo_include {} -> {}",
            json!(a.repo_include),
            json!(b.repo_include)
        ));
    }
    if a.repo_exclude != b.repo_exclude {
        diffs.push(format!(
            "repo_exclude {} -> {}",
            json!(a.repo_exclude),
            json!(b.repo_exclude)
        ));
    }
    if a.rules != b.rules {
        diffs.push(format!("rules {} -> {}", json!(a.rules), json!(b.rules)));
    }

    if diffs.is_empty() {
        None
    } else {
        Some(diffs.join("; "))
    }
}

async fn fetch_ruleset_list_and_details(
    transport: &dyn Transport,
    owner: &str,
    base_path: &str,
    scope_label: &str,
    store: &mut PlanStore,
) -> Result<Result<Vec<Value>, (u16, String)>, TransportError> {
    let list_resp = transport
        .request(ApiRequest::new(
            Method::Get,
            format!("{base_path}/rulesets?per_page=100"),
        ))
        .await?;
    if !list_resp.is_success() {
        let msg = api_error_message(list_resp.status, &list_resp.body);
        return Ok(Err((list_resp.status, msg)));
    }

    let items: Vec<Value> = list_resp.json().unwrap_or_default();
    let mut details = Vec::new();
    let mut complete = true;

    for item in items {
        let Some(id) = item.get("id").and_then(Value::as_u64) else {
            continue;
        };
        let detail_resp = transport
            .request(ApiRequest::new(
                Method::Get,
                format!("{base_path}/rulesets/{id}"),
            ))
            .await?;
        if detail_resp.is_success() {
            if let Ok(val) = detail_resp.json::<Value>() {
                details.push(val);
            }
        } else {
            complete = false;
            let msg = api_error_message(detail_resp.status, &detail_resp.body);
            let prefix = if scope_label.is_empty() {
                String::new()
            } else {
                format!("{scope_label} ")
            };
            store.add_report(owner, &format!("cannot read {prefix}ruleset {id}: {msg}"));
        }
    }

    if !complete {
        return Ok(Err((0, "incomplete".to_string())));
    }
    Ok(Ok(details))
}

struct StandardRulesetScope<'a> {
    owner: &'a str,
    base_path: &'a str,
    repo_include: Option<&'a str>,
    create_enforcement: &'a str,
    label: &'a str,
    source_filter: Option<&'a str>,
}

fn plan_standard_rulesets(
    scope: &StandardRulesetScope<'_>,
    details: &[Value],
    store: &mut PlanStore,
) {
    let StandardRulesetScope {
        owner,
        base_path,
        repo_include,
        create_enforcement,
        label,
        source_filter,
    } = *scope;
    for name in STANDARD_RULESETS {
        if source_filter.is_some()
            && details.iter().any(|r| {
                r.get("name").and_then(Value::as_str) == Some(name)
                    && r.get("source_type").and_then(Value::as_str).unwrap_or("Repository")
                        == "Organization"
                    && r.get("enforcement").and_then(Value::as_str) == Some("active")
            })
        {
            continue;
        }

        let found = details.iter().find(|r| {
            r.get("name").and_then(Value::as_str) == Some(name)
                && match source_filter {
                    Some(sf) => {
                        r.get("source_type").and_then(Value::as_str).unwrap_or("Repository") == sf
                    }
                    None => true,
                }
        });

        let active_body = build_ruleset_body(name, None, "active", repo_include, 0, false);

        let Some(existing) = found else {
            let create_body = if create_enforcement == "active" {
                active_body
            } else {
                build_ruleset_body(name, None, create_enforcement, repo_include, 0, false)
            };
            let suffix = if create_enforcement == "active" {
                String::new()
            } else {
                format!(" ({create_enforcement})")
            };
            store.add_action(PlannedAction {
                action: PlanAction::LowRiskHttp {
                    method: Method::Post,
                    path: format!("{base_path}/rulesets"),
                    body: Some(create_body),
                    priority: 0,
                },
                repo: owner.to_string(),
                text: format!("create {label}ruleset {name}{suffix}"),
                undo: None,
                why: None,
            });
            continue;
        };

        if let Some(diff) = diff_standard_shape(existing, &active_body) {
            if let Some(id) = existing.get("id").and_then(Value::as_u64) {
                let put_body = keep_wider_include(existing, active_body);
                store.add_action(PlannedAction {
                    action: PlanAction::LowRiskHttp {
                        method: Method::Put,
                        path: format!("{base_path}/rulesets/{id}"),
                        body: Some(put_body),
                        priority: 0,
                    },
                    repo: owner.to_string(),
                    text: format!("update {label}ruleset {name} (id {id}): {diff}"),
                    undo: None,
                    why: None,
                });
            }
        }
    }
}

/// Plan organization-level standard rulesets (`evaluate` on creation, promoted to `active` on update).
pub async fn plan_org_rulesets(
    transport: &dyn Transport,
    org: &str,
    store: &mut PlanStore,
) -> Result<(), TransportError> {
    let base_path = format!("orgs/{org}");
    match fetch_ruleset_list_and_details(transport, org, &base_path, "organisation", store).await? {
        Ok(details) => {
            plan_standard_rulesets(
                &StandardRulesetScope {
                    owner: org,
                    base_path: &base_path,
                    repo_include: Some("~ALL"),
                    create_enforcement: "evaluate",
                    label: "organisation ",
                    source_filter: None,
                },
                &details,
                store,
            );
        }
        Err((0, _)) => {
            store.add_report(
                org,
                "no organisation ruleset change is planned, because the list is not complete",
            );
        }
        Err((status, msg)) => {
            if status == 403
                || status == 404
                || msg.contains("Upgrade to GitHub")
                || msg == "Not Found"
            {
                // Plan does not support org rulesets; repo rulesets still apply.
            } else {
                store.add_report(org, &format!("cannot read the organisation rulesets: {msg}"));
            }
        }
    }
    Ok(())
}

/// Plan repository rulesets, classic branch protection checks/warnings, and other-ruleset fixes.
pub async fn plan_repo_rulesets(
    transport: &dyn Transport,
    ctx: &RulesetContext,
    store: &mut PlanStore,
) -> Result<RulesetOutcome, TransportError> {
    let owner = &ctx.repo;
    let base_path = format!("repos/{owner}");
    let branch = &ctx.default_branch;

    let mut classic_present = false;
    let mut classic_json: Option<Value> = None;
    let mut classic_err_msg = String::new();
    let mut has_pr = false;
    let mut blocked_by: Option<String> = None;

    if !branch.is_empty() && ctx.has_branch {
        let classic_resp = transport
            .request(ApiRequest::new(
                Method::Get,
                format!("{base_path}/branches/{branch}/protection"),
            ))
            .await?;
        if classic_resp.is_success() {
            if let Ok(classic) = classic_resp.json::<Value>() {
                if classic.pointer("/required_linear_history/enabled").and_then(Value::as_bool)
                    == Some(true)
                {
                    blocked_by = Some("classic linear history".to_string());
                    store.add_report(
                        owner,
                        &format!(
                            "classic protection requires linear history (this stops merge commits): https://github.com/{owner}/settings/branches"
                        ),
                    );
                }
                if classic.pointer("/lock_branch/enabled").and_then(Value::as_bool) == Some(true) {
                    blocked_by = Some("the classic branch lock".to_string());
                    store.add_report(
                        owner,
                        &format!("classic protection locks {branch}: no pull request can merge"),
                    );
                }
                if let Some(reviews) = classic.get("required_pull_request_reviews").filter(|v| !v.is_null()) {
                    has_pr = true;
                    let dismiss = reviews
                        .get("dismiss_stale_reviews")
                        .and_then(Value::as_bool)
                        == Some(true);
                    let last_push = ctx.approvals == 0
                        || reviews
                            .get("require_last_push_approval")
                            .and_then(Value::as_bool)
                            == Some(true);
                    if !dismiss || !last_push {
                        store.add_report(
                            owner,
                            &format!(
                                "classic protection on {branch} keeps old approvals after a new push: set dismiss stale reviews and last push approval: https://github.com/{owner}/settings/branches"
                            ),
                        );
                    }
                    if ctx.require_codeowner_review
                        && reviews
                            .get("require_code_owner_reviews")
                            .and_then(Value::as_bool)
                            != Some(true)
                    {
                        store.add_report(
                            owner,
                            &format!(
                                "classic protection on {branch} does not require code owner review: enable require review from Code Owners: https://github.com/{owner}/settings/branches"
                            ),
                        );
                    }
                    if classic
                        .pointer("/required_conversation_resolution/enabled")
                        .and_then(Value::as_bool)
                        != Some(true)
                    {
                        store.add_report(
                            owner,
                            &format!(
                                "classic protection on {branch} merges with open review threads: require conversation resolution: https://github.com/{owner}/settings/branches"
                            ),
                        );
                    }
                }
                classic_present = true;
                classic_json = Some(classic);
            }
        } else {
            classic_err_msg = api_error_message(classic_resp.status, &classic_resp.body);
        }
    }

    let details = match fetch_ruleset_list_and_details(transport, owner, &base_path, "", store).await?
    {
        Ok(d) => d,
        Err((0, _)) => {
            store.add_report(
                owner,
                "no ruleset or merge setting change is planned, because the list is not complete",
            );
            return Ok(RulesetOutcome {
                can_continue: false,
                rulesets: Vec::new(),
                blocked_by,
            });
        }
        Err((_, msg)) => {
            if msg.contains("Upgrade to GitHub") {
                store.add_report(
                    owner,
                    "this plan gives no rulesets on this private repository (GitHub Pro or a public repository is necessary)",
                );
            } else if msg == "Not Found" && classic_err_msg == "Branch not protected" {
                store.add_action(PlannedAction {
                    action: PlanAction::ProtectDefaultBranch {
                        method: Method::Put,
                        path: format!("{base_path}/branches/{branch}/protection"),
                        body: classic_protection_json(
                            ctx.approvals,
                            ctx.require_codeowner_review,
                        ),
                        unblocks: false,
                    },
                    repo: owner.to_string(),
                    text: format!(
                        "classic protection on {branch} (rulesets are not available): pull request, no force push, no deletion"
                    ),
                    undo: None,
                    why: None,
                });
            } else if msg == "Not Found" && classic_present {
                if let Some(ref protection) = classic_json {
                    if protection
                        .pointer("/allow_force_pushes/enabled")
                        .and_then(Value::as_bool)
                        == Some(true)
                    {
                        store.add_report(
                            owner,
                            &format!("classic protection permits force push on {branch}"),
                        );
                    }
                    if protection
                        .pointer("/allow_deletions/enabled")
                        .and_then(Value::as_bool)
                        == Some(true)
                    {
                        store.add_report(
                            owner,
                            &format!("classic protection permits deletion of {branch}"),
                        );
                    }
                }
                if !has_pr {
                    store.add_report(
                        owner,
                        &format!("classic protection on {branch} needs no pull request"),
                    );
                }
            } else {
                store.add_report(
                    owner,
                    &format!("cannot read the rulesets: {msg}. No merge setting change is planned."),
                );
            }

            if !ctx.is_fork && (msg.contains("Upgrade to GitHub") || msg == "Not Found") {
                store.add_report(
                    owner,
                    "privacy guard: not added, this repository has no rulesets that can require its checks",
                );
            }

            return Ok(RulesetOutcome {
                can_continue: false,
                rulesets: Vec::new(),
                blocked_by,
            });
        }
    };

    if !branch.is_empty() && classic_present {
        store.add_report(
            owner,
            &format!(
                "classic branch protection on {branch} coexists with rulesets: verify rulesets cover its rules, then delete classic protection to avoid rule conflicts: https://github.com/{owner}/settings/branches"
            ),
        );
    }

    plan_standard_rulesets(
        &StandardRulesetScope {
            owner,
            base_path: &base_path,
            repo_include: None,
            create_enforcement: "active",
            label: "",
            source_filter: Some("Repository"),
        },
        &details,
        store,
    );

    let default_ref = format!("refs/heads/{branch}");
    if details
        .iter()
        .any(|rs| is_active_default_branch_ruleset_with_rule(rs, branch, "pull_request"))
    {
        has_pr = true;
    }

    let mut add_pr = false;
    if !has_pr {
        if !ctx.has_branch {
            store.add_report(
                owner,
                "no commit yet: run this again after the first push to add the pull request rule",
            );
        } else if details.iter().any(|rs| {
            rs.get("name").and_then(Value::as_str) == Some(PR_RULESET)
                && rs
                    .get("source_type")
                    .and_then(Value::as_str)
                    .unwrap_or("Repository")
                    == "Repository"
        }) {
            add_pr = true;
        } else {
            store.add_action(PlannedAction {
                action: PlanAction::ProtectDefaultBranch {
                    method: Method::Post,
                    path: format!("{base_path}/rulesets"),
                    body: build_ruleset_body(
                        PR_RULESET,
                        None,
                        "active",
                        None,
                        ctx.approvals,
                        ctx.require_codeowner_review,
                    ),
                    unblocks: false,
                },
                repo: owner.to_string(),
                text: format!("create ruleset \"{PR_RULESET}\": direct pushes to {branch} stop"),
                undo: None,
                why: None,
            });
        }
    }

    let known_names: BTreeSet<&str> = STANDARD_RULESETS
        .iter()
        .copied()
        .chain(std::iter::once(CHECKS_RULESET))
        .collect();
    let pr_rule = pr_rule_json(ctx.approvals, ctx.require_codeowner_review);

    for other in &details {
        let name = other.get("name").and_then(Value::as_str).unwrap_or("");
        if known_names.contains(name) {
            continue;
        }
        let Some(id) = other.get("id").and_then(Value::as_u64) else {
            continue;
        };

        let assessment = assess_other_ruleset(other, &default_ref, add_pr, &pr_rule);
        if assessment.why.is_empty() {
            continue;
        }

        let source_type = other
            .get("source_type")
            .and_then(Value::as_str)
            .unwrap_or("Repository");
        if source_type != "Repository" {
            store.add_report(
                owner,
                &format!(
                    "organisation ruleset \"{name}\": {}. Ask an organisation owner.",
                    assessment.why
                ),
            );
            if assessment.conflict {
                blocked_by = Some(format!("organisation ruleset \"{name}\""));
            }
        } else {
            let path = format!("{base_path}/rulesets/{id}");
            let action = if add_pr && name == PR_RULESET {
                PlanAction::ProtectDefaultBranch {
                    method: Method::Put,
                    path,
                    body: assessment.body,
                    unblocks: assessment.conflict,
                }
            } else {
                PlanAction::LegacyRuleset {
                    path,
                    body: assessment.body,
                    unblocks: assessment.conflict,
                }
            };
            store.add_action(PlannedAction {
                action,
                repo: owner.to_string(),
                text: format!("ruleset \"{name}\" (id {id}): {}", assessment.why),
                undo: None,
                why: None,
            });
        }
    }

    Ok(RulesetOutcome {
        can_continue: true,
        rulesets: details,
        blocked_by,
    })
}

struct OtherAssessment {
    conflict: bool,
    why: String,
    body: Value,
}

fn assess_other_ruleset(
    other: &Value,
    default_ref: &str,
    add_pr: bool,
    pr_rule: &Value,
) -> OtherAssessment {
    let name = other.get("name").and_then(Value::as_str).unwrap_or("");
    let on = other.get("target").and_then(Value::as_str) == Some("branch")
        && other.get("enforcement").and_then(Value::as_str) == Some("active");
    let inc: Vec<&str> = other
        .pointer("/conditions/ref_name/include")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();

    let all = on
        && inc.iter().any(|p| {
            matches!(
                *p,
                "~ALL" | "refs/heads/*" | "refs/heads/**" | "refs/heads/**/*"
            )
        });
    let default = all
        || (on
            && inc
                .iter()
                .any(|p| *p == "~DEFAULT_BRANCH" || *p == default_ref));

    let rules = other
        .get("rules")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let stops = all
        && rules
            .iter()
            .any(|r| r.get("type").and_then(Value::as_str) == Some("deletion"));
    let conflict = default
        && rules.iter().any(|r| {
            let ty = r.get("type").and_then(Value::as_str);
            ty == Some("required_linear_history")
                || (ty == Some("pull_request")
                    && r.pointer("/parameters/allowed_merge_methods")
                        .and_then(Value::as_array)
                        .is_some_and(|m| m != &vec![json!("merge")]))
        });

    let pr = add_pr && name == PR_RULESET;
    let want_approvals = pr_rule
        .pointer("/parameters/required_approving_review_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let want_last_push = pr_rule
        .pointer("/parameters/require_last_push_approval")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let want_codeowner = pr_rule
        .pointer("/parameters/require_code_owner_review")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let stale = (default || pr)
        && rules.iter().any(|r| {
            r.get("type").and_then(Value::as_str) == Some("pull_request")
                && (r
                    .pointer("/parameters/dismiss_stale_reviews_on_push")
                    .and_then(Value::as_bool)
                    != Some(true)
                    || (want_last_push
                        && r.pointer("/parameters/require_last_push_approval")
                            .and_then(Value::as_bool)
                            != Some(true))
                    || r.pointer("/parameters/required_approving_review_count")
                        .and_then(Value::as_u64)
                        .unwrap_or(0)
                        < want_approvals)
        });
    let threads = (default || pr)
        && rules.iter().any(|r| {
            r.get("type").and_then(Value::as_str) == Some("pull_request")
                && r.pointer("/parameters/required_review_thread_resolution")
                    .and_then(Value::as_bool)
                    != Some(true)
        });
    let codeowner = (default || pr)
        && want_codeowner
        && rules.iter().any(|r| {
            r.get("type").and_then(Value::as_str) == Some("pull_request")
                && r.pointer("/parameters/require_code_owner_review")
                    .and_then(Value::as_bool)
                    != Some(true)
        });

    let mut reasons = Vec::new();
    if stops {
        let only_del = !rules.is_empty()
            && rules
                .iter()
                .all(|r| r.get("type").and_then(Value::as_str) == Some("deletion"));
        let fix = if only_del {
            "narrow it to the default branch only"
        } else {
            "remove its deletion rule"
        };
        reasons.push(format!(
            "it stops delete on merge (it blocks deletion of all branches): {fix}"
        ));
    }
    if conflict {
        reasons.push("it stops merge commits: remove linear history, permit merge only".to_string());
    }
    if stale {
        let extra = if want_last_push {
            " and last push approval"
        } else {
            ""
        };
        reasons.push(format!(
            "a new push keeps old approvals: set dismiss stale approvals{extra}"
        ));
    }
    if threads {
        reasons.push("a merge ignores open review threads: require thread resolution".to_string());
    }
    if codeowner {
        reasons.push("code owner review is not required: set require code owner review".to_string());
    }
    if pr {
        reasons.push("set it active with a pull request rule on the default branch".to_string());
    }

    let mut body = json!({
        "name": other.get("name").cloned().unwrap_or(Value::Null),
        "target": other.get("target").cloned().unwrap_or(Value::Null),
        "enforcement": other.get("enforcement").cloned().unwrap_or(Value::Null),
        "bypass_actors": other.get("bypass_actors").cloned().unwrap_or_else(|| json!([])),
        "conditions": other.get("conditions").cloned().unwrap_or_else(|| json!({})),
    });

    let mut rules = rules;

    if stops {
        rules.retain(|r| r.get("type").and_then(Value::as_str) != Some("deletion"));
        if rules.is_empty() {
            rules.push(json!({ "type": "deletion" }));
            set_ref_name_include(&mut body, vec![json!("~DEFAULT_BRANCH")]);
        }
    }

    if conflict {
        rules.retain(|r| r.get("type").and_then(Value::as_str) != Some("required_linear_history"));
        update_pr_rule_params(&mut rules, |params| {
            params.insert("allowed_merge_methods".to_string(), json!(["merge"]));
        });
    }

    if stale || threads || codeowner {
        update_pr_rule_params(&mut rules, |params| {
            if stale {
                params.insert("dismiss_stale_reviews_on_push".to_string(), json!(true));
                let cur_lp = params
                    .get("require_last_push_approval")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                params.insert(
                    "require_last_push_approval".to_string(),
                    json!(cur_lp || want_last_push),
                );
                let cur_cnt = params
                    .get("required_approving_review_count")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                params.insert(
                    "required_approving_review_count".to_string(),
                    json!(cur_cnt.max(want_approvals)),
                );
            }
            if threads {
                params.insert(
                    "required_review_thread_resolution".to_string(),
                    json!(true),
                );
            }
            if codeowner {
                params.insert("require_code_owner_review".to_string(), json!(true));
            }
        });
    }

    if pr {
        body["enforcement"] = json!("active");
        if !rules
            .iter()
            .any(|r| r.get("type").and_then(Value::as_str) == Some("pull_request"))
        {
            rules.push(pr_rule.clone());
        }
        let inc_arr = ensure_ref_name_include(&mut body);
        if !inc_arr
            .iter()
            .any(|v| v.as_str() == Some("~DEFAULT_BRANCH") || v.as_str() == Some("~ALL"))
        {
            inc_arr.push(json!("~DEFAULT_BRANCH"));
        }
    }

    body["rules"] = Value::Array(rules);

    OtherAssessment {
        conflict,
        why: reasons.join("; "),
        body,
    }
}

fn update_pr_rule_params(
    rules: &mut [Value],
    mut update: impl FnMut(&mut serde_json::Map<String, Value>),
) {
    for rule in rules {
        if rule.get("type").and_then(Value::as_str) != Some("pull_request") {
            continue;
        }
        if !rule.get("parameters").is_some_and(Value::is_object) {
            if let Some(obj) = rule.as_object_mut() {
                obj.insert("parameters".to_string(), json!({}));
            }
        }
        if let Some(params) = rule.get_mut("parameters").and_then(Value::as_object_mut) {
            update(params);
        }
    }
}

fn ensure_object_field<'a>(
    obj: &'a mut serde_json::Map<String, Value>,
    key: &str,
) -> &'a mut serde_json::Map<String, Value> {
    if !obj.get(key).is_some_and(Value::is_object) {
        obj.insert(key.to_string(), json!({}));
    }
    // Safe: we just ensured `key` is a Value::Object.
    obj.get_mut(key)
        .and_then(Value::as_object_mut)
        .unwrap_or_else(|| unreachable!("object field was just inserted"))
}

fn ensure_ref_name_include(body: &mut Value) -> &mut Vec<Value> {
    if !body.is_object() {
        *body = json!({});
    }
    let root = body
        .as_object_mut()
        .unwrap_or_else(|| unreachable!("body was just ensured to be an object"));
    let conditions = ensure_object_field(root, "conditions");
    let ref_name = ensure_object_field(conditions, "ref_name");
    if !ref_name.get("include").is_some_and(Value::is_array) {
        ref_name.insert("include".to_string(), json!([]));
    }
    ref_name
        .get_mut("include")
        .and_then(Value::as_array_mut)
        .unwrap_or_else(|| unreachable!("include was just ensured to be an array"))
}

fn set_ref_name_include(body: &mut Value, values: Vec<Value>) {
    let inc = ensure_ref_name_include(body);
    *inc = values;
}
