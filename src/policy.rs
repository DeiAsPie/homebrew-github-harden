use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Repository merge settings enforced by `github-harden`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeSettings {
    pub allow_merge_commit: bool,
    pub allow_squash_merge: bool,
    pub allow_rebase_merge: bool,
    pub delete_branch_on_merge: bool,
    pub allow_update_branch: bool,
    pub allow_auto_merge: bool,
}

impl Default for MergeSettings {
    fn default() -> Self {
        Self {
            allow_merge_commit: true,
            allow_squash_merge: true,
            allow_rebase_merge: true,
            delete_branch_on_merge: true,
            allow_update_branch: true,
            allow_auto_merge: false,
        }
    }
}

impl MergeSettings {
    pub fn to_json_value(&self) -> Value {
        serde_json::to_value(self).expect("MergeSettings serializes to JSON")
    }

    /// Compare `self` against a GitHub repository JSON object and return a
    /// semicolon-separated diff string if any policy-managed field differs.
    pub fn diff_against(&self, current: &Value) -> Option<String> {
        let want = self.to_json_value();
        let want_obj = want.as_object()?;
        let mut diffs = Vec::new();
        for (key, expected) in want_obj {
            let actual = current.get(key);
            if actual != Some(expected) {
                let actual_str = actual
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "null".to_string());
                diffs.push(format!("{key} {actual_str} -> {expected}"));
            }
        }
        if diffs.is_empty() {
            None
        } else {
            Some(diffs.join("; "))
        }
    }
}

/// Default GitHub Actions workflow token permissions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkflowPermissions {
    pub default_workflow_permissions: String,
    pub can_approve_pull_request_reviews: bool,
}

impl Default for WorkflowPermissions {
    fn default() -> Self {
        Self {
            default_workflow_permissions: "read".to_string(),
            can_approve_pull_request_reviews: false,
        }
    }
}

/// Secret scanning and push protection payload.
pub fn push_protection_body() -> Value {
    json!({
        "security_and_analysis": {
            "secret_scanning": { "status": "enabled" },
            "secret_scanning_push_protection": { "status": "enabled" }
        }
    })
}

/// Global git config keys managed by `github-harden` (never includes `rerere.enabled`).
pub fn managed_git_config_keys() -> &'static [&'static str] {
    &[
        "init.defaultBranch",
        "pull.ff",
        "fetch.prune",
        "commit.gpgsign",
    ]
}

/// Determine `strict_required_status_checks_policy` for a repository's default branch.
///
/// Defaults to `true`, and returns `false` only when an active branch ruleset
/// covering the default branch includes a `merge_queue` rule.
pub fn strict_required_status_checks_policy(rulesets: &[Value], default_branch: &str) -> bool {
    let default_ref = format!("refs/heads/{default_branch}");
    let has_active_merge_queue = rulesets.iter().any(|ruleset| {
        let is_branch_target = ruleset.get("target").and_then(Value::as_str) == Some("branch");
        let is_active = ruleset.get("enforcement").and_then(Value::as_str) == Some("active");
        if !is_branch_target || !is_active {
            return false;
        }

        let covers_default = ruleset
            .pointer("/conditions/ref_name/include")
            .and_then(Value::as_array)
            .is_some_and(|includes| {
                includes.iter().filter_map(Value::as_str).any(|pattern| {
                    pattern == "~ALL" || pattern == "~DEFAULT_BRANCH" || pattern == default_ref
                })
            });
        if !covers_default {
            return false;
        }

        ruleset
            .get("rules")
            .and_then(Value::as_array)
            .is_some_and(|rules| {
                rules
                    .iter()
                    .any(|rule| rule.get("type").and_then(Value::as_str) == Some("merge_queue"))
            })
    });

    !has_active_merge_queue
}
