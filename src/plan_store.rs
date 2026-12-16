use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::fetcher::{api_error_message, fetch_raw_repo_file, RawFileResult};
use crate::transport::{ApiRequest, Method, Transport, TransportError};

pub const GUARD_PATH: &str = ".github/workflows/privacy-guard.yml";
pub const GUARD_BRANCH: &str = "github-harden/privacy-guard";
pub const GUARD_WORKFLOW: &str = r#"# Written by github-harden. Do not edit: github-harden compares this text.
# pull_request_target takes this workflow from the base branch, so a pull request cannot change its own check.
# No checkout and no action: the jobs only read the pull request through the API. Nothing from it runs.
name: privacy-guard

on:
  pull_request_target:
    types: [opened, synchronize, reopened, edited]

permissions:
  contents: read
  pull-requests: read

jobs:
  guard-noreply-email:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    env:
      GH_TOKEN: ${{ github.token }}
      REPO: ${{ github.repository }}
      PR: ${{ github.event.pull_request.number }}
      HEAD_SHA: ${{ github.event.pull_request.head.sha }}
    steps:
      - name: Each commit uses noreply emails
        shell: bash
        run: |
          set -euo pipefail
          pull=$(gh api "repos/$REPO/pulls/$PR" --jq '"\(.commits) \(.head.sha)"')
          read -r total head <<<"$pull"
          if [[ "$head" != "$HEAD_SHA" ]]; then
            echo "::error::the head of the pull request moved: the run of the new head checks it"
            exit 1
          fi
          # The log of a public repository is public: print short commit IDs only, never an address.
          rows=$(gh api --paginate "repos/$REPO/pulls/$PR/commits?per_page=100" --jq '
            def ok: (. // "" | ascii_downcase) | endswith("@users.noreply.github.com") or . == "noreply@github.com";
            def trailers_ok: [(.commit.message // "") | ascii_downcase | split("\n")[] | select(test("^[ \\t]*[a-z0-9-]+-by:"))
              | scan("[^ \\t\\r<>(),;:\"]+@[^ \\t\\r<>(),;:\"]+") | sub("\\.+$"; "") | select(test("^[^@]+@[^@]+\\.[^@]+$"))]
              | all(test("@users\\.noreply\\.github\\.com$|^(noreply|no-reply)@|^support@github\\.com$"));
            .[] | "\(.sha[0:12]) \((.commit.author.email | ok) and (.commit.committer.email | ok) and trailers_ok)"')
          count=$(grep -c . <<<"$rows" || true)
          if [[ "$count" != "$total" ]]; then
            echo "::error::read $count of $total commits (the API stops at 250): split the pull request"
            exit 1
          fi
          bad=$(awk '$2 != "true" {print $1}' <<<"$rows")
          if [[ -n "$bad" ]]; then
            echo "::error::an author, committer or -by: trailer email is not a noreply address, in these commits:"
            echo "$bad"
            echo "Set your email to the noreply address on https://github.com/settings/emails, or remove the address from"
            echo "the trailer line, then make the commits again."
            exit 1
          fi
          echo "$total commit(s) use noreply addresses"

  guard-no-write-all:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    env:
      GH_TOKEN: ${{ github.token }}
      REPO: ${{ github.repository }}
      PR: ${{ github.event.pull_request.number }}
      HEAD_SHA: ${{ github.event.pull_request.head.sha }}
    steps:
      - name: The guard stays, and no workflow asks for all write permissions
        shell: bash
        run: |
          set -euo pipefail
          # Without this file no check runs: a pull request must not change, delete or rename it.
          guard=.github/workflows/privacy-guard.yml
          pull=$(gh api "repos/$REPO/pulls/$PR" --jq '"\(.changed_files) \(.head.sha)"')
          read -r total head <<<"$pull"
          if [[ "$head" != "$HEAD_SHA" ]]; then
            echo "::error::the head of the pull request moved: the run of the new head checks it"
            exit 1
          fi
          rows=$(gh api --paginate "repos/$REPO/pulls/$PR/files?per_page=100" --jq '
            .[] | .status != "added" and ([.filename, .previous_filename] | any(. == ".github/workflows/privacy-guard.yml"))')
          count=$(grep -c . <<<"$rows" || true)
          if [[ "$count" != "$total" ]]; then
            echo "::error::read $count of $total changed files (the API stops at 3000): split the pull request"
            exit 1
          fi
          if grep -qx true <<<"$rows"; then
            echo "::error::this pull request changes, deletes or renames $guard"
            echo "To do that on purpose, first remove the two guard checks from the required checks."
            exit 1
          fi
          dir=.github/workflows
          if ! list=$(gh api "repos/$REPO/contents/$dir?ref=$HEAD_SHA" 2>/dev/null); then
            if [[ "$(jq -r '"\(.status) \(.message)"' <<<"$list")" == "404 Not Found" ]]; then
              echo "no workflow folder"
              exit 0
            fi
            echo "::error::cannot read $dir"
            exit 1
          fi
          files=$(jq -r '.[] | select(.type != "dir" and (.name | test("\\.ya?ml$"; "i"))) | "\(.type) \(.name | @uri)"' <<<"$list")
          failed=0
          if ! command -v python3 >/dev/null 2>&1 || ! python3 -I -c 'import yaml' >/dev/null 2>&1; then
            echo "::error::python3 with PyYAML is required to check workflow permissions"
            exit 1
          fi
          # NOTE: one API call for each workflow file: a repository with hundreds of workflows can reach the rate limit
          # of the token or the job timeout. Upgrade: one GraphQL query for the folder at the head commit.
          while read -r type name; do
            [[ -n "$name" ]] || continue
            if [[ "$type" != file ]]; then
              echo "::error::$dir/$name is not a regular file"
              failed=1
              continue
            fi
            text=$(gh api -H "Accept: application/vnd.github.raw" "repos/$REPO/contents/$dir/$name?ref=$HEAD_SHA")
            rc=0
            python3 -I -c '
          import sys, yaml
          try:
              doc = yaml.safe_load(sys.stdin)
          except yaml.YAMLError:
              sys.exit(2)
          if not isinstance(doc, dict):
              sys.exit(0)
          perms = [doc.get("permissions")]
          jobs = doc.get("jobs")
          if isinstance(jobs, dict):
              for j in jobs.values():
                  if isinstance(j, dict):
                      perms.append(j.get("permissions"))
          if any(p == "write-all" for p in perms):
              sys.exit(1)
          ' <<<"$text" || rc=$?
            if ((rc == 1)); then
              echo "::error::$dir/$name asks for all write permissions: give each job only the permissions that it needs"
              failed=1
            elif ((rc != 0)); then
              echo "::error::$dir/$name is not valid YAML"
              failed=1
            fi
          done <<<"$files"
          exit "$failed"
"#;

const CREATE_COMMIT_MUTATION: &str = "mutation($input: CreateCommitOnBranchInput!) { createCommitOnBranch(input: $input) { commit { oid } } }";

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

/// Typed domain action for a planned change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanAction {
    MergeSettings(MergeSettings),
    DisableActions {
        runs_count: usize,
    },
    LegacyRuleset {
        path: String,
        body: Value,
        unblocks: bool,
    },
    ProtectDefaultBranch {
        method: Method,
        path: String,
        body: Value,
        unblocks: bool,
    },
    RequireStatusChecks {
        method: Method,
        path: String,
        body: Value,
    },
    UpdateProductionEnvironment {
        method: Method,
        path: String,
        body: Value,
    },
    PrivacyGuard {
        base_branch: String,
        workflow_path: String,
        branch_name: String,
        workflow_content: String,
    },
    RemoveGuardChecks {
        ruleset_id: u64,
        body: Value,
    },
    LowRiskHttp {
        method: Method,
        path: String,
        body: Option<Value>,
        priority: u32,
    },
    OwnHttp {
        method: Method,
        path: String,
        body: Option<Value>,
        priority: u32,
    },
}

impl PlanAction {
    pub fn is_own(&self) -> bool {
        match self {
            Self::MergeSettings(_) | Self::LowRiskHttp { .. } => false,
            Self::DisableActions { runs_count } => *runs_count > 0,
            Self::LegacyRuleset { .. }
            | Self::ProtectDefaultBranch { .. }
            | Self::RequireStatusChecks { .. }
            | Self::UpdateProductionEnvironment { .. }
            | Self::PrivacyGuard { .. }
            | Self::RemoveGuardChecks { .. }
            | Self::OwnHttp { .. } => true,
        }
    }

    pub fn priority(&self) -> u32 {
        match self {
            Self::DisableActions { .. } => 0,
            Self::LegacyRuleset { .. } => 1,
            Self::ProtectDefaultBranch { .. } => 2,
            Self::RequireStatusChecks { .. } => 3,
            Self::UpdateProductionEnvironment { .. } => 7,
            Self::MergeSettings(_) => 10,
            Self::PrivacyGuard { .. } => 11,
            Self::RemoveGuardChecks { .. } => 12,
            Self::LowRiskHttp { priority, .. } | Self::OwnHttp { priority, .. } => *priority,
        }
    }

    pub fn unblocks(&self) -> bool {
        match self {
            Self::LegacyRuleset { unblocks, .. }
            | Self::ProtectDefaultBranch { unblocks, .. } => *unblocks,
            _ => false,
        }
    }

    pub fn is_merge_settings(&self) -> bool {
        matches!(self, Self::MergeSettings(_))
    }

    pub fn confirmation_prompt(&self, repo: &str, repo_count: usize) -> String {
        let is_org = match self {
            Self::LegacyRuleset { path, .. }
            | Self::ProtectDefaultBranch { path, .. }
            | Self::LowRiskHttp { path, .. }
            | Self::OwnHttp { path, .. } => path.starts_with("orgs/"),
            _ => false,
        };
        let name = if repo_count > 1 && !is_org {
            format!("these {repo_count} repositories")
        } else {
            repo.to_string()
        };

        match self {
            Self::DisableActions { .. } => {
                if repo_count > 1 {
                    format!("{name} run pull request checks. Turn their Actions off?")
                } else {
                    format!("{name} runs pull request checks. Turn its Actions off?")
                }
            }
            Self::LegacyRuleset { .. } => {
                if repo_count > 1 && !is_org {
                    format!("Change this older ruleset on {name}?")
                } else {
                    "Change this older ruleset?".to_string()
                }
            }
            Self::ProtectDefaultBranch { .. } => {
                format!("This stops direct pushes to the default branch of {name}. Write it?")
            }
            Self::RequireStatusChecks { .. } => format!("Require these checks on {name}?"),
            Self::UpdateProductionEnvironment { .. } => {
                format!("Change the production environment of {name}?")
            }
            Self::PrivacyGuard { .. } => {
                format!("Add the privacy guard workflow to {name} with a pull request?")
            }
            Self::RemoveGuardChecks { .. } => {
                format!("Remove the guard checks from the required checks of {name}?")
            }
            Self::MergeSettings(_)
            | Self::LowRiskHttp { .. }
            | Self::OwnHttp { .. } => {
                format!("Apply change for {name}?")
            }
        }
    }

    fn to_legacy_record(
        &self,
        repo: String,
        text: String,
        undo: Option<String>,
        why: Option<String>,
    ) -> PlanRecord {
        let (method, path, body) = match self {
            Self::MergeSettings(settings) => (
                PlanMethod::Http(Method::Patch),
                format!("repos/{repo}"),
                Some(settings.to_json_value()),
            ),
            Self::DisableActions { .. } => (
                PlanMethod::Http(Method::Put),
                format!("repos/{repo}/actions/permissions"),
                Some(json!({ "enabled": false })),
            ),
            Self::LegacyRuleset { path, body, .. } => (
                PlanMethod::Http(Method::Put),
                path.clone(),
                Some(body.clone()),
            ),
            Self::ProtectDefaultBranch {
                method, path, body, ..
            }
            | Self::RequireStatusChecks { method, path, body }
            | Self::UpdateProductionEnvironment { method, path, body } => (
                PlanMethod::Http(*method),
                path.clone(),
                Some(body.clone()),
            ),
            Self::PrivacyGuard {
                base_branch,
                workflow_path,
                ..
            } => (
                PlanMethod::Guard,
                format!("repos/{repo}/contents/{workflow_path}"),
                Some(Value::String(base_branch.clone())),
            ),
            Self::RemoveGuardChecks { ruleset_id, body } => (
                PlanMethod::Http(Method::Put),
                format!("repos/{repo}/rulesets/{ruleset_id}"),
                Some(body.clone()),
            ),
            Self::LowRiskHttp {
                method, path, body, ..
            }
            | Self::OwnHttp {
                method, path, body, ..
            } => (PlanMethod::Http(*method), path.clone(), body.clone()),
        };

        let own = match self {
            Self::MergeSettings(_) | Self::LowRiskHttp { .. } => 0,
            Self::DisableActions { runs_count } => u8::from(*runs_count > 0),
            Self::LegacyRuleset { .. } => 1,
            Self::ProtectDefaultBranch { .. } => 2,
            Self::RequireStatusChecks { .. } => 3,
            Self::UpdateProductionEnvironment { .. } => 7,
            Self::PrivacyGuard { .. } => 11,
            Self::RemoveGuardChecks { .. } => 12,
            Self::OwnHttp { priority, .. } => u8::try_from(*priority).unwrap_or(1),
        };

        PlanRecord {
            priority: self.priority(),
            own,
            method,
            path,
            body,
            text,
            repo,
            undo,
            why,
            unblocks: self.unblocks(),
        }
    }
}

/// A typed planned action with repository and display metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedAction {
    pub action: PlanAction,
    pub repo: String,
    pub text: String,
    pub undo: Option<String>,
    pub why: Option<String>,
}

/// Write operation kind for a planned change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PlanMethod {
    Http(Method),
    Guard,
}

impl From<Method> for PlanMethod {
    fn from(method: Method) -> Self {
        Self::Http(method)
    }
}

/// Confirmation prompt mode when applying a plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplyMode {
    Grouped,
    PerItem,
}

/// A single planned API change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanRecord {
    pub priority: u32,
    pub own: u8,
    pub method: PlanMethod,
    pub path: String,
    pub body: Option<Value>,
    pub text: String,
    pub repo: String,
    pub undo: Option<String>,
    pub why: Option<String>,
    pub unblocks: bool,
}

impl PlanRecord {
    fn is_merge_settings(&self) -> bool {
        self.method == PlanMethod::Http(Method::Patch)
            && self.path == format!("repos/{}", self.repo)
            && self.body.as_ref() == Some(&MergeSettings::default().to_json_value())
    }
}

/// A confirmation group (`low` or `own`) for grouped audit display and prompting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanGroup {
    pub is_own: bool,
    pub key: String,
    pub repos: Vec<String>,
    pub indices: Vec<usize>,
}

/// Outcome of applying a `PlanStore`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApplyReport {
    pub applied_count: usize,
    pub failed_count: usize,
    pub held_repos: BTreeSet<String>,
    pub undo_commands: Vec<String>,
    pub skipped: Vec<String>,
}

/// Typed store for planned repository/organization changes, reports, and skipped items.
#[derive(Debug, Clone, Default)]
pub struct PlanStore {
    records: Vec<PlanRecord>,
    actions: Vec<Option<PlanAction>>,
    reports: Vec<String>,
}

impl PlanStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&mut self, record: PlanRecord) {
        self.records.push(record);
        self.actions.push(None);
    }

    pub fn add_action(&mut self, planned: PlannedAction) {
        let record = planned.action.to_legacy_record(
            planned.repo,
            planned.text,
            planned.undo,
            planned.why,
        );
        self.records.push(record);
        self.actions.push(Some(planned.action));
    }

    pub fn add_report(&mut self, repo: &str, message: &str) {
        self.reports.push(format!("{repo}: {message}"));
    }

    pub fn merge(&mut self, other: PlanStore) {
        self.records.extend(other.records);
        self.actions.extend(other.actions);
        self.reports.extend(other.reports);
    }

    /// Record a repository merge-settings `PATCH`, or a report if a blocker prevents it.
    pub fn plan_merge(&mut self, repo: &str, diff: Option<&str>, blocker: Option<&str>) {
        let Some(diff) = diff.filter(|d| !d.is_empty()) else {
            return;
        };
        if let Some(blocker) = blocker.filter(|b| !b.is_empty()) {
            self.add_report(
                repo,
                &format!("merge settings are not changed, because of {blocker}"),
            );
            return;
        }
        self.add_action(PlannedAction {
            action: PlanAction::MergeSettings(MergeSettings::default()),
            repo: repo.to_string(),
            text: format!("merge settings (one PATCH): {diff}"),
            undo: None,
            why: Some(
                "Merge commits keep the true history, and delete on merge removes stale branches."
                    .to_string(),
            ),
        });
    }

    pub fn records(&self) -> &[PlanRecord] {
        &self.records
    }

    pub fn reports(&self) -> &[String] {
        &self.reports
    }

    pub fn set_reports(&mut self, reports: Vec<String>) {
        self.reports = reports;
    }

    fn entry_is_own(&self, idx: usize) -> bool {
        self.actions
            .get(idx)
            .and_then(|a| a.as_ref())
            .map_or_else(|| self.records[idx].own > 0, PlanAction::is_own)
    }

    fn entry_priority(&self, idx: usize) -> u32 {
        self.actions
            .get(idx)
            .and_then(|a| a.as_ref())
            .map_or_else(|| self.records[idx].priority, PlanAction::priority)
    }

    fn entry_unblocks(&self, idx: usize) -> bool {
        self.actions
            .get(idx)
            .and_then(|a| a.as_ref())
            .map_or_else(|| self.records[idx].unblocks, PlanAction::unblocks)
    }

    fn entry_is_merge_settings(&self, idx: usize) -> bool {
        self.actions
            .get(idx)
            .and_then(|a| a.as_ref())
            .map_or_else(
                || self.records[idx].is_merge_settings(),
                PlanAction::is_merge_settings,
            )
    }

    fn entry_confirmation_prompt(&self, idx: usize, repo_count: usize) -> String {
        let rec = &self.records[idx];
        match self.actions.get(idx).and_then(|a| a.as_ref()) {
            Some(action) => action.confirmation_prompt(&rec.repo, repo_count),
            None => own_question(rec, repo_count),
        }
    }

    /// Returns `(low_count, own_count)`.
    pub fn counts(&self) -> (usize, usize) {
        let mut low = 0;
        let mut own = 0;
        for idx in 0..self.records.len() {
            if self.entry_is_own(idx) {
                own += 1;
            } else {
                low += 1;
            }
        }
        (low, own)
    }

    /// Group records into `low` (`own == 0`) and `own` (`own > 0`) groups by normalized key.
    pub fn groups(&self) -> Vec<PlanGroup> {
        let mut seen: BTreeMap<(bool, String), usize> = BTreeMap::new();
        let mut groups: Vec<PlanGroup> = Vec::new();

        for (idx, rec) in self.records.iter().enumerate() {
            let is_own = self.entry_is_own(idx);
            let key = normalize_group_key(&rec.text);
            if let Some(&group_idx) = seen.get(&(is_own, key.clone())) {
                let group = &mut groups[group_idx];
                if !group.repos.contains(&rec.repo) {
                    group.repos.push(rec.repo.clone());
                }
                group.indices.push(idx);
            } else {
                let group_idx = groups.len();
                seen.insert((is_own, key.clone()), group_idx);
                groups.push(PlanGroup {
                    is_own,
                    key,
                    repos: vec![rec.repo.clone()],
                    indices: vec![idx],
                });
            }
        }

        groups
    }

    /// Append deduplicated `"<repo>: <text>"` entries for all planned records to `skipped`.
    pub fn collect_skipped(&self, skipped: &mut Vec<String>) {
        for rec in &self.records {
            push_skipped_record(rec, skipped);
        }
    }

    /// Confirm and apply all planned changes, enforcing unblocker-before-merge ordering
    /// and holding merge settings for any repository whose unblocker was declined or failed.
    pub async fn apply(
        &self,
        transport: &dyn Transport,
        mode: ApplyMode,
    ) -> Result<ApplyReport, TransportError> {
        let mut report = ApplyReport::default();
        let mut guard_email_confirmed: Option<bool> = None;
        let (low_count, _) = self.counts();

        match mode {
            ApplyMode::Grouped => {
                let do_low = if low_count > 0 {
                    transport
                        .confirm(&format!("Write the {low_count} low-risk change(s)?"))
                        .await?
                } else {
                    false
                };

                let mut accepted = vec![false; self.records.len()];
                for group in self.groups() {
                    if !group.is_own {
                        continue;
                    }
                    let prompt = self.entry_confirmation_prompt(group.indices[0], group.repos.len());
                    if transport.confirm(&prompt).await? {
                        for idx in group.indices {
                            accepted[idx] = true;
                        }
                    }
                }

                let own_order = self.sorted_indices(true);
                for idx in own_order {
                    let rec = &self.records[idx];
                    if accepted[idx] {
                        if self.execute_entry(transport, idx, &mut report, &mut guard_email_confirmed).await? {
                            continue;
                        }
                    } else {
                        push_skipped_record(rec, &mut report.skipped);
                    }
                    if self.entry_unblocks(idx) {
                        report.held_repos.insert(rec.repo.clone());
                    }
                }

                if do_low {
                    self.apply_low_records(transport, &mut report, &mut guard_email_confirmed).await?;
                } else {
                    for idx in self.sorted_indices(false) {
                        push_skipped_record(&self.records[idx], &mut report.skipped);
                    }
                }
            }
            ApplyMode::PerItem => {
                let own_order = self.sorted_indices(true);
                for idx in own_order {
                    let rec = &self.records[idx];
                    let prompt = self.entry_confirmation_prompt(idx, 1);
                    let confirmed = transport.confirm(&prompt).await?;
                    if confirmed {
                        if self.execute_entry(transport, idx, &mut report, &mut guard_email_confirmed).await? {
                            continue;
                        }
                    } else {
                        push_skipped_record(rec, &mut report.skipped);
                    }
                    if self.entry_unblocks(idx) {
                        report.held_repos.insert(rec.repo.clone());
                    }
                }

                if low_count > 0 {
                    if transport
                        .confirm(&format!(
                            "Write the {low_count} change(s) that need no own confirm?"
                        ))
                        .await?
                    {
                        self.apply_low_records(transport, &mut report, &mut guard_email_confirmed).await?;
                    } else {
                        for idx in self.sorted_indices(false) {
                            push_skipped_record(&self.records[idx], &mut report.skipped);
                        }
                    }
                }
            }
        }

        Ok(report)
    }

    fn sorted_indices(&self, own_tier: bool) -> Vec<usize> {
        let mut indices: Vec<usize> = (0..self.records.len())
            .filter(|&idx| self.entry_is_own(idx) == own_tier)
            .collect();
        indices.sort_by_key(|&idx| {
            (!self.entry_unblocks(idx), self.entry_priority(idx), idx)
        });
        indices
    }

    async fn apply_low_records(
        &self,
        transport: &dyn Transport,
        report: &mut ApplyReport,
        guard_email_confirmed: &mut Option<bool>,
    ) -> Result<(), TransportError> {
        for idx in self.sorted_indices(false) {
            let rec = &self.records[idx];
            if self.entry_is_merge_settings(idx) && report.held_repos.contains(&rec.repo) {
                push_unique(
                    &mut report.skipped,
                    format!(
                        "not written: {}: merge settings, because an older ruleset still stops merge commits",
                        rec.repo
                    ),
                );
                continue;
            }
            let ok = self.execute_entry(transport, idx, report, guard_email_confirmed).await?;
            if !ok && self.entry_unblocks(idx) {
                report.held_repos.insert(rec.repo.clone());
            }
        }
        Ok(())
    }

    async fn execute_entry(
        &self,
        transport: &dyn Transport,
        idx: usize,
        report: &mut ApplyReport,
        guard_email_confirmed: &mut Option<bool>,
    ) -> Result<bool, TransportError> {
        let rec = &self.records[idx];
        if let Some(Some(PlanAction::PrivacyGuard {
            base_branch,
            workflow_path,
            branch_name,
            workflow_content,
        })) = self.actions.get(idx)
        {
            return send_guard_with_email_confirm(
                transport,
                &rec.repo,
                &rec.text,
                base_branch,
                workflow_path,
                branch_name,
                workflow_content,
                report,
                guard_email_confirmed,
            )
            .await;
        }

        let method = match rec.method {
            PlanMethod::Http(m) => m,
            PlanMethod::Guard => {
                let base_branch = rec
                    .body
                    .as_ref()
                    .and_then(Value::as_str)
                    .unwrap_or("main");
                return send_guard_with_email_confirm(
                    transport,
                    &rec.repo,
                    &rec.text,
                    base_branch,
                    GUARD_PATH,
                    GUARD_BRANCH,
                    GUARD_WORKFLOW,
                    report,
                    guard_email_confirmed,
                )
                .await;
            }
        };

        let mut req = ApiRequest::new(method, &rec.path);
        if let Some(ref body) = rec.body {
            req = req.with_body(body.clone());
        }

        match transport.request(req).await {
            Ok(resp) if resp.is_success() => {
                report.applied_count += 1;
                if let Some(ref undo) = rec.undo {
                    if !undo.is_empty() {
                        report.undo_commands.push(undo.clone());
                    }
                }
                Ok(true)
            }
            Ok(_) | Err(_) => {
                report.failed_count += 1;
                push_unique(
                    &mut report.skipped,
                    format!("{}: write failed: {}", rec.repo, rec.text),
                );
                Ok(false)
            }
        }
    }
}

pub(crate) fn push_unique(list: &mut Vec<String>, item: String) {
    if !list.contains(&item) {
        list.push(item);
    }
}

fn push_skipped_record(rec: &PlanRecord, skipped: &mut Vec<String>) {
    let prefix = format!("{}: {}", rec.repo, rec.text);
    let with_paren = format!("{prefix} (");
    let already_present = skipped
        .iter()
        .any(|entry| entry == &prefix || entry.starts_with(&with_paren));
    if !already_present {
        skipped.push(prefix);
    }
}

fn normalize_group_key(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest.find(" (id ") {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + 5..];
        if let Some(end) = after.find(')') {
            let digits = &after[..end];
            if !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()) {
                rest = &after[end + 1..];
                continue;
            }
        }
        out.push_str(" (id ");
        rest = after;
    }
    out.push_str(rest);
    out
}

fn own_question(rec: &PlanRecord, repo_count: usize) -> String {
    let name = if repo_count > 1 && !rec.path.starts_with("orgs/") {
        format!("these {repo_count} repositories")
    } else {
        rec.repo.clone()
    };

    match rec.own {
        1 => {
            if rec.path.ends_with("/actions/permissions") {
                if repo_count > 1 {
                    format!("{name} run pull request checks. Turn their Actions off?")
                } else {
                    format!("{name} runs pull request checks. Turn its Actions off?")
                }
            } else if repo_count > 1 {
                format!("Change this older ruleset on {name}?")
            } else {
                "Change this older ruleset?".to_string()
            }
        }
        2 => format!("This stops direct pushes to the default branch of {name}. Write it?"),
        3 => format!("Require these checks on {name}?"),
        7 => format!("Change the production environment of {name}?"),
        11 => format!("Add the privacy guard workflow to {name} with a pull request?"),
        12 => format!("Remove the guard checks from the required checks of {name}?"),
        _ => format!("Apply change for {name}?"),
    }
}

pub(crate) async fn send_guard_legacy(
    transport: &dyn Transport,
    rec: &PlanRecord,
    report: &mut ApplyReport,
) -> Result<bool, TransportError> {
    let mut email_confirmed = None;
    let base_branch = rec
        .body
        .as_ref()
        .and_then(Value::as_str)
        .unwrap_or("main");
    send_guard_with_email_confirm(
        transport,
        &rec.repo,
        &rec.text,
        base_branch,
        GUARD_PATH,
        GUARD_BRANCH,
        GUARD_WORKFLOW,
        report,
        &mut email_confirmed,
    )
    .await
}

fn guard_failed(report: &mut ApplyReport, repo: &str, text: &str, message: &str) {
    report.failed_count += 1;
    let entry = if message.is_empty() {
        format!("{repo}: {text}")
    } else {
        format!("{repo}: {text} ({message})")
    };
    push_unique(&mut report.skipped, entry);
}

fn is_noreply_email(email: &str) -> bool {
    let lower = email.trim().to_ascii_lowercase();
    lower.ends_with("@users.noreply.github.com") || lower == "noreply@github.com"
}

async fn lacks_workflow_scope(transport: &dyn Transport, message: &str) -> Result<bool, TransportError> {
    let lower = message.to_ascii_lowercase();
    if lower.contains("workflow") && lower.contains("scope") {
        return Ok(true);
    }
    let user_resp = transport
        .request(ApiRequest::new(Method::Get, "user"))
        .await;
    let Ok(resp) = user_resp else {
        return Ok(false);
    };
    let Some(scopes) = resp
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("x-oauth-scopes"))
        .map(|(_, v)| v.as_str())
    else {
        return Ok(false);
    };
    let has_workflow = scopes
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .any(|s| s == "workflow");
    Ok(!has_workflow)
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
async fn send_guard_with_email_confirm(
    transport: &dyn Transport,
    full: &str,
    text: &str,
    base: &str,
    workflow_path: &str,
    branch_name: &str,
    workflow_content: &str,
    report: &mut ApplyReport,
    email_confirmed: &mut Option<bool>,
) -> Result<bool, TransportError> {
    let confirmed = match *email_confirmed {
        Some(val) => val,
        None => {
            let val = transport
                .confirm("Is \"Keep my email addresses private\" on for the account that writes? The commit of the privacy guard carries the email of that account (https://github.com/settings/emails).")
                .await?;
            *email_confirmed = Some(val);
            val
        }
    };
    if !confirmed {
        guard_failed(
            report,
            full,
            text,
            "turn on \"Keep my email addresses private\", then run again",
        );
        return Ok(false);
    }

    let head_resp = transport
        .request(ApiRequest::new(
            Method::Get,
            format!("repos/{full}/git/ref/heads/{base}"),
        ))
        .await?;
    if !head_resp.is_success() {
        let msg = api_error_message(head_resp.status, &head_resp.body);
        guard_failed(report, full, text, &msg);
        return Ok(false);
    }
    let head = head_resp
        .json::<Value>()
        .ok()
        .and_then(|v| v.pointer("/object/sha").and_then(Value::as_str).map(ToOwned::to_owned))
        .unwrap_or_default();

    let create_ref_resp = transport
        .request(
            ApiRequest::new(Method::Post, format!("repos/{full}/git/refs")).with_body(json!({
                "ref": format!("refs/heads/{branch_name}"),
                "sha": head
            })),
        )
        .await?;

    let mut tip = head.clone();
    if !create_ref_resp.is_success() {
        let existing_ref_resp = transport
            .request(ApiRequest::new(
                Method::Get,
                format!("repos/{full}/git/ref/heads/{branch_name}"),
            ))
            .await?;
        if !existing_ref_resp.is_success() {
            let msg = api_error_message(create_ref_resp.status, &create_ref_resp.body);
            guard_failed(report, full, text, &msg);
            return Ok(false);
        }
        tip = existing_ref_resp
            .json::<Value>()
            .ok()
            .and_then(|v| v.pointer("/object/sha").and_then(Value::as_str).map(ToOwned::to_owned))
            .unwrap_or_default();
    }

    if tip != head {
        let patch_resp = transport
            .request(
                ApiRequest::new(Method::Patch, format!("repos/{full}/git/refs/heads/{branch_name}"))
                    .with_body(json!({ "sha": head, "force": false })),
            )
            .await?;
        if patch_resp.is_success() {
            tip = head.clone();
        }
    }

    let mut commit_sha = tip.clone();
    if tip == head {
        let encoded = base64_encode(workflow_content.as_bytes());
        let gql_resp = transport
            .graphql(
                CREATE_COMMIT_MUTATION,
                json!({
                    "input": {
                        "branch": {
                            "repositoryNameWithOwner": full,
                            "branchName": branch_name
                        },
                        "expectedHeadOid": head,
                        "message": { "headline": "ci: add the privacy guard workflow" },
                        "fileChanges": {
                            "additions": [{
                                "path": workflow_path,
                                "contents": encoded
                            }]
                        }
                    }
                }),
            )
            .await?;

        let gql_val = gql_resp.json::<Value>().ok();
        let gql_err = gql_val
            .as_ref()
            .and_then(|v| v.get("errors"))
            .and_then(Value::as_array)
            .and_then(|errs| errs.first())
            .and_then(|e| e.get("message"))
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);

        if !gql_resp.is_success() || gql_err.is_some() {
            let msg = gql_err.unwrap_or_else(|| api_error_message(gql_resp.status, &gql_resp.body));
            let reason = if lacks_workflow_scope(transport, &msg).await? {
                format!("{msg}; missing workflow OAuth scope (run `gh auth refresh --scopes workflow`)")
            } else {
                msg
            };
            guard_failed(report, full, text, &reason);
            return Ok(false);
        }

        if let Some(oid) = gql_val
            .as_ref()
            .and_then(|v| v.pointer("/data/createCommitOnBranch/commit/oid"))
            .and_then(Value::as_str)
        {
            commit_sha = oid.to_string();
        }
    } else {
        match fetch_raw_repo_file(transport, full, &format!("{workflow_path}?ref={branch_name}")).await? {
            RawFileResult::Content(content) => {
                if content.trim_end_matches('\n') != workflow_content.trim_end_matches('\n') {
                    guard_failed(
                        report,
                        full,
                        text,
                        &format!(
                            "branch {branch_name} exists with other content: delete it, then run again: https://github.com/{full}/branches"
                        ),
                    );
                    return Ok(false);
                }
            }
            RawFileResult::NotFound => {}
            RawFileResult::Error(err) => {
                guard_failed(
                    report,
                    full,
                    text,
                    &format!("cannot read {workflow_path} on branch {branch_name}: {err}"),
                );
                return Ok(false);
            }
        }
    }

    let commit_ref = if commit_sha.is_empty() {
        branch_name.to_string()
    } else {
        commit_sha
    };
    let commit_resp = transport
        .request(ApiRequest::new(
            Method::Get,
            format!("repos/{full}/commits/{commit_ref}"),
        ))
        .await?;
    if !commit_resp.is_success() {
        guard_failed(
            report,
            full,
            text,
            "cannot read the commit of the privacy guard, so no pull request: run again",
        );
        return Ok(false);
    }

    let commit_val: Value = commit_resp.json()?;
    let author_email = commit_val
        .pointer("/commit/author/email")
        .and_then(Value::as_str)
        .unwrap_or("");
    let committer_email = commit_val
        .pointer("/commit/committer/email")
        .and_then(Value::as_str)
        .unwrap_or("");
    if !is_noreply_email(author_email) || !is_noreply_email(committer_email) {
        guard_failed(
            report,
            full,
            text,
            &format!(
                "the commit on branch {branch_name} shows an email that is not a GitHub noreply address, so no pull request. Turn on \"Keep my email addresses private\", delete the branch, then run again: https://github.com/{full}/branches"
            ),
        );
        return Ok(false);
    }

    let pr_resp = transport
        .request(
            ApiRequest::new(Method::Post, format!("repos/{full}/pulls")).with_body(json!({
                "title": "ci: add the privacy guard workflow",
                "head": branch_name,
                "base": base,
                "body": "github-harden adds this workflow. It stops each pull request that has a commit with an author, committer or -by: trailer email that is not a noreply address, and each workflow that asks for all write permissions. It also fails a pull request that changes, deletes or renames this file.\n\nAfter the merge, run github-harden again: it then makes the two checks required."
            })),
        )
        .await?;
    if !pr_resp.is_success() {
        let msg = api_error_message(pr_resp.status, &pr_resp.body);
        guard_failed(report, full, text, &msg);
        return Ok(false);
    }

    let pr_number = pr_resp
        .json::<Value>()
        .ok()
        .and_then(|v| v.get("number").and_then(Value::as_u64))
        .unwrap_or(0);
    report.applied_count += 1;
    report
        .undo_commands
        .push(format!("gh pr close {pr_number} --repo {full} --delete-branch"));

    Ok(true)
}
