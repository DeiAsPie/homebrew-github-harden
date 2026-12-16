use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::transport::{ApiRequest, Method, Transport, TransportError};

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
    reports: Vec<String>,
}

impl PlanStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&mut self, record: PlanRecord) {
        self.records.push(record);
    }

    pub fn add_report(&mut self, repo: &str, message: &str) {
        self.reports.push(format!("{repo}: {message}"));
    }

    pub fn merge(&mut self, other: PlanStore) {
        self.records.extend(other.records);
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
        self.add(PlanRecord {
            priority: 10,
            own: 0,
            method: PlanMethod::Http(Method::Patch),
            path: format!("repos/{repo}"),
            body: Some(MergeSettings::default().to_json_value()),
            text: format!("merge settings (one PATCH): {diff}"),
            repo: repo.to_string(),
            undo: None,
            why: Some("Merge commits keep the true history, and delete on merge removes stale branches.".to_string()),
            unblocks: false,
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

    /// Returns `(low_count, own_count)`.
    pub fn counts(&self) -> (usize, usize) {
        let mut low = 0;
        let mut own = 0;
        for rec in &self.records {
            if rec.own == 0 {
                low += 1;
            } else {
                own += 1;
            }
        }
        (low, own)
    }

    /// Group records into `low` (`own == 0`) and `own` (`own > 0`) groups by normalized key.
    pub fn groups(&self) -> Vec<PlanGroup> {
        let mut seen: BTreeMap<(bool, String), usize> = BTreeMap::new();
        let mut groups: Vec<PlanGroup> = Vec::new();

        for (idx, rec) in self.records.iter().enumerate() {
            let is_own = rec.own > 0;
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
                    let first = &self.records[group.indices[0]];
                    let prompt = own_question(first, group.repos.len());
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
                        if self.execute_record(transport, rec, &mut report, &mut guard_email_confirmed).await? {
                            continue;
                        }
                    } else {
                        push_skipped_record(rec, &mut report.skipped);
                    }
                    if rec.unblocks {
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
                    let prompt = own_question(rec, 1);
                    let confirmed = transport.confirm(&prompt).await?;
                    if confirmed {
                        if self.execute_record(transport, rec, &mut report, &mut guard_email_confirmed).await? {
                            continue;
                        }
                    } else {
                        push_skipped_record(rec, &mut report.skipped);
                    }
                    if rec.unblocks {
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
        let mut indices: Vec<usize> = self
            .records
            .iter()
            .enumerate()
            .filter(|(_, rec)| (rec.own > 0) == own_tier)
            .map(|(idx, _)| idx)
            .collect();
        indices.sort_by_key(|&idx| {
            let rec = &self.records[idx];
            (!rec.unblocks, rec.priority, idx)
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
            if rec.is_merge_settings() && report.held_repos.contains(&rec.repo) {
                push_unique(
                    &mut report.skipped,
                    format!(
                        "not written: {}: merge settings, because an older ruleset still stops merge commits",
                        rec.repo
                    ),
                );
                continue;
            }
            let ok = self.execute_record(transport, rec, report, guard_email_confirmed).await?;
            if !ok && rec.unblocks {
                report.held_repos.insert(rec.repo.clone());
            }
        }
        Ok(())
    }

    async fn execute_record(
        &self,
        transport: &dyn Transport,
        rec: &PlanRecord,
        report: &mut ApplyReport,
        guard_email_confirmed: &mut Option<bool>,
    ) -> Result<bool, TransportError> {
        let method = match rec.method {
            PlanMethod::Http(m) => m,
            PlanMethod::Guard => {
                return crate::guard::send_guard_with_email_confirm(
                    transport,
                    rec,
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
        4 => format!("Require full commit SHA pins for Actions on {name}?"),
        5 => format!("Make future releases of {name} immutable?"),
        6 => format!("Turn on CodeQL code scanning for {name}?"),
        7 => format!("Change the production environment of {name}?"),
        8 => format!("Set the workflow token of {name} to read only?"),
        10 => format!("Make the security configuration the default for {name}?"),
        11 => format!("Add the privacy guard workflow to {name} with a pull request?"),
        12 => format!("Remove the guard checks from the required checks of {name}?"),
        _ => format!("Apply change for {name}?"),
    }
}
