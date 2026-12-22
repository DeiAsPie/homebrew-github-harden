//! Findings: the items that an audit reports for the user or an agent to fix.
//! This module owns the finding type, its owner, its kinds and their text.

/// Who a finding is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Owner {
    Repository(String),
    Organisation(String),
    /// The GitHub account of the user. No producer makes it yet: the account
    /// audit has its own finding type.
    Account,
    /// The run as a whole. No producer makes it yet.
    Run,
}

impl Owner {
    /// The name that the output shows before the text of a finding.
    pub fn name(&self) -> Option<&str> {
        match self {
            Owner::Repository(name) | Owner::Organisation(name) => Some(name),
            Owner::Account | Owner::Run => None,
        }
    }
}

/// What stops a change of the merge settings of a repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MergeBlocker {
    ClassicLinearHistory,
    ClassicBranchLock,
    OrganisationRuleset(String),
}

impl MergeBlocker {
    fn text(&self) -> String {
        match self {
            MergeBlocker::ClassicLinearHistory => "classic linear history".to_string(),
            MergeBlocker::ClassicBranchLock => "the classic branch lock".to_string(),
            MergeBlocker::OrganisationRuleset(name) => format!("organisation ruleset \"{name}\""),
        }
    }
}

/// What a finding says. A rule reads a kind, never the text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FindingKind {
    GitHashAlgorithm {
        algorithm: String,
    },
    /// `ci_jobs_only`: the privacy guard checks are required, the CI jobs are not.
    RequiredChecksSkipped {
        ci_jobs_only: bool,
        reason: String,
    },
    RequiredChecksNotRequired {
        excluded: String,
    },
    OpenDependabotPullRequests {
        count: usize,
    },
    MergeSettingsHeld {
        blocker: MergeBlocker,
    },
    /// `merge_settings_note`: the text also says that the merge settings stay
    /// unchanged, and gives the settings link.
    ClassicProtectionLock {
        branch: String,
        merge_settings_note: bool,
    },
    MissingDependabotConfig,
    MissingSecurityPolicy,
    MissingDependencyReview,
    /// A finding that no rule reads.
    FreeText(String),
}

impl From<&str> for FindingKind {
    fn from(text: &str) -> Self {
        FindingKind::FreeText(text.to_string())
    }
}

impl From<String> for FindingKind {
    fn from(text: String) -> Self {
        FindingKind::FreeText(text)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub owner: Owner,
    pub kind: FindingKind,
}

impl Finding {
    pub fn new(owner: Owner, kind: FindingKind) -> Self {
        Self { owner, kind }
    }

    pub fn free_text(owner: Owner, text: impl Into<String>) -> Self {
        Self::new(owner, FindingKind::FreeText(text.into()))
    }

    /// A finding of a repository ("OWNER/REPO"). A text gives the free-text kind.
    pub fn for_repository(name: &str, kind: impl Into<FindingKind>) -> Self {
        Self::new(Owner::Repository(name.to_string()), kind.into())
    }

    /// A finding of an organisation. A text gives the free-text kind.
    pub fn for_organisation(name: &str, kind: impl Into<FindingKind>) -> Self {
        Self::new(Owner::Organisation(name.to_string()), kind.into())
    }

    /// The text of the finding, without its owner.
    pub fn text(&self) -> String {
        let owner = self.owner.name().unwrap_or_default();
        match &self.kind {
            FindingKind::GitHashAlgorithm { algorithm } => format!(
                "git hash algorithm is {algorithm}, not sha256: GitHub cannot convert it; make a new repository with hash_algorithm=sha256 to move"
            ),
            FindingKind::RequiredChecksSkipped { ci_jobs_only, reason } => {
                let scope = if *ci_jobs_only { " for the CI jobs" } else { "" };
                format!("required checks: skipped{scope}, {reason}")
            }
            FindingKind::RequiredChecksNotRequired { excluded } => {
                format!("required checks: not required: {excluded}")
            }
            FindingKind::OpenDependabotPullRequests { count } => format!(
                "open Dependabot pull requests: {count} (they stay open): https://github.com/{owner}/pulls"
            ),
            FindingKind::MergeSettingsHeld { blocker } => {
                format!("merge settings are not changed, because of {}", blocker.text())
            }
            FindingKind::ClassicProtectionLock { branch, merge_settings_note } => {
                let note = if *merge_settings_note {
                    format!(", and merge settings stay unchanged: https://github.com/{owner}/settings/branches")
                } else {
                    String::new()
                };
                format!("classic protection locks {branch}: no pull request can merge{note}")
            }
            FindingKind::MissingDependabotConfig => "no .github/dependabot.yml (Dependabot version updates): add one with an entry for each package ecosystem and for github-actions".to_string(),
            FindingKind::MissingSecurityPolicy => "no SECURITY.md (security policy): add one".to_string(),
            FindingKind::MissingDependencyReview => "no .github/workflows/dependency-review.yml (dependency review): add one".to_string(),
            FindingKind::FreeText(text) => text.clone(),
        }
    }

    /// The owner name, then the text: the form of one line in the output.
    pub fn sentence(&self) -> String {
        match self.owner.name() {
            Some(name) => format!("{name}: {}", self.text()),
            None => self.text(),
        }
    }

    /// The instruction that an agent can follow to fix the finding with a
    /// pull request. A kind with no instruction gives its text.
    pub fn agent_hint(&self) -> String {
        match &self.kind {
            FindingKind::MissingDependabotConfig => "Add .github/dependabot.yml (version: 2) with weekly updates for every package ecosystem in the repo plus github-actions via PR.".to_string(),
            FindingKind::MissingSecurityPolicy => format!(
                "Add SECURITY.md directing vulnerability reports to https://github.com/{}/security/advisories/new via PR.",
                self.owner.name().unwrap_or_default()
            ),
            FindingKind::MissingDependencyReview => "Add .github/workflows/dependency-review.yml on pull_request running actions/dependency-review-action pinned to its full commit SHA via PR.".to_string(),
            FindingKind::GitHashAlgorithm { .. }
            | FindingKind::RequiredChecksSkipped { .. }
            | FindingKind::RequiredChecksNotRequired { .. }
            | FindingKind::OpenDependabotPullRequests { .. }
            | FindingKind::MergeSettingsHeld { .. }
            | FindingKind::ClassicProtectionLock { .. }
            | FindingKind::FreeText(_) => self.text(),
        }
    }
}

/// The findings that the audit summary shows. The informational kinds are
/// dropped, and the classic-protection lock gets its note on merge settings.
pub fn prune(findings: Vec<Finding>) -> Vec<Finding> {
    findings
        .into_iter()
        .filter_map(|mut finding| {
            let keep = match &mut finding.kind {
                FindingKind::GitHashAlgorithm { .. }
                | FindingKind::RequiredChecksSkipped { .. }
                | FindingKind::RequiredChecksNotRequired { .. }
                | FindingKind::OpenDependabotPullRequests { .. } => false,
                FindingKind::MergeSettingsHeld { blocker } => {
                    *blocker != MergeBlocker::ClassicBranchLock
                }
                FindingKind::ClassicProtectionLock {
                    merge_settings_note,
                    ..
                } => {
                    *merge_settings_note = true;
                    true
                }
                FindingKind::MissingDependabotConfig
                | FindingKind::MissingSecurityPolicy
                | FindingKind::MissingDependencyReview
                | FindingKind::FreeText(_) => true,
            };
            keep.then_some(finding)
        })
        .collect()
}
