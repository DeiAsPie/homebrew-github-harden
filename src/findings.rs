//! Findings: the items that an audit reports for the user or an agent to fix.
//! This module owns the finding type, its owner, its kinds and their text.

/// Who a finding is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Owner {
    Repository(String),
    Organisation(String),
    Account,
    /// The run as a whole.
    Run,
}

impl Owner {
    /// For a caller that has only a name and not the owner type. An "OWNER/REPO"
    /// name is a repository; each other name is an organisation.
    pub(crate) fn from_name(name: &str) -> Self {
        if name.contains('/') {
            Owner::Repository(name.to_string())
        } else {
            Owner::Organisation(name.to_string())
        }
    }

    /// The name that the output shows before the text of a finding.
    pub fn name(&self) -> Option<&str> {
        match self {
            Owner::Repository(name) | Owner::Organisation(name) => Some(name),
            Owner::Account | Owner::Run => None,
        }
    }
}

/// What a finding says. A rule reads a kind, never the text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FindingKind {
    MissingDependabotConfig,
    MissingSecurityPolicy,
    MissingDependencyReview,
    /// A finding that no rule reads.
    FreeText(String),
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

    /// The text of the finding, without its owner.
    pub fn text(&self) -> String {
        match &self.kind {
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
            FindingKind::FreeText(text) => text.clone(),
        }
    }
}
