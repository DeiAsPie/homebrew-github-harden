use serde::Deserialize;
use serde_json::{json, Value};

use crate::transport::{ApiRequest, Method, Transport, TransportError};

const REPO_BATCH_QUERY: &str = r#"query($owner: String!, $name: String!) {
  repository(owner: $owner, name: $name) {
    isPrivate
    allowForking
    defaultBranchRef { name }
    dependabotYml: object(expression: "HEAD:.github/dependabot.yml") { __typename }
    dependabotYaml: object(expression: "HEAD:.github/dependabot.yaml") { __typename }
    securityRoot: object(expression: "HEAD:SECURITY.md") { __typename }
    securityGithub: object(expression: "HEAD:.github/SECURITY.md") { __typename }
    securityDocs: object(expression: "HEAD:docs/SECURITY.md") { __typename }
    depReview: object(expression: "HEAD:.github/workflows/dependency-review.yml") { __typename }
    coGithub: object(expression: "HEAD:.github/CODEOWNERS") { ... on Blob { byteSize isTruncated text } }
    coRoot: object(expression: "HEAD:CODEOWNERS") { ... on Blob { byteSize isTruncated text } }
    coDocs: object(expression: "HEAD:docs/CODEOWNERS") { ... on Blob { byteSize isTruncated text } }
    workflows: object(expression: "HEAD:.github/workflows") {
      ... on Tree {
        entries {
          name
          type
          object {
            ... on Blob {
              oid
              byteSize
              isTruncated
              text
            }
          }
        }
      }
    }
  }
}"#;

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepoBatch {
    pub is_private: Option<bool>,
    pub allow_forking: Option<bool>,
    pub default_branch_ref: Option<DefaultBranchRef>,
    pub dependabot_yml: Option<Value>,
    pub dependabot_yaml: Option<Value>,
    pub security_root: Option<Value>,
    pub security_github: Option<Value>,
    pub security_docs: Option<Value>,
    pub dep_review: Option<Value>,
    pub co_github: Option<BlobObject>,
    pub co_root: Option<BlobObject>,
    pub co_docs: Option<BlobObject>,
    pub workflows: Option<WorkflowTree>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DefaultBranchRef {
    pub name: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlobObject {
    pub oid: Option<String>,
    #[serde(default)]
    pub byte_size: u64,
    #[serde(default)]
    pub is_truncated: bool,
    pub text: Option<String>,
}

impl BlobObject {
    fn needs_raw_fallback(&self) -> bool {
        self.is_truncated || self.byte_size == 0 || self.text.is_none()
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct WorkflowTree {
    #[serde(default)]
    pub entries: Vec<WorkflowEntry>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WorkflowEntry {
    pub name: String,
    #[serde(rename = "type")]
    pub entry_type: String,
    pub object: Option<BlobObject>,
}

#[derive(Debug, Clone, Default)]
pub struct FetchedRepoFiles {
    pub is_empty_repo: bool,
    pub has_branch: bool,
    pub has_dependabot: Option<bool>,
    pub has_security_md: Option<bool>,
    pub has_dep_review: Option<bool>,
    pub codeowners: Option<(String, String)>,
    pub codeowners_checked: bool,
    pub workflows: Vec<(String, String)>,
    pub errors: Vec<String>,
}

pub enum RawFileResult {
    Content(String),
    NotFound,
    Error(String),
}

pub enum FileCheckResult {
    Exists,
    Missing,
    Error(String),
}

#[derive(Debug, Deserialize)]
struct GraphQlEnvelope {
    data: Option<GraphQlData>,
    #[serde(default)]
    errors: Vec<Value>,
}

#[derive(Debug, Deserialize)]
struct GraphQlData {
    repository: Option<RepoBatch>,
}

/// Extract a human-readable message from a GitHub API error response.
pub fn api_error_message(status: u16, body: &str) -> String {
    if let Ok(val) = serde_json::from_str::<Value>(body) {
        if let Some(msg) = val.get("message").and_then(Value::as_str) {
            if !msg.is_empty() {
                return msg.to_string();
            }
        }
    }
    let trimmed = body.trim();
    if trimmed.is_empty() {
        format!("HTTP {status}")
    } else {
        trimmed.to_string()
    }
}

/// Fetch repository file-existence entries and `.github/workflows` blobs in one GraphQL call.
/// Returns `Ok(None)` when GraphQL fails (HTTP error, GraphQL `errors`, or null repository)
/// so callers can fall back to REST.
pub async fn fetch_repo_batch(
    transport: &dyn Transport,
    full_name: &str,
) -> Result<Option<RepoBatch>, TransportError> {
    let Some((owner, name)) = full_name.split_once('/') else {
        return Ok(None);
    };
    let resp = transport
        .graphql(
            REPO_BATCH_QUERY,
            json!({ "owner": owner, "name": name }),
        )
        .await?;

    if !resp.is_success() {
        return Ok(None);
    }

    let Ok(envelope) = resp.json::<GraphQlEnvelope>() else {
        return Ok(None);
    };

    if !envelope.errors.is_empty() {
        return Ok(None);
    }

    Ok(envelope.data.and_then(|d| d.repository))
}

/// Fetch raw file content via REST, distinguishing 404 from non-404 errors.
pub async fn fetch_raw_repo_file(
    transport: &dyn Transport,
    full_name: &str,
    path: &str,
) -> Result<RawFileResult, TransportError> {
    let req = ApiRequest::new(Method::Get, format!("repos/{full_name}/contents/{path}"))
        .with_header("Accept", "application/vnd.github.raw");
    let resp = transport.request(req).await?;
    if resp.is_success() {
        return Ok(RawFileResult::Content(resp.body));
    }
    if resp.status == 404 {
        return Ok(RawFileResult::NotFound);
    }
    Ok(RawFileResult::Error(api_error_message(
        resp.status,
        &resp.body,
    )))
}

/// Check if any candidate path exists via REST `contents/` endpoint.
pub async fn rest_check_any_file(
    transport: &dyn Transport,
    full_name: &str,
    label: &str,
    paths: &[&str],
) -> Result<FileCheckResult, TransportError> {
    for path in paths {
        let req = ApiRequest::new(Method::Get, format!("repos/{full_name}/contents/{path}"));
        let resp = transport.request(req).await?;
        if resp.is_success() {
            return Ok(FileCheckResult::Exists);
        }
        if resp.status != 404 {
            let err = api_error_message(resp.status, &resp.body);
            return Ok(FileCheckResult::Error(format!(
                "cannot read {path} ({label}): {err}"
            )));
        }
    }
    Ok(FileCheckResult::Missing)
}

/// Fetch repository files using GraphQL batching, falling back to REST on GraphQL failure
/// or per-blob when a blob is truncated or 0-byte.
pub async fn fetch_repo_files(
    transport: &dyn Transport,
    full_name: &str,
    default_branch: &str,
    is_private: bool,
    is_org_owner: bool,
) -> Result<FetchedRepoFiles, TransportError> {
    if let Some(batch) = fetch_repo_batch(transport, full_name).await? {
        return collect_from_batch(transport, full_name, &batch, is_private, is_org_owner).await;
    }

    collect_via_rest(transport, full_name, default_branch, is_private, is_org_owner).await
}

async fn resolve_blob_text(
    transport: &dyn Transport,
    full_name: &str,
    path: &str,
    blob: &BlobObject,
) -> Result<RawFileResult, TransportError> {
    if !blob.needs_raw_fallback() {
        if let Some(ref text) = blob.text {
            return Ok(RawFileResult::Content(text.clone()));
        }
    }
    fetch_raw_repo_file(transport, full_name, path).await
}

async fn collect_from_batch(
    transport: &dyn Transport,
    full_name: &str,
    batch: &RepoBatch,
    is_private: bool,
    is_org_owner: bool,
) -> Result<FetchedRepoFiles, TransportError> {
    let mut out = FetchedRepoFiles::default();

    if batch.default_branch_ref.is_none() {
        out.is_empty_repo = true;
        out.has_branch = false;
        return Ok(out);
    }

    out.has_branch = true;
    out.has_dependabot = Some(batch.dependabot_yml.is_some() || batch.dependabot_yaml.is_some());

    if !is_private {
        out.has_security_md = Some(
            batch.security_root.is_some()
                || batch.security_github.is_some()
                || batch.security_docs.is_some(),
        );
        out.has_dep_review = Some(batch.dep_review.is_some());
    }

    if let Some(ref tree) = batch.workflows {
        for entry in &tree.entries {
            if entry.entry_type != "blob" {
                continue;
            }
            let path = format!(".github/workflows/{}", entry.name);
            let res = match entry.object {
                Some(ref blob) => resolve_blob_text(transport, full_name, &path, blob).await?,
                None => fetch_raw_repo_file(transport, full_name, &path).await?,
            };
            match res {
                RawFileResult::Content(text) => out.workflows.push((entry.name.clone(), text)),
                RawFileResult::NotFound => {}
                RawFileResult::Error(err) => out.errors.push(format!("cannot read {path}: {err}")),
            }
        }
    }

    if is_org_owner {
        out.codeowners_checked = true;
        let candidates = [
            (".github/CODEOWNERS", batch.co_github.as_ref()),
            ("CODEOWNERS", batch.co_root.as_ref()),
            ("docs/CODEOWNERS", batch.co_docs.as_ref()),
        ];
        for (path, maybe_blob) in candidates {
            let Some(blob) = maybe_blob else {
                continue;
            };
            match resolve_blob_text(transport, full_name, path, blob).await? {
                RawFileResult::Content(text) => {
                    out.codeowners = Some((path.to_string(), text));
                    break;
                }
                RawFileResult::NotFound => continue,
                RawFileResult::Error(err) => {
                    out.errors.push(format!("cannot read {path}: {err}"));
                    out.codeowners_checked = false;
                    break;
                }
            }
        }
    }

    Ok(out)
}

async fn collect_via_rest(
    transport: &dyn Transport,
    full_name: &str,
    default_branch: &str,
    is_private: bool,
    is_org_owner: bool,
) -> Result<FetchedRepoFiles, TransportError> {
    let mut out = FetchedRepoFiles::default();

    let wf_resp = transport
        .request(ApiRequest::new(
            Method::Get,
            format!("repos/{full_name}/contents/.github/workflows"),
        ))
        .await?;
    if wf_resp.is_success() {
        if let Ok(entries) = wf_resp.json::<Vec<Value>>() {
            for entry in entries {
                if entry.get("type").and_then(Value::as_str) != Some("file") {
                    continue;
                }
                let Some(name) = entry.get("name").and_then(Value::as_str) else {
                    continue;
                };
                let path = format!(".github/workflows/{name}");
                match fetch_raw_repo_file(transport, full_name, &path).await? {
                    RawFileResult::Content(text) => out.workflows.push((name.to_string(), text)),
                    RawFileResult::NotFound => {}
                    RawFileResult::Error(err) => {
                        out.errors.push(format!("cannot read {path}: {err}"));
                    }
                }
            }
        }
    } else if wf_resp.status != 404 {
        let err = api_error_message(wf_resp.status, &wf_resp.body);
        out.errors
            .push(format!("cannot read .github/workflows: {err}"));
    }

    match rest_check_any_file(
        transport,
        full_name,
        "Dependabot version updates",
        &[".github/dependabot.yml", ".github/dependabot.yaml"],
    )
    .await?
    {
        FileCheckResult::Exists => out.has_dependabot = Some(true),
        FileCheckResult::Missing => out.has_dependabot = Some(false),
        FileCheckResult::Error(err) => out.errors.push(err),
    }

    if !is_private {
        match rest_check_any_file(
            transport,
            full_name,
            "security policy",
            &["SECURITY.md", ".github/SECURITY.md", "docs/SECURITY.md"],
        )
        .await?
        {
            FileCheckResult::Exists => out.has_security_md = Some(true),
            FileCheckResult::Missing => out.has_security_md = Some(false),
            FileCheckResult::Error(err) => out.errors.push(err),
        }

        match rest_check_any_file(
            transport,
            full_name,
            "dependency review",
            &[".github/workflows/dependency-review.yml"],
        )
        .await?
        {
            FileCheckResult::Exists => out.has_dep_review = Some(true),
            FileCheckResult::Missing => out.has_dep_review = Some(false),
            FileCheckResult::Error(err) => out.errors.push(err),
        }
    }

    if is_org_owner {
        out.codeowners_checked = true;
        for path in [".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS"] {
            match fetch_raw_repo_file(transport, full_name, path).await? {
                RawFileResult::Content(text) => {
                    out.codeowners = Some((path.to_string(), text));
                    break;
                }
                RawFileResult::NotFound => continue,
                RawFileResult::Error(err) => {
                    out.errors.push(format!("cannot read {path}: {err}"));
                    out.codeowners_checked = false;
                    break;
                }
            }
        }
    }

    let branch_resp = transport
        .request(ApiRequest::new(
            Method::Get,
            format!("repos/{full_name}/branches/{default_branch}"),
        ))
        .await?;
    if branch_resp.is_success() {
        out.has_branch = true;
    } else if branch_resp.status == 404 {
        out.is_empty_repo = true;
    } else {
        let err = api_error_message(branch_resp.status, &branch_resp.body);
        out.errors
            .push(format!("cannot read branch {default_branch}: {err}"));
    }

    Ok(out)
}
