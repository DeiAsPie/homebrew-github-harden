use serde::Deserialize;
use thiserror::Error;

use crate::transport::{ApiRequest, Method, Transport, TransportError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthSource {
    GhTokenEnv,
    GithubTokenEnv,
    GhAuthCli,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedAuth {
    pub token: String,
    pub source: AuthSource,
}

#[derive(Debug, Error)]
pub enum AuthError {
    #[error("gh has no token that acts as {login}. Run: github-harden account")]
    NoTokenForAccount { login: String },
    #[error("no GitHub token found in GH_TOKEN, GITHUB_TOKEN, or `gh auth token`")]
    NoDefaultToken,
    #[error("transport error while resolving auth: {0}")]
    Transport(#[from] TransportError),
}

#[derive(Debug, Deserialize)]
struct Viewer {
    login: String,
}

async fn token_matches_login(
    transport: &dyn Transport,
    token: &str,
    login: &str,
) -> Result<bool, TransportError> {
    let req = ApiRequest::new(Method::Get, "user").with_token(token);
    let resp = transport.request(req).await?;
    if !resp.is_success() {
        return Ok(false);
    }
    let viewer: Viewer = resp.json()?;
    Ok(viewer.login.eq_ignore_ascii_case(login))
}

/// Resolve a token for a specific GitHub login, checking `GH_TOKEN`, `GITHUB_TOKEN`,
/// and finally `gh auth token --hostname github.com --user <login>`.
pub async fn resolve_account_token(
    transport: &dyn Transport,
    login: &str,
) -> Result<ResolvedAuth, AuthError> {
    for (var, source) in [
        ("GH_TOKEN", AuthSource::GhTokenEnv),
        ("GITHUB_TOKEN", AuthSource::GithubTokenEnv),
    ] {
        if let Some(token) = transport.env_var(var) {
            if token_matches_login(transport, &token, login).await? {
                return Ok(ResolvedAuth { token, source });
            }
        }
    }

    let out = transport
        .run_command(
            "gh",
            &["auth", "token", "--hostname", "github.com", "--user", login],
            &[],
            &["GH_TOKEN", "GITHUB_TOKEN"],
        )
        .await?;

    let token = out.stdout.trim().to_string();
    if out.status == 0 && !token.is_empty() && token_matches_login(transport, &token, login).await?
    {
        return Ok(ResolvedAuth {
            token,
            source: AuthSource::GhAuthCli,
        });
    }

    Err(AuthError::NoTokenForAccount {
        login: login.to_string(),
    })
}

/// Resolve a default token from `GH_TOKEN`, `GITHUB_TOKEN`, or `gh auth token`.
pub async fn resolve_default_token(transport: &dyn Transport) -> Result<ResolvedAuth, AuthError> {
    if let Some(token) = transport.env_var("GH_TOKEN") {
        return Ok(ResolvedAuth {
            token,
            source: AuthSource::GhTokenEnv,
        });
    }
    if let Some(token) = transport.env_var("GITHUB_TOKEN") {
        return Ok(ResolvedAuth {
            token,
            source: AuthSource::GithubTokenEnv,
        });
    }

    let out = transport
        .run_command(
            "gh",
            &["auth", "token", "--hostname", "github.com"],
            &[],
            &["GH_TOKEN", "GITHUB_TOKEN"],
        )
        .await?;
    let token = out.stdout.trim().to_string();
    if out.status == 0 && !token.is_empty() {
        return Ok(ResolvedAuth {
            token,
            source: AuthSource::GhAuthCli,
        });
    }

    Err(AuthError::NoDefaultToken)
}
