use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use serde::de::DeserializeOwned;
use serde_json::json;
use tempfile::TempDir;
use thiserror::Error;
use tokio::io::{self, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::sync::Semaphore;

const MAX_RETRIES: u32 = 3;
const DEFAULT_MAX_CONCURRENCY: usize = 16;
const DEFAULT_BASE_URL: &str = "https://api.github.com";
const DEFAULT_BASE_RETRY_DELAY: Duration = Duration::from_millis(500);
const MAX_RETRY_AFTER_SECS: u64 = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Method {
    Get,
    Post,
    Put,
    Patch,
    Delete,
}

impl Method {
    fn to_reqwest(self) -> reqwest::Method {
        match self {
            Method::Get => reqwest::Method::GET,
            Method::Post => reqwest::Method::POST,
            Method::Put => reqwest::Method::PUT,
            Method::Patch => reqwest::Method::PATCH,
            Method::Delete => reqwest::Method::DELETE,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiRequest {
    pub method: Method,
    pub path: String,
    pub headers: HashMap<String, String>,
    pub body: Option<serde_json::Value>,
    pub token_override: Option<String>,
}

impl ApiRequest {
    pub fn new(method: Method, path: impl Into<String>) -> Self {
        Self {
            method,
            path: path.into(),
            headers: HashMap::new(),
            body: None,
            token_override: None,
        }
    }

    pub fn with_header(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.insert(key.into(), value.into());
        self
    }

    pub fn with_body(mut self, body: serde_json::Value) -> Self {
        self.body = Some(body);
        self
    }

    pub fn with_token(mut self, token: impl Into<String>) -> Self {
        self.token_override = Some(token.into());
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiResponse {
    pub status: u16,
    pub headers: HashMap<String, String>,
    pub body: String,
}

impl ApiResponse {
    pub fn json<T: DeserializeOwned>(&self) -> Result<T, TransportError> {
        Ok(serde_json::from_str(&self.body)?)
    }

    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

/// Extract a human-readable message from a GitHub API error response.
pub fn api_error_message(status: u16, body: &str) -> String {
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(body) {
        if let Some(msg) = val.get("message").and_then(serde_json::Value::as_str) {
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

pub enum RawFileResult {
    Content(String),
    NotFound,
    Error(String),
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub status: i32,
    pub stdout: String,
    pub stderr: String,
}

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON parse error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("rate limited with status {status} after {attempts} attempt(s)")]
    RateLimited { status: u16, attempts: u32 },
    #[error("command `{program}` failed: {message}")]
    CommandFailed { program: String, message: String },
    #[error("no mock fixture for {kind}: {key}")]
    UnmatchedFixture { kind: String, key: String },
    #[error("{0}")]
    Other(String),
}

#[async_trait]
pub trait Transport: Send + Sync {
    async fn request(&self, req: ApiRequest) -> Result<ApiResponse, TransportError>;

    async fn graphql(
        &self,
        query: &str,
        variables: serde_json::Value,
    ) -> Result<ApiResponse, TransportError> {
        let req = ApiRequest::new(Method::Post, "graphql").with_body(json!({
            "query": query,
            "variables": variables,
        }));
        self.request(req).await
    }

    async fn run_command(
        &self,
        program: &str,
        args: &[&str],
        env: &[(&str, &str)],
        clear_env: &[&str],
    ) -> Result<CommandOutput, TransportError>;

    fn env_var(&self, name: &str) -> Option<String>;

    fn home_dir(&self) -> PathBuf;

    async fn read_file(&self, path: &Path) -> Result<String, TransportError>;

    async fn write_file(&self, path: &Path, contents: &str) -> Result<(), TransportError>;

    fn is_interactive(&self) -> bool;

    async fn prompt(&self, message: &str) -> Result<String, TransportError>;

    async fn confirm(&self, message: &str) -> Result<bool, TransportError>;

    fn set_token(&self, _token: Option<String>) {}
}

pub struct LiveTransportBuilder {
    base_url: String,
    token: Option<String>,
    max_concurrency: usize,
    base_retry_delay: Duration,
}

impl Default for LiveTransportBuilder {
    fn default() -> Self {
        Self {
            base_url: DEFAULT_BASE_URL.to_string(),
            token: None,
            max_concurrency: DEFAULT_MAX_CONCURRENCY,
            base_retry_delay: DEFAULT_BASE_RETRY_DELAY,
        }
    }
}

impl LiveTransportBuilder {
    pub fn base_url(mut self, url: impl Into<String>) -> Self {
        self.base_url = url.into();
        self
    }

    pub fn token(mut self, token: impl Into<String>) -> Self {
        self.token = Some(token.into());
        self
    }

    pub fn max_concurrency(mut self, max: usize) -> Self {
        self.max_concurrency = max.max(1);
        self
    }

    pub fn base_retry_delay(mut self, delay: Duration) -> Self {
        self.base_retry_delay = delay;
        self
    }

    pub fn build(self) -> Result<LiveTransport, TransportError> {
        let mut builder = reqwest::Client::builder()
            .http2_adaptive_window(true)
            .pool_max_idle_per_host(self.max_concurrency)
            .user_agent("github-harden/0.1");
        if self.base_url.starts_with("http://127.0.0.1")
            || self.base_url.starts_with("http://localhost")
        {
            builder = builder.no_proxy();
        }
        let client = builder.build()?;
        Ok(LiveTransport {
            client,
            base_url: self.base_url.trim_end_matches('/').to_string(),
            token: RwLock::new(self.token),
            semaphore: Arc::new(Semaphore::new(self.max_concurrency)),
            base_retry_delay: self.base_retry_delay,
            max_retries: MAX_RETRIES,
        })
    }
}

pub struct LiveTransport {
    client: reqwest::Client,
    base_url: String,
    token: RwLock<Option<String>>,
    semaphore: Arc<Semaphore>,
    base_retry_delay: Duration,
    max_retries: u32,
}

impl LiveTransport {
    pub fn builder() -> LiveTransportBuilder {
        LiveTransportBuilder::default()
    }

    pub fn set_token(&self, token: Option<String>) {
        if let Ok(mut guard) = self.token.write() {
            *guard = token;
        }
    }

    fn url_for(&self, path: &str) -> String {
        if path.starts_with("http://") || path.starts_with("https://") {
            path.to_string()
        } else {
            format!("{}/{}", self.base_url, path.trim_start_matches('/'))
        }
    }

    fn effective_token(&self, override_token: Option<&str>) -> Option<String> {
        override_token
            .map(ToOwned::to_owned)
            .or_else(|| self.token.read().ok().and_then(|guard| guard.clone()))
    }
}

fn is_secondary_rate_limit(status: u16, headers: &HashMap<String, String>, body: &str) -> bool {
    if status == 429 {
        return true;
    }
    if status != 403 {
        return false;
    }
    if headers.contains_key("retry-after") {
        return true;
    }
    if headers
        .get("x-ratelimit-remaining")
        .is_some_and(|v| v.trim() == "0")
    {
        return true;
    }
    body.to_ascii_lowercase().contains("rate limit")
}

fn compute_retry_delay(
    headers: &HashMap<String, String>,
    base_delay: Duration,
    attempt: u32,
) -> Duration {
    if let Some(raw) = headers.get("retry-after") {
        if let Ok(secs) = raw.trim().parse::<u64>() {
            return Duration::from_secs(secs.min(MAX_RETRY_AFTER_SECS));
        }
    }
    let factor = 2u32.saturating_pow(attempt);
    base_delay.saturating_mul(factor)
}

#[async_trait]
impl Transport for LiveTransport {
    fn set_token(&self, token: Option<String>) {
        LiveTransport::set_token(self, token);
    }

    async fn request(&self, req: ApiRequest) -> Result<ApiResponse, TransportError> {
        let url = self.url_for(&req.path);
        let token = self.effective_token(req.token_override.as_deref());

        for attempt in 0..=self.max_retries {
            let permit = self
                .semaphore
                .acquire()
                .await
                .map_err(|e| TransportError::Other(e.to_string()))?;

            let mut builder = self.client.request(req.method.to_reqwest(), &url);
            builder = builder.header("Accept", "application/vnd.github+json");
            if let Some(ref tok) = token {
                builder = builder.bearer_auth(tok);
            }
            for (k, v) in &req.headers {
                builder = builder.header(k, v);
            }
            if let Some(ref body) = req.body {
                builder = builder.json(body);
            }

            let resp = builder.send().await?;
            let status = resp.status().as_u16();
            let mut headers = HashMap::new();
            for (k, v) in resp.headers() {
                if let Ok(val) = v.to_str() {
                    headers.insert(k.as_str().to_ascii_lowercase(), val.to_string());
                }
            }
            let body = resp.text().await?;
            drop(permit);

            if is_secondary_rate_limit(status, &headers, &body) {
                if attempt < self.max_retries {
                    let delay = compute_retry_delay(&headers, self.base_retry_delay, attempt);
                    tokio::time::sleep(delay).await;
                    continue;
                }
                return Err(TransportError::RateLimited {
                    status,
                    attempts: attempt + 1,
                });
            }

            return Ok(ApiResponse {
                status,
                headers,
                body,
            });
        }

        unreachable!("loop returns on final attempt")
    }

    async fn run_command(
        &self,
        program: &str,
        args: &[&str],
        env: &[(&str, &str)],
        clear_env: &[&str],
    ) -> Result<CommandOutput, TransportError> {
        let mut cmd = Command::new(program);
        cmd.args(args);
        for key in clear_env {
            cmd.env_remove(key);
        }
        for (k, v) in env {
            cmd.env(k, v);
        }
        let output = cmd.output().await.map_err(|e| TransportError::CommandFailed {
            program: program.to_string(),
            message: e.to_string(),
        })?;
        Ok(CommandOutput {
            status: output.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }

    fn env_var(&self, name: &str) -> Option<String> {
        std::env::var(name).ok().filter(|v| !v.is_empty())
    }

    fn home_dir(&self) -> PathBuf {
        std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/"))
    }

    async fn read_file(&self, path: &Path) -> Result<String, TransportError> {
        Ok(tokio::fs::read_to_string(path).await?)
    }

    async fn write_file(&self, path: &Path, contents: &str) -> Result<(), TransportError> {
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        tokio::fs::write(path, contents).await?;
        Ok(())
    }

    fn is_interactive(&self) -> bool {
        use std::io::IsTerminal;
        std::io::stdin().is_terminal()
    }

    async fn prompt(&self, message: &str) -> Result<String, TransportError> {
        let mut stdout = io::stdout();
        stdout.write_all(message.as_bytes()).await?;
        stdout.write_all(b" ").await?;
        stdout.flush().await?;
        let mut line = String::new();
        let mut stdin = BufReader::new(io::stdin());
        stdin.read_line(&mut line).await?;
        Ok(line.trim_end_matches(['\r', '\n']).to_string())
    }

    async fn confirm(&self, message: &str) -> Result<bool, TransportError> {
        let answer = self.prompt(&format!("{message} [y/N]")).await?;
        Ok(answer.starts_with(['y', 'Y']))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedCommand {
    pub program: String,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
    pub clear_env: Vec<String>,
}

type CommandFixtureMap = HashMap<(String, Vec<String>), VecDeque<CommandOutput>>;

/// Offline test transport backed by fixture queues and an isolated temporary `HOME`.
pub struct MockTransport {
    temp_home: TempDir,
    env: Mutex<HashMap<String, String>>,
    http_fixtures: Mutex<HashMap<(Method, String), VecDeque<ApiResponse>>>,
    graphql_fixtures: Mutex<VecDeque<ApiResponse>>,
    command_fixtures: Mutex<CommandFixtureMap>,
    prompt_responses: Mutex<VecDeque<String>>,
    confirm_responses: Mutex<VecDeque<bool>>,
    recorded_requests: Mutex<Vec<ApiRequest>>,
    recorded_commands: Mutex<Vec<RecordedCommand>>,
    recorded_prompts: Mutex<Vec<String>>,
    recorded_confirms: Mutex<Vec<String>>,
    interactive: bool,
}

impl MockTransport {
    pub fn new() -> Result<Self, TransportError> {
        Ok(Self {
            temp_home: TempDir::new()?,
            env: Mutex::new(HashMap::new()),
            http_fixtures: Mutex::new(HashMap::new()),
            graphql_fixtures: Mutex::new(VecDeque::new()),
            command_fixtures: Mutex::new(HashMap::new()),
            prompt_responses: Mutex::new(VecDeque::new()),
            confirm_responses: Mutex::new(VecDeque::new()),
            recorded_requests: Mutex::new(Vec::new()),
            recorded_commands: Mutex::new(Vec::new()),
            recorded_prompts: Mutex::new(Vec::new()),
            recorded_confirms: Mutex::new(Vec::new()),
            interactive: false,
        })
    }

    pub fn with_interactive(mut self, interactive: bool) -> Self {
        self.interactive = interactive;
        self
    }

    pub fn with_env(self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env
            .lock()
            .expect("env lock")
            .insert(key.into(), value.into());
        self
    }

    pub fn with_http_json(
        self,
        method: Method,
        path: impl Into<String>,
        status: u16,
        body: serde_json::Value,
    ) -> Self {
        self.with_http_raw(method, path, status, body.to_string())
    }

    pub fn with_http_raw(
        self,
        method: Method,
        path: impl Into<String>,
        status: u16,
        body: impl Into<String>,
    ) -> Self {
        let resp = ApiResponse {
            status,
            headers: HashMap::new(),
            body: body.into(),
        };
        self.with_http_response(method, path, resp)
    }

    pub fn with_http_response(
        self,
        method: Method,
        path: impl Into<String>,
        resp: ApiResponse,
    ) -> Self {
        self.http_fixtures
            .lock()
            .expect("http lock")
            .entry((method, path.into().trim_start_matches('/').to_string()))
            .or_default()
            .push_back(resp);
        self
    }

    pub fn with_graphql_json(self, status: u16, body: serde_json::Value) -> Self {
        let resp = ApiResponse {
            status,
            headers: HashMap::new(),
            body: body.to_string(),
        };
        self.graphql_fixtures
            .lock()
            .expect("graphql lock")
            .push_back(resp);
        self
    }

    pub fn with_command_output(
        self,
        program: impl Into<String>,
        args: &[&str],
        output: CommandOutput,
    ) -> Self {
        let key = (
            program.into(),
            args.iter().map(|s| (*s).to_string()).collect(),
        );
        self.command_fixtures
            .lock()
            .expect("cmd lock")
            .entry(key)
            .or_default()
            .push_back(output);
        self
    }

    pub fn with_prompt_responses<I, S>(self, responses: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.prompt_responses
            .lock()
            .expect("prompt lock")
            .extend(responses.into_iter().map(Into::into));
        self
    }

    pub fn with_confirm_responses(self, responses: impl IntoIterator<Item = bool>) -> Self {
        self.confirm_responses
            .lock()
            .expect("confirm lock")
            .extend(responses);
        self
    }

    pub fn recorded_requests(&self) -> Vec<ApiRequest> {
        self.recorded_requests.lock().expect("req lock").clone()
    }

    pub fn recorded_commands(&self) -> Vec<RecordedCommand> {
        self.recorded_commands.lock().expect("cmd lock").clone()
    }

    pub fn recorded_prompts(&self) -> Vec<String> {
        self.recorded_prompts
            .lock()
            .expect("prompt lock")
            .clone()
    }

    pub fn recorded_confirms(&self) -> Vec<String> {
        self.recorded_confirms
            .lock()
            .expect("confirm lock")
            .clone()
    }
}

#[async_trait]
impl Transport for MockTransport {
    async fn request(&self, req: ApiRequest) -> Result<ApiResponse, TransportError> {
        let normalized_path = req.path.trim_start_matches('/').to_string();
        self.recorded_requests
            .lock()
            .expect("req lock")
            .push(req.clone());

        if req.method == Method::Post && normalized_path == "graphql" {
            if let Some(resp) = self.graphql_fixtures.lock().expect("graphql lock").pop_front() {
                return Ok(resp);
            }
        }

        let key = (req.method, normalized_path.clone());
        if let Some(queue) = self.http_fixtures.lock().expect("http lock").get_mut(&key) {
            if let Some(resp) = queue.pop_front() {
                return Ok(resp);
            }
        }

        Err(TransportError::UnmatchedFixture {
            kind: "http".to_string(),
            key: format!("{:?} {}", req.method, normalized_path),
        })
    }

    async fn run_command(
        &self,
        program: &str,
        args: &[&str],
        env: &[(&str, &str)],
        clear_env: &[&str],
    ) -> Result<CommandOutput, TransportError> {
        let args_vec: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        self.recorded_commands.lock().expect("cmd lock").push(RecordedCommand {
            program: program.to_string(),
            args: args_vec.clone(),
            env: env
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect(),
            clear_env: clear_env.iter().map(|s| (*s).to_string()).collect(),
        });

        let key = (program.to_string(), args_vec.clone());
        if let Some(queue) = self.command_fixtures.lock().expect("cmd lock").get_mut(&key) {
            if let Some(out) = queue.pop_front() {
                return Ok(out);
            }
        }

        Err(TransportError::UnmatchedFixture {
            kind: "command".to_string(),
            key: format!("{program} {}", args_vec.join(" ")),
        })
    }

    fn env_var(&self, name: &str) -> Option<String> {
        self.env
            .lock()
            .expect("env lock")
            .get(name)
            .filter(|v| !v.is_empty())
            .cloned()
    }

    fn home_dir(&self) -> PathBuf {
        self.temp_home.path().to_path_buf()
    }

    async fn read_file(&self, path: &Path) -> Result<String, TransportError> {
        Ok(tokio::fs::read_to_string(path).await?)
    }

    async fn write_file(&self, path: &Path, contents: &str) -> Result<(), TransportError> {
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        tokio::fs::write(path, contents).await?;
        Ok(())
    }

    fn is_interactive(&self) -> bool {
        self.interactive
    }

    async fn prompt(&self, message: &str) -> Result<String, TransportError> {
        self.recorded_prompts
            .lock()
            .expect("prompt lock")
            .push(message.to_string());
        self.prompt_responses
            .lock()
            .expect("prompt lock")
            .pop_front()
            .ok_or_else(|| {
                TransportError::Other(
                    "interactive prompt not configured in MockTransport".to_string(),
                )
            })
    }

    async fn confirm(&self, message: &str) -> Result<bool, TransportError> {
        self.recorded_confirms
            .lock()
            .expect("confirm lock")
            .push(message.to_string());
        Ok(self
            .confirm_responses
            .lock()
            .expect("confirm lock")
            .pop_front()
            .unwrap_or(false))
    }
}
