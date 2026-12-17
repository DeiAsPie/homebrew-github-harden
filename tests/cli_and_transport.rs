use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use github_harden::auth::{resolve_account_token, resolve_default_token, AuthSource};
use github_harden::cli::{parse_args, CommandMode};
use github_harden::transport::{
    api_error_message, fetch_raw_repo_file, ApiRequest, CommandOutput, LiveTransport, Method,
    MockTransport, RawFileResult, Transport, TransportError,
};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[test]
fn test_cli_flags_and_help_exit_cleanly() {
    let bin = env!("CARGO_BIN_EXE_github-harden");

    let help = Command::new(bin)
        .arg("--help")
        .output()
        .expect("run github-harden --help");
    assert_eq!(help.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&help.stdout);
    assert!(stdout.contains("usage: github-harden"));
    assert!(stdout.contains("--details"));
    assert!(stdout.contains("--audit"));

    let short_help = Command::new(bin)
        .arg("-h")
        .output()
        .expect("run github-harden -h");
    assert_eq!(short_help.status.code(), Some(0));

    let invalid = Command::new(bin)
        .arg("--not-a-real-flag")
        .output()
        .expect("run github-harden with invalid flag");
    assert_eq!(invalid.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&invalid.stderr);
    assert!(stderr.contains("usage: github-harden"));

    assert_eq!(
        parse_args(["github-harden"]).unwrap(),
        CommandMode::Audit {
            details: false,
            non_interactive: false
        }
    );
    assert_eq!(
        parse_args(["github-harden", "--audit"]).unwrap(),
        CommandMode::Audit {
            details: false,
            non_interactive: true
        }
    );
    assert_eq!(
        parse_args(["github-harden", "--details"]).unwrap(),
        CommandMode::Audit {
            details: true,
            non_interactive: false
        }
    );
    assert_eq!(
        parse_args(["github-harden", "--version"]).unwrap(),
        CommandMode::Version
    );
    assert_eq!(
        parse_args(["github-harden", "-V"]).unwrap(),
        CommandMode::Version
    );
}

#[test]
fn test_cli_version_flag_prints_package_version_and_exits_0() {
    let bin = env!("CARGO_BIN_EXE_github-harden");
    let expected = format!("github-harden {}\n", env!("CARGO_PKG_VERSION"));

    for flag in ["--version", "-V"] {
        let out = Command::new(bin)
            .arg(flag)
            .output()
            .expect("run github-harden version flag");
        assert_eq!(out.status.code(), Some(0), "flag {flag} should exit 0");
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            expected,
            "flag {flag} stdout mismatch"
        );
    }
}

async fn spawn_sequence_server(responses: Vec<String>) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback listener");
    let addr = listener.local_addr().expect("local addr");
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);

    tokio::spawn(async move {
        for raw_response in responses {
            let (mut socket, _) = listener.accept().await.expect("accept connection");
            hits_clone.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 2048];
            let _ = socket.read(&mut buf).await;
            socket
                .write_all(raw_response.as_bytes())
                .await
                .expect("write HTTP response");
            let _ = socket.shutdown().await;
        }
    });

    (format!("http://{addr}"), hits)
}

fn http_response(status_line: &str, headers: &[(&str, &str)], body: &str) -> String {
    let mut out = format!("HTTP/1.1 {status_line}\r\n");
    for (k, v) in headers {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    ));
    out
}

#[tokio::test]
async fn test_transport_retries_rate_limit_with_backoff() {
    let responses = vec![
        http_response(
            "429 Too Many Requests",
            &[("Retry-After", "0")],
            r#"{"message":"rate limited"}"#,
        ),
        http_response(
            "403 Forbidden",
            &[("Content-Type", "application/json")],
            r#"{"message":"You have exceeded a secondary rate limit"}"#,
        ),
        http_response(
            "200 OK",
            &[("Content-Type", "application/json")],
            r#"{"login":"octocat"}"#,
        ),
    ];
    let (base_url, hits) = spawn_sequence_server(responses).await;

    let transport = LiveTransport::builder()
        .base_url(base_url)
        .base_retry_delay(Duration::from_millis(5))
        .max_concurrency(4)
        .build()
        .expect("build LiveTransport");

    let resp = transport
        .request(ApiRequest::new(Method::Get, "user"))
        .await
        .expect("should succeed on 3rd attempt");
    assert_eq!(resp.status, 200);
    assert_eq!(hits.load(Ordering::SeqCst), 3);

    // Exhausting all 3 retries (4 total attempts) should return RateLimited.
    let fail_responses = vec![
        http_response("429 Too Many Requests", &[("Retry-After", "0")], "{}");
        4
    ];
    let (fail_url, fail_hits) = spawn_sequence_server(fail_responses).await;
    let fail_transport = LiveTransport::builder()
        .base_url(fail_url)
        .base_retry_delay(Duration::from_millis(5))
        .build()
        .expect("build LiveTransport");

    let err = fail_transport
        .request(ApiRequest::new(Method::Get, "user"))
        .await
        .expect_err("should fail after 3 retries");
    assert!(matches!(err, TransportError::RateLimited { .. }));
    assert_eq!(fail_hits.load(Ordering::SeqCst), 4);
}

#[tokio::test]
async fn test_auth_resolves_env_and_gh_token_accounts() {
    // 1. GH_TOKEN matching the requested account (case-insensitive) is reused without calling `gh`.
    let mock_env = MockTransport::new()
        .expect("mock transport")
        .with_env("GH_TOKEN", "env-token-alice")
        .with_http_json(Method::Get, "user", 200, json!({ "login": "Alice" }));

    let auth = resolve_account_token(&mock_env, "alice")
        .await
        .expect("resolve via GH_TOKEN");
    assert_eq!(auth.token, "env-token-alice");
    assert_eq!(auth.source, AuthSource::GhTokenEnv);
    assert!(mock_env.recorded_commands().is_empty());

    // 2. Multi-account switching: GH_TOKEN belongs to `alice`, but `bob` is requested -> falls back to `gh auth token --hostname github.com --user bob` with env cleared.
    let mock_switch = MockTransport::new()
        .expect("mock transport")
        .with_env("GH_TOKEN", "env-token-alice")
        .with_http_json(Method::Get, "user", 200, json!({ "login": "alice" }))
        .with_command_output(
            "gh",
            &["auth", "token", "--hostname", "github.com", "--user", "bob"],
            CommandOutput {
                status: 0,
                stdout: "gh-token-bob\n".to_string(),
                stderr: String::new(),
            },
        )
        .with_http_json(Method::Get, "user", 200, json!({ "login": "bob" }));

    let switched = resolve_account_token(&mock_switch, "bob")
        .await
        .expect("switch to bob via gh auth token");
    assert_eq!(switched.token, "gh-token-bob");
    assert_eq!(switched.source, AuthSource::GhAuthCli);
    let cmds = mock_switch.recorded_commands();
    assert_eq!(cmds.len(), 1);
    assert_eq!(cmds[0].program, "gh");
    assert!(cmds[0].clear_env.contains(&"GH_TOKEN".to_string()));
    assert!(cmds[0].clear_env.contains(&"GITHUB_TOKEN".to_string()));

    // 3. Default token resolution falls back from GH_TOKEN -> GITHUB_TOKEN -> `gh auth token`.
    let mock_github_token = MockTransport::new()
        .expect("mock transport")
        .with_env("GITHUB_TOKEN", "ghp_fallback_123");
    let def_auth = resolve_default_token(&mock_github_token)
        .await
        .expect("resolve GITHUB_TOKEN");
    assert_eq!(def_auth.token, "ghp_fallback_123");
    assert_eq!(def_auth.source, AuthSource::GithubTokenEnv);
}

#[tokio::test]
async fn test_mock_transport_runs_offline_against_fixtures() {
    let mock = MockTransport::new()
        .expect("create MockTransport")
        .with_http_json(
            Method::Get,
            "repos/octocat/hello",
            200,
            json!({ "full_name": "octocat/hello", "default_branch": "main" }),
        )
        .with_graphql_json(200, json!({ "data": { "viewer": { "login": "octocat" } } }));

    // Isolated temp HOME is separate from the real user HOME.
    let mock_home = mock.home_dir();
    assert!(mock_home.exists());
    if let Ok(real_home) = std::env::var("HOME") {
        assert_ne!(mock_home.to_string_lossy(), real_home);
    }

    let ssh_cfg = mock_home.join(".ssh/config");
    mock.write_file(&ssh_cfg, "Host github.com\n  User git\n")
        .await
        .expect("write inside isolated temp HOME");
    let read_back = mock.read_file(&ssh_cfg).await.expect("read back");
    assert!(read_back.contains("Host github.com"));

    // Replays REST JSON fixture offline.
    let rest_resp = mock
        .request(ApiRequest::new(Method::Get, "repos/octocat/hello"))
        .await
        .expect("replay REST fixture");
    assert_eq!(rest_resp.status, 200);
    let repo: serde_json::Value = rest_resp.json().expect("parse REST JSON");
    assert_eq!(repo["default_branch"], "main");

    // Replays GraphQL JSON fixture offline.
    let gql_resp = mock
        .graphql("query { viewer { login } }", json!({}))
        .await
        .expect("replay GraphQL fixture");
    assert_eq!(gql_resp.status, 200);
    let gql: serde_json::Value = gql_resp.json().expect("parse GraphQL JSON");
    assert_eq!(gql["data"]["viewer"]["login"], "octocat");

    // Unmatched requests fail immediately without network access.
    let missing = mock
        .request(ApiRequest::new(Method::Get, "repos/octocat/missing"))
        .await
        .expect_err("unmatched fixture should error");
    assert!(matches!(missing, TransportError::UnmatchedFixture { .. }));

    assert_eq!(mock.recorded_requests().len(), 3);
}

#[test]
fn test_transport_api_error_message_formats_json_and_fallback() {
    assert_eq!(
        api_error_message(404, r#"{"message":"Not Found"}"#),
        "Not Found"
    );
    assert_eq!(
        api_error_message(422, r#"{"message":""}"#),
        r#"{"message":""}"#
    );
    assert_eq!(api_error_message(502, "  bad gateway \n"), "bad gateway");
    assert_eq!(api_error_message(500, "   \n "), "HTTP 500");
}

#[tokio::test]
async fn test_transport_fetch_raw_repo_file_handles_content_not_found_and_error() {
    let mock = MockTransport::new()
        .expect("create MockTransport")
        .with_http_raw(
            Method::Get,
            "repos/octocat/hello/contents/README.md",
            200,
            "# hello\n",
        )
        .with_http_raw(
            Method::Get,
            "repos/octocat/hello/contents/MISSING.md",
            404,
            r#"{"message":"Not Found"}"#,
        )
        .with_http_json(
            Method::Get,
            "repos/octocat/hello/contents/FORBIDDEN.md",
            403,
            json!({ "message": "Forbidden" }),
        );

    match fetch_raw_repo_file(&mock, "octocat/hello", "README.md")
        .await
        .expect("fetch raw content")
    {
        RawFileResult::Content(body) => assert_eq!(body, "# hello\n"),
        other => panic!("expected Content, got {:?}", matches!(other, RawFileResult::NotFound)),
    }

    match fetch_raw_repo_file(&mock, "octocat/hello", "MISSING.md")
        .await
        .expect("fetch missing file")
    {
        RawFileResult::NotFound => {}
        _ => panic!("expected NotFound"),
    }

    match fetch_raw_repo_file(&mock, "octocat/hello", "FORBIDDEN.md")
        .await
        .expect("fetch forbidden file")
    {
        RawFileResult::Error(msg) => assert_eq!(msg, "Forbidden"),
        _ => panic!("expected Error"),
    }

    let recorded = mock.recorded_requests();
    assert_eq!(recorded.len(), 3);
    assert_eq!(
        recorded[0].headers.get("Accept").map(String::as_str),
        Some("application/vnd.github.raw")
    );
}
