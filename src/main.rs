use std::io;
use std::process::ExitCode;

use github_harden::app::run_app;
use github_harden::cli::parse_args;
use github_harden::transport::LiveTransport;

#[tokio::main]
async fn main() -> ExitCode {
    let mode = match parse_args(std::env::args_os()) {
        Ok(mode) => mode,
        Err((usage, code)) => {
            eprintln!("{usage}");
            return ExitCode::from(code as u8);
        }
    };

    let transport = match LiveTransport::builder().build() {
        Ok(t) => t,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(1);
        }
    };

    let mut out = io::stdout();
    let mut err = io::stderr();
    match run_app(&transport, mode, &mut out, &mut err).await {
        Ok(code) => ExitCode::from(code as u8),
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}
