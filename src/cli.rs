use clap::{Args, Parser, Subcommand};

pub const USAGE_TEXT: &str = "\
usage: github-harden
         audit the account, your organisations, repositories and forks; show what is not at the
         standard; fix it after you accept. Without a terminal it only reports (exit 1: findings).
       github-harden --audit
         non-interactive audit (exit 1: findings)
       github-harden --details
         the same audit; the findings per repository, each with its reason
       Only one part:
       github-harden repo [OWNER/REPO...]
       github-harden repo --all [--forks]
       github-harden org [ORG...]
       github-harden account
       github-harden forks

The privacy guard workflow goes in with a pull request: merge it, then run again.
Two account settings have no API: the audit names them and you set them by hand.";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandMode {
    Help,
    Version,
    Audit {
        details: bool,
        non_interactive: bool,
    },
    Repo {
        details: bool,
        all: bool,
        forks: bool,
        repos: Vec<String>,
    },
    Org {
        details: bool,
        orgs: Vec<String>,
    },
    Account {
        details: bool,
    },
    Forks {
        details: bool,
    },
}

#[derive(Debug, Parser)]
#[command(
    name = "github-harden",
    disable_help_flag = true,
    disable_help_subcommand = true,
    no_binary_name = false
)]
struct RawCli {
    #[arg(short = 'h', long = "help", global = true)]
    help: bool,

    #[arg(short = 'V', long = "version", global = true)]
    version: bool,

    #[arg(long = "details", global = true)]
    details: bool,

    #[arg(long = "audit", global = true)]
    audit: bool,

    #[command(subcommand)]
    command: Option<RawSubcommand>,
}

#[derive(Debug, Subcommand)]
enum RawSubcommand {
    Repo(RepoArgs),
    Org(OrgArgs),
    Account,
    Forks,
}

#[derive(Debug, Args)]
struct RepoArgs {
    #[arg(long = "all")]
    all: bool,

    #[arg(long = "forks")]
    forks: bool,

    #[arg(value_name = "OWNER/REPO")]
    repos: Vec<String>,
}

#[derive(Debug, Args)]
struct OrgArgs {
    #[arg(value_name = "ORG")]
    orgs: Vec<String>,
}

/// Parse CLI arguments into a `CommandMode`, returning exit code 2 on invalid flags/arguments.
pub fn parse_args<I, S>(args: I) -> Result<CommandMode, (String, i32)>
where
    I: IntoIterator<Item = S>,
    S: Into<std::ffi::OsString> + Clone,
{
    let parsed = RawCli::try_parse_from(args).map_err(|_| (USAGE_TEXT.to_string(), 2))?;

    if parsed.help {
        return Ok(CommandMode::Help);
    }

    if parsed.version {
        return Ok(CommandMode::Version);
    }

    let details = parsed.details;
    match parsed.command {
        None => Ok(CommandMode::Audit {
            details,
            non_interactive: parsed.audit,
        }),
        Some(RawSubcommand::Repo(repo_args)) => {
            if parsed.audit {
                return Err((USAGE_TEXT.to_string(), 2));
            }
            if repo_args.forks && !repo_args.all {
                return Err((USAGE_TEXT.to_string(), 2));
            }
            Ok(CommandMode::Repo {
                details,
                all: repo_args.all,
                forks: repo_args.forks,
                repos: repo_args.repos,
            })
        }
        Some(RawSubcommand::Org(org_args)) => {
            if parsed.audit {
                return Err((USAGE_TEXT.to_string(), 2));
            }
            Ok(CommandMode::Org {
                details,
                orgs: org_args.orgs,
            })
        }
        Some(RawSubcommand::Account) => {
            if parsed.audit {
                return Err((USAGE_TEXT.to_string(), 2));
            }
            Ok(CommandMode::Account { details })
        }
        Some(RawSubcommand::Forks) => {
            if parsed.audit {
                return Err((USAGE_TEXT.to_string(), 2));
            }
            Ok(CommandMode::Forks { details })
        }
    }
}
