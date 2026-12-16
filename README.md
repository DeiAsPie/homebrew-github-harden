# github-harden

[![CI](https://github.com/DeiAsPie/homebrew-github-harden/actions/workflows/ci.yml/badge.svg)](https://github.com/DeiAsPie/homebrew-github-harden/actions/workflows/ci.yml)
[![Release](https://github.com/DeiAsPie/homebrew-github-harden/actions/workflows/release.yml/badge.svg)](https://github.com/DeiAsPie/homebrew-github-harden/actions/workflows/release.yml)
[![License: AGPL-3.0-or-later](https://img.shields.io/badge/license-AGPL--3.0--or--later-blue.svg)](LICENSE)

Fast Rust CLI that audits and hardens GitHub accounts, organisations, repositories, forks, and local Git identity against security standards.

Nothing is changed before you confirm. In non-interactive runs (`--audit`, `--details`, or piped stdin), it reports findings and exits with `1` when any remain.

## What It Checks

- **Repository rulesets and merge settings**: branch and tag protection (`agent-no-force-signed`, `agent-keep-default-branch`, `agent-tags-no-move-no-delete`, `agent-required-checks`), `delete_branch_on_merge`, and keeping `allow_auto_merge` off.
- **GitHub Actions hardening**: full commit SHA pinning (`sha_pinning_required`), read-only default `GITHUB_TOKEN`, release immutability, and workflow audit.
- **Security services**: Dependabot alerts and security updates, `.github/dependabot.yml`, `SECURITY.md`, `.github/workflows/dependency-review.yml`, secret scanning, CodeQL default setup, and private vulnerability reporting.
- **Privacy guard**: opens a pull request adding `.github/workflows/privacy-guard.yml` to enforce noreply commit emails and block `write-all` permissions.
- **Local Git identity**: SSH key alignment and per-folder `includeIf` rules in `~/.gitconfig`.
- **Agent-ready output**: groups manual tasks per repository with copy-pasteable PR instructions and a verification command.

## Install

### Homebrew (macOS and Linux)

```bash
brew install DeiAsPie/github-harden/github-harden
```

Upgrade later with:

```bash
brew upgrade github-harden
```

### mise

```bash
mise use --global github:DeiAsPie/homebrew-github-harden
```

### Build from Source

```bash
cargo install --locked --git https://github.com/DeiAsPie/homebrew-github-harden.git
```

## Usage

```text
github-harden                 # interactive audit and fix across account, orgs, repos, forks
github-harden --audit         # non-interactive audit (exit 1 on findings)
github-harden --details       # detailed per-repository findings and reasons
github-harden repo OWNER/REPO # audit or harden specific repositories
github-harden org ORG         # audit or harden an organisation
github-harden account         # audit local Git/SSH identity for an account
github-harden forks           # audit forked repositories
```

## Security and Verification

- **Zero telemetry**: `github-harden` makes requests only to GitHub APIs and local `git`/`ssh`/`gh` tools.
- **Provenance**: every release tarball includes `SHA256SUMS.txt` and GitHub SLSA build provenance (`actions/attest`). Verify any downloaded archive with:
  ```bash
  gh attestation verify github-harden-*.tar.gz \
    --repo DeiAsPie/homebrew-github-harden \
    --signer-workflow DeiAsPie/homebrew-github-harden/.github/workflows/release.yml \
    --deny-self-hosted-runners
  ```
  Note: Homebrew's `HOMEBREW_VERIFY_ATTESTATIONS` only covers `homebrew/core` bottles, so third-party tap `url` tarballs must be verified with `gh attestation verify`.
- **Vulnerability reports**: see [SECURITY.md](SECURITY.md).

## Development

```bash
mise run check
```
