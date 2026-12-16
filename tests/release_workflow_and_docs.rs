use std::fs;
use std::path::PathBuf;

use serde_yaml::Value;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read_release_workflow() -> (String, Value) {
    let path = repo_root().join(".github/workflows/release.yml");
    let raw = fs::read_to_string(&path).expect("read .github/workflows/release.yml");
    let yaml: Value = serde_yaml::from_str(&raw).expect("parse .github/workflows/release.yml");
    (raw, yaml)
}

#[test]
fn test_build_job_attests_each_target_tarball_with_pinned_actions_attest() {
    let (raw, yaml) = read_release_workflow();

    let build_steps = yaml["jobs"]["build"]["steps"]
        .as_sequence()
        .expect("build job steps must be a sequence");

    let attest_step = build_steps
        .iter()
        .find(|step| {
            step["uses"]
                .as_str()
                .is_some_and(|uses| uses.starts_with("actions/attest@"))
        })
        .expect("build job must have an actions/attest step");

    let uses = attest_step["uses"].as_str().unwrap();
    let sha = uses
        .strip_prefix("actions/attest@")
        .expect("uses must start with actions/attest@");
    assert_eq!(sha.len(), 40, "actions/attest must be pinned to a 40-char SHA");
    assert!(
        sha.chars().all(|c| c.is_ascii_hexdigit()),
        "actions/attest ref must be a hex SHA"
    );

    assert!(
        raw.lines()
            .any(|line| line.contains(uses) && line.contains("# v")),
        "actions/attest line must include a version comment"
    );

    let subject_path = attest_step["with"]["subject-path"]
        .as_str()
        .expect("attest step must set with.subject-path");
    assert_eq!(
        subject_path,
        "dist/github-harden-${{ needs.prepare.outputs.tag }}-${{ matrix.target }}.tar.gz"
    );
    assert!(
        attest_step["with"]["subject-checksums"].is_null(),
        "attest step must not use subject-checksums"
    );

    let release_steps = yaml["jobs"]["release"]["steps"]
        .as_sequence()
        .expect("release job steps must be a sequence");
    assert!(
        !release_steps.iter().any(|step| {
            step["uses"].as_str().is_some_and(|uses| {
                uses.starts_with("actions/attest@")
                    || uses.starts_with("actions/attest-build-provenance@")
            })
        }),
        "release job must not run attestation"
    );
}

#[test]
fn test_attestation_permissions_scoped_strictly_to_build_job() {
    let (_raw, yaml) = read_release_workflow();

    let root_perms = &yaml["permissions"];
    assert_ne!(root_perms.as_str(), Some("write-all"));
    assert!(
        root_perms["id-token"].is_null(),
        "workflow root permissions must not grant id-token"
    );
    assert!(
        root_perms["attestations"].is_null(),
        "workflow root permissions must not grant attestations"
    );

    let jobs = yaml["jobs"].as_mapping().expect("jobs must be a mapping");
    let build_perms = &jobs["build"]["permissions"];
    assert_eq!(build_perms["id-token"].as_str(), Some("write"));
    assert_eq!(build_perms["attestations"].as_str(), Some("write"));

    for (job_name, job_val) in jobs {
        let name = job_name.as_str().unwrap_or_default();
        if name == "build" {
            continue;
        }
        let perms = &job_val["permissions"];
        assert!(
            perms["id-token"].is_null(),
            "job {name} must not have id-token permission"
        );
        assert!(
            perms["attestations"].is_null(),
            "job {name} must not have attestations permission"
        );
    }
}

#[test]
fn test_readme_documents_gh_attestation_verify_and_homebrew_limitation() {
    let readme = fs::read_to_string(repo_root().join("README.md")).expect("read README.md");

    assert!(
        readme.contains("gh attestation verify"),
        "README.md must document gh attestation verify"
    );
    assert!(
        readme.contains("--repo DeiAsPie/homebrew-github-harden"),
        "README.md must include --repo DeiAsPie/homebrew-github-harden"
    );
    assert!(
        readme.contains("--signer-workflow DeiAsPie/homebrew-github-harden/.github/workflows/release.yml"),
        "README.md must include --signer-workflow"
    );
    assert!(
        readme.contains("--deny-self-hosted-runners"),
        "README.md must include --deny-self-hosted-runners"
    );
    assert!(
        readme.contains("HOMEBREW_VERIFY_ATTESTATIONS"),
        "README.md must mention HOMEBREW_VERIFY_ATTESTATIONS"
    );
    assert!(
        readme.contains("homebrew/core"),
        "README.md must note that HOMEBREW_VERIFY_ATTESTATIONS only covers homebrew/core bottles"
    );
    assert!(
        readme.contains("actions/attest") && !readme.contains("actions/attest-build-provenance"),
        "README.md must reference actions/attest instead of actions/attest-build-provenance"
    );
}
