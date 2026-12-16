use serde_yaml::Value;

fn load_ci_workflow() -> (String, Value) {
    let raw = std::fs::read_to_string(".github/workflows/ci.yml")
        .expect("should read .github/workflows/ci.yml");
    let doc: Value = serde_yaml::from_str(&raw).expect("ci.yml should be valid YAML");
    (raw, doc)
}

fn is_40_hex(s: &str) -> bool {
    s.len() == 40 && s.chars().all(|c| c.is_ascii_hexdigit())
}

#[test]
fn ci_workflow_pins_all_actions_and_setup_homebrew_to_full_commit_shas() {
    let (raw, doc) = load_ci_workflow();
    let jobs = doc["jobs"]
        .as_mapping()
        .expect("ci.yml should define a jobs mapping");

    let mut found_setup_homebrew = false;

    for (_job_name, job) in jobs {
        let steps = job["steps"]
            .as_sequence()
            .expect("each job should define steps");
        for step in steps {
            if let Some(uses) = step["uses"].as_str() {
                let (_action, sha) = uses
                    .split_once('@')
                    .unwrap_or_else(|| panic!("action reference must be pinned with @: {uses}"));
                assert!(
                    is_40_hex(sha),
                    "action reference must use a 40-char commit SHA: {uses}"
                );
                if uses
                    == "Homebrew/actions/setup-homebrew@0b16b605ebbe8881267b416ec353d8c56db035f2"
                {
                    found_setup_homebrew = true;
                }
            }
        }
    }

    assert!(
        found_setup_homebrew,
        "ci.yml must use Homebrew/actions/setup-homebrew pinned to 0b16b605ebbe8881267b416ec353d8c56db035f2"
    );
    assert!(
        raw.lines().any(|line| {
            line.contains(
                "Homebrew/actions/setup-homebrew@0b16b605ebbe8881267b416ec353d8c56db035f2",
            ) && line.contains("# 2026.12.16.1")
        }),
        "setup-homebrew uses line must include version comment # 2026.12.16.1"
    );
}

#[test]
fn formula_check_runs_style_audit_install_and_test_on_ubuntu() {
    let (_raw, doc) = load_ci_workflow();
    let job = &doc["jobs"]["formula-check"];
    assert_eq!(
        job["runs-on"].as_str(),
        Some("ubuntu-latest"),
        "formula-check must run on ubuntu-latest"
    );

    let steps = job["steps"]
        .as_sequence()
        .expect("formula-check must define steps");

    let has_setup_id = steps.iter().any(|step| {
        step["uses"]
            .as_str()
            .is_some_and(|u| u.starts_with("Homebrew/actions/setup-homebrew@"))
            && step["id"].as_str() == Some("setup-homebrew")
    });
    assert!(
        has_setup_id,
        "formula-check must set id: setup-homebrew on setup-homebrew step"
    );

    let run_scripts: Vec<&str> = steps
        .iter()
        .filter_map(|step| step["run"].as_str())
        .collect();
    let combined_runs = run_scripts.join("\n");

    for required_cmd in [
        "brew style --formula",
        "brew audit --strict --os=all --arch=all",
        "brew install --formula",
        "brew test",
    ] {
        assert!(
            combined_runs.contains(required_cmd),
            "formula-check must run `{required_cmd}`"
        );
    }
}

#[test]
fn formula_check_is_path_gated_to_skip_non_formula_prs() {
    let (_raw, doc) = load_ci_workflow();

    assert!(
        doc["on"]["pull_request"]["paths"].is_null(),
        "workflow-level pull_request.paths must not be set so Rust checks still run on all PRs"
    );

    let changes = &doc["jobs"]["changes"];
    assert!(
        changes.is_mapping(),
        "ci.yml must define a changes job for path gating"
    );
    assert_eq!(
        changes["runs-on"].as_str(),
        Some("ubuntu-latest"),
        "changes job must run on ubuntu-latest"
    );
    assert!(
        changes["outputs"]["formula"].as_str().is_some(),
        "changes job must expose a formula output"
    );

    let changes_runs: String = changes["steps"]
        .as_sequence()
        .expect("changes job must define steps")
        .iter()
        .filter_map(|step| step["run"].as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        changes_runs.contains("Formula/") && changes_runs.contains(".github/workflows/"),
        "changes job must gate on both Formula/ and .github/workflows/ paths"
    );

    let formula_check = &doc["jobs"]["formula-check"];
    let needs_changes = formula_check["needs"].as_str() == Some("changes")
        || formula_check["needs"]
            .as_sequence()
            .is_some_and(|seq| seq.iter().any(|v| v.as_str() == Some("changes")));
    assert!(needs_changes, "formula-check must declare needs: changes");
    assert_eq!(
        formula_check["if"].as_str(),
        Some("needs.changes.outputs.formula == 'true'"),
        "formula-check must skip when needs.changes.outputs.formula != 'true'"
    );
}
