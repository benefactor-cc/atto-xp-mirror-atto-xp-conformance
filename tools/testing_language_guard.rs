//! AttoXP test language policy guard. Dependency-free Rust CLI and unit tests.
//! rustc --edition=2021 --test tools/testing_language_guard.rs -o guard_tests
//! rustc --edition=2021 tools/testing_language_guard.rs -o guard && ./guard --all
use std::env;
use std::fs;
use std::path::Path;
use std::process::{Command, ExitCode};

fn forbidden_extension(path: &str) -> bool {
    matches!(
        Path::new(path)
            .extension()
            .and_then(|ext| ext.to_str())
            .map(|ext| ext.to_ascii_lowercase())
            .as_deref(),
        Some("py" | "pyw" | "ipynb")
    )
}

fn owned_script(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let file = Path::new(&lower)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("");
    lower.starts_with(".github/workflows/")
        || matches!(file, "makefile" | "justfile" | "dockerfile")
        || matches!(
            Path::new(&lower).extension().and_then(|ext| ext.to_str()),
            Some("sh" | "bash" | "zsh" | "fish")
        )
}

fn python_program(token: &str) -> bool {
    let token = token.trim_matches(|c: char| {
        matches!(c, '"' | '\'' | '(' | ')' | '$' | '{' | '}' | ',' | '\\')
    });
    let cmd = token.rsplit('/').next().unwrap_or(token).to_ascii_lowercase();
    matches!(cmd.as_str(), "python" | "python2" | "python3" | "pytest" | "pip" | "pip3")
        || cmd.starts_with("python2.")
        || cmd.starts_with("python3.")
        || cmd.starts_with("pytest-")
}

fn python_shell_command(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('#')
        || trimmed.starts_with("name:")
        || trimmed.starts_with("- name:")
        || trimmed.starts_with("description:")
        || trimmed.starts_with("uses:")
        || trimmed.starts_with("- uses:")
    {
        return false;
    }
    let run = trimmed.trim_start_matches("- ").trim();
    let run = run.strip_prefix("run:").unwrap_or(run).trim();
    for command in run.split([';', '|', '&']) {
        let mut words = command.split_whitespace().peekable();
        while let Some(first) = words.peek().copied() {
            if matches!(first, "env" | "sudo" | "exec" | "command" | "time" | "nohup")
                || (first.contains('=') && !first.starts_with('-'))
            {
                words.next();
            } else {
                break;
            }
        }
        let first = words.next().unwrap_or("");
        if python_program(first) {
            return true;
        }
        if first == "uv" && words.next() == Some("run") && words.next().is_some_and(python_program) {
            return true;
        }
    }
    false
}

fn violations(path: &str, contents: &str) -> Vec<String> {
    let mut out = Vec::new();
    if forbidden_extension(path) {
        out.push(format!("{path}: Python-owned source/notebook forbidden; port to Rust"));
    }
    if !owned_script(path) {
        return out;
    }
    if contents
        .lines()
        .next()
        .is_some_and(|line| line.trim_start().starts_with("#!")
            && line.to_ascii_lowercase().contains("python"))
    {
        out.push(format!("{path}: Python shebang forbidden; use a Rust tool"));
    }
    for (index, line) in contents.lines().enumerate() {
        if python_shell_command(line) {
            out.push(format!(
                "{path}:{}: Python invocation in CI/script; port to Rust",
                index + 1
            ));
        }
    }
    out
}

fn tracked_files() -> Result<Vec<String>, String> {
    let output = Command::new("git")
        .args(["ls-files", "--cached", "-z"])
        .output()
        .map_err(|error| format!("git ls-files failed: {error}"))?;
    if !output.status.success() {
        return Err("git ls-files returned failure (not a valid checkout?)".into());
    }
    let mut files = Vec::new();
    for filename in output.stdout.split(|byte| *byte == 0) {
        if filename.is_empty() {
            continue;
        }
        files.push(
            String::from_utf8(filename.to_vec())
                .map_err(|_| "non-UTF-8 tracked filename cannot be audited".to_owned())?,
        );
    }
    if files.is_empty() {
        return Err("empty tracked-file list: refusing vacuous PASS".into());
    }
    Ok(files)
}

fn run() -> Result<(), String> {
    let args: Vec<_> = env::args().skip(1).collect();
    if args.len() != 1 || args[0] != "--all" {
        return Err("usage: testing_language_guard --all".into());
    }
    let mut checked = 0_usize;
    let mut rejected = Vec::new();
    for path in tracked_files()? {
        checked += 1;
        if forbidden_extension(&path) {
            rejected.extend(violations(&path, ""));
            continue;
        }
        if !owned_script(&path) {
            continue;
        }
        let metadata = fs::symlink_metadata(&path)
            .map_err(|err| format!("{path}: cannot inspect tracked file: {err}"))?;
        if !metadata.file_type().is_file() {
            return Err(format!("{path}: script must be a regular file, not a symlink"));
        }
        let contents = fs::read_to_string(&path)
            .map_err(|err| format!("{path}: cannot read script as UTF-8: {err}"))?;
        rejected.extend(violations(&path, &contents));
    }
    if !rejected.is_empty() {
        return Err(format!(
            "Rust-over-Python test policy denied ({} tracked files):\n{}",
            checked,
            rejected.join("\n")
        ));
    }
    println!("ATTOXP_RUST_TESTING_POLICY_PASS tracked_files={checked} scope=host-policy-only");
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn denies_python_sources_case_insensitively() {
        for path in [
            "tests/protocol_test.py",
            "tools/MIRROR_GUARD.PY",
            "scripts/run_tests.pyw",
            "tests/reference.ipynb",
        ] {
            assert!(!violations(path, "").is_empty(), "accepted {path}");
        }
    }

    #[test]
    fn permits_rust_and_existing_non_python_target_harnesses() {
        for path in [
            "tools/mirror_guard.rs",
            "tests/guard_test.rs",
            "tests/native/guest_abi_test.c",
            "tests/legacy_reference.test.mjs",
        ] {
            assert!(violations(path, "").is_empty(), "denied {path}");
        }
    }

    #[test]
    fn rejects_python_shebang_in_renamed_shell_script() {
        assert!(!violations("tools/check.sh", "#!/usr/bin/env python3\nprint(1)\n").is_empty());
    }

    #[test]
    fn rejects_python_ci_and_shell_invocations() {
        for command in [
            "run: python3 -m unittest tests/",
            "        python -m pytest tests/",
            "run: cargo test && python3 tests/mirror_guard.py",
            "sudo python3 ./ci/test.py",
            "env PYTHONPATH=src python3 tests/run.py",
            "uv run python3 tests/check.py",
            "pytest -q tests",
            "pip install pytest",
        ] {
            assert!(
                python_shell_command(command),
                "missed Python command: {command}"
            );
        }
    }

    #[test]
    fn allows_comments_descriptions_and_rust_commands() {
        for command in [
            "# python3 test.py (not a command)",
            "- name: Do not use Python for tests",
            "name: Python replacement policy",
            "run: cargo test --locked",
            "rustc --test tools/testing_language_guard.rs",
            "echo python3 is forbidden",
            "node --test tests/*.test.mjs",
        ] {
            assert!(!python_shell_command(command), "false positive: {command}");
        }
    }

    #[test]
    fn checks_only_project_owned_executable_ci_scripts() {
        assert!(violations("docs/RUST_TESTING_POLICY.md", "python3 foo.py").is_empty());
        assert!(
            !violations(".github/workflows/python.yml", "run: python3 tests/test.py").is_empty()
        );
        assert!(
            !violations("ci/runner.sh", "#!/bin/sh\npython3 tests/run.py\n").is_empty()
        );
    }
}
