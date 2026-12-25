//! Dependency-free AttoLang .atto source integrity/admission smoke test.
//! Source hygiene only: does not parse or execute AttoLang and cannot replace
//! native ABI, compiled guest, signed device or independent provenance checks.
use std::fs;
use std::path::Path;
use std::process::{Command, ExitCode};

const MAX_ATTO_SOURCE_BYTES: usize = 1024 * 1024;

fn check_atto_bytes(path: &str, data: &[u8]) -> Result<(), String> {
    if data.is_empty() {
        return Err(format!("{path}: empty .atto source"));
    }
    if data.len() > MAX_ATTO_SOURCE_BYTES {
        return Err(format!("{path}: .atto source exceeds 1 MiB"));
    }
    if data.starts_with(&[0xef, 0xbb, 0xbf]) {
        return Err(format!("{path}: UTF-8 BOM forbidden"));
    }
    std::str::from_utf8(data).map_err(|_| format!("{path}: invalid UTF-8"))?;
    if data.iter().any(|&b| {
        (b < 0x20 && !matches!(b, b'\n' | b'\r' | b'\t')) || b == 0x7f
    }) {
        return Err(format!("{path}: forbidden source control byte"));
    }
    Ok(())
}

fn tracked_atto_paths() -> Result<Vec<String>, String> {
    let output = Command::new("git")
        .args(["ls-files", "-z", "--cached"])
        .output()
        .map_err(|e| format!("cannot list tracked Git sources: {e}"))?;
    if !output.status.success() {
        return Err("git ls-files failed; no trusted checkout".into());
    }
    let mut sources = Vec::new();
    for raw in output.stdout.split(|&b| b == 0).filter(|p| !p.is_empty()) {
        let path = std::str::from_utf8(raw)
            .map_err(|_| "tracked path is not UTF-8".to_owned())?;
        if path.to_ascii_lowercase().ends_with(".atto") {
            sources.push(path.to_owned());
        }
    }
    if sources.is_empty() {
        return Err("no tracked .atto files; refuse vacuous source admission".into());
    }
    Ok(sources)
}

fn scan() -> Result<(), String> {
    let mut count = 0;
    for path in tracked_atto_paths()? {
        let kind = fs::symlink_metadata(Path::new(&path))
            .map_err(|e| format!("{path}: cannot inspect source: {e}"))?;
        if !kind.file_type().is_file() {
            return Err(format!("{path}: tracked .atto must be a regular file"));
        }
        let bytes = fs::read(&path).map_err(|e| format!("{path}: cannot read source: {e}"))?;
        check_atto_bytes(&path, &bytes)?;
        count += 1;
    }
    println!("ATTOXP_ATTO_SOURCE_ADMISSION_PASS tracked_atto_files={count} class=HOST_SOURCE_ONLY");
    Ok(())
}

fn main() -> ExitCode {
    if std::env::args().skip(1).collect::<Vec<_>>() != ["--all"] {
        eprintln!("usage: atto_source_admission --all");
        return ExitCode::FAILURE;
    }
    match scan() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("ATTOXP_ATTO_SOURCE_ADMISSION_DENY {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn nonempty_utf8_sources_admit() {
        for source in ["define module Test\nend\n", "// empty body allowed\n", "let π = 3;\n"] {
            assert!(check_atto_bytes("example.atto", source.as_bytes()).is_ok());
        }
    }
    #[test]
    fn empty_source_is_denied() {
        assert!(check_atto_bytes("x.atto", b"").is_err());
    }
    #[test]
    fn utf8_bom_is_denied() {
        assert!(check_atto_bytes("x.atto", b"\xef\xbb\xbflet x = 1;").is_err());
    }
    #[test]
    fn malformed_utf8_is_denied() {
        assert!(check_atto_bytes("x.atto", &[0xff, 0xfe]).is_err());
    }
    #[test]
    fn nul_and_other_control_bytes_are_denied() {
        for bad in [0, 1, 8, 11, 12, 0x1f, 0x7f] {
            assert!(check_atto_bytes("x.atto", &[b'x', bad]).is_err());
        }
    }
    #[test]
    fn utf8_with_normal_newlines_and_tabs_admits() {
        assert!(check_atto_bytes("x.atto", b"\tlet x = 1;\r\n").is_ok());
    }
    #[test]
    fn oversized_source_denied_at_boundary() {
        assert!(check_atto_bytes("x.atto", &vec![b'x'; MAX_ATTO_SOURCE_BYTES]).is_ok());
        assert!(check_atto_bytes("x.atto", &vec![b'x'; MAX_ATTO_SOURCE_BYTES + 1]).is_err());
    }
}
