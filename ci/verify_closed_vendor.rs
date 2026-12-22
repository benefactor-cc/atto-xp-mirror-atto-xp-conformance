//! Fail-closed, **offline** AttoXP vendor tree closure and byte integrity.
//!
//! Rust port of `ci/verify_closed_vendor.py` (Rust-over-Python test policy).
//! Validates a vendored snapshot's internal lock, inventory, and byte
//! integrity. It does NOT authenticate that the lock's commit matches GitHub.
//! Dependency-free: `rustc --edition=2021 ci/verify_closed_vendor.rs -o verify`
//! Tests: `rustc --edition=2021 --test ci/verify_closed_vendor.rs -o tests`
use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buflen: usize,
    total: u64,
}
const K256: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];
impl Sha256 {
    fn new() -> Self {
        Self {
            state: [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19],
            buf: [0; 64], buflen: 0, total: 0,
        }
    }
    fn block(&mut self, block: &[u8]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([block[i * 4], block[i * 4 + 1], block[i * 4 + 2], block[i * 4 + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(K256[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g; g = f; f = e; e = d.wrapping_add(t1); d = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        self.state = [
            self.state[0].wrapping_add(a), self.state[1].wrapping_add(b), self.state[2].wrapping_add(c),
            self.state[3].wrapping_add(d), self.state[4].wrapping_add(e), self.state[5].wrapping_add(f),
            self.state[6].wrapping_add(g), self.state[7].wrapping_add(h),
        ];
    }
    fn update(&mut self, mut data: &[u8]) {
        self.total = self.total.wrapping_add(data.len() as u64);
        if self.buflen > 0 {
            let need = 64 - self.buflen;
            let take = need.min(data.len());
            self.buf[self.buflen..self.buflen + take].copy_from_slice(&data[..take]);
            self.buflen += take;
            data = &data[take..];
            if self.buflen == 64 {
                let block = self.buf;
                self.block(&block);
                self.buflen = 0;
            }
        }
        while data.len() >= 64 {
            self.block(&data[..64]);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buflen = data.len();
        }
    }
    fn finalize(mut self) -> [u8; 32] {
        let bitlen = self.total.wrapping_mul(8);
        self.update(&[0x80]);
        while self.buflen != 56 {
            self.update(&[0]);
        }
        // update() above advanced total; restore length field from bitlen.
        let mut lenbuf = [0u8; 8];
        lenbuf.copy_from_slice(&bitlen.to_be_bytes());
        // Feed length bytes directly without touching total.
        let mut i = 0;
        while i < 8 {
            if self.buflen == 64 {
                let block = self.buf;
                self.block(&block);
                self.buflen = 0;
            }
            self.buf[self.buflen] = lenbuf[i];
            self.buflen += 1;
            i += 1;
        }
        let block = self.buf;
        self.block(&block);
        let mut out = [0u8; 32];
        for (j, word) in self.state.iter().enumerate() {
            out[j * 4..j * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
#[allow(dead_code)]
fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex(&h.finalize())
}

fn fail<T>(msg: impl Into<String>) -> Result<T, String> { Err(msg.into()) }

fn is_repo(s: &str) -> bool {
    let rest = match s.strip_prefix("atto-xp-") { Some(r) => r, None => return false };
    !rest.is_empty() && rest.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}
fn is_sha40(s: &str) -> bool { s.len() == 40 && s.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()) }
fn is_sha64(s: &str) -> bool { s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()) }
fn segment_ok(s: &str) -> bool {
    let mut chars = s.chars();
    match chars.next() { Some(c) if c.is_ascii_alphanumeric() => {}, _ => return false }
    chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}
fn path_ok(path: &str) -> bool {
    !path.is_empty() && !path.starts_with('/') && path.split('/').all(|p| segment_ok(p) && p != "." && p != "..")
}

fn lines(path: &Path) -> Result<Vec<String>, String> {
    let md = fs::symlink_metadata(path).map_err(|_| "vendor metadata missing or symlinked".to_string())?;
    if md.file_type().is_symlink() || !md.is_file() { return fail("vendor metadata missing or symlinked"); }
    let raw = fs::read(path).map_err(|_| "vendor metadata missing or symlinked".to_string())?;
    let maximum = 128 * 1024;
    if raw.is_empty() || raw.len() > maximum || !raw.ends_with(b"\n") || raw.contains(&b'\r') {
        return fail("invalid vendor metadata length/line ending");
    }
    let text = std::str::from_utf8(&raw).map_err(|_| "vendor metadata is not ASCII".to_string())?;
    Ok(text.split('\n').filter(|l| !l.is_empty()).map(|l| l.to_string()).collect())
}

fn verify(root: &Path) -> Result<(usize, usize), String> {
    let md = fs::symlink_metadata(root).map_err(|_| "invalid vendor root".to_string())?;
    if md.file_type().is_symlink() || !md.is_dir() { return fail("invalid vendor root"); }
    let mut locked: Vec<(String, String)> = Vec::new();
    for line in lines(&root.join("vendor.lock"))? {
        let parts: Vec<&str> = line.split(' ').collect();
        if parts.len() != 2 || !is_repo(parts[0]) || !is_sha40(parts[1]) || locked.iter().any(|(k, _)| *k == parts[0]) {
            return fail("malformed or duplicate pinned source commit");
        }
        locked.push((parts[0].to_string(), parts[1].to_string()));
    }
    let mut inventory: Vec<String> = Vec::new();
    for line in lines(&root.join("vendor.txt"))? {
        let parts: Vec<&str> = line.split(' ').collect();
        if parts.len() != 2 || !is_repo(parts[0]) || !path_ok(parts[1]) { return fail("malformed/unsafe vendor inventory path"); }
        let rel = format!("{}/{}", parts[0], parts[1]);
        if inventory.contains(&rel) { return fail("duplicate vendor inventory path"); }
        inventory.push(rel);
    }
    if inventory.is_empty() || inventory.len() > 512 { return fail("invalid vendored file quota"); }
    let mut repos: BTreeSet<&str> = BTreeSet::new();
    for item in &inventory { repos.insert(item.split('/').next().unwrap()); }
    let locked_repos: BTreeSet<&str> = locked.iter().map(|(k, _)| k.as_str()).collect();
    if locked_repos != repos { return fail("vendor lock repository mismatch"); }
    let mut expected: Vec<(String, String)> = Vec::new();
    for line in lines(&root.join("SHA256SUMS"))? {
        let parts: Vec<&str> = line.split("  ").collect();
        if parts.len() != 2 || !is_sha64(parts[0]) { return fail("malformed vendor SHA256SUMS"); }
        if !path_ok(parts[1]) || expected.iter().any(|(_, p)| *p == parts[1]) { return fail("duplicated or unsafe SHA256SUMS path"); }
        expected.push((parts[1].to_string(), parts[0].to_string()));
    }
    if expected.iter().map(|(p, _)| p.clone()).collect::<Vec<_>>() != inventory {
        return fail("vendor inventory and SHA256SUMS differ in path or order");
    }
    // Walk the tree (no following symlinks).
    let mut actual: BTreeSet<String> = BTreeSet::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let path = entry.path();
            let rel = path.strip_prefix(root).unwrap().to_string_lossy().replace('\\', "/");
            let md = fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
            if md.file_type().is_symlink() { return fail(format!("vendored symlink forbidden: {rel}")); }
            if md.is_dir() { stack.push(path); continue; }
            if !md.is_file() { return fail(format!("non-regular vendor entry: {rel}")); }
            actual.insert(rel);
        }
    }
    let mut listed: BTreeSet<String> = expected.iter().map(|(p, _)| p.clone()).collect();
    for m in ["SHA256SUMS", "vendor.txt", "vendor.lock"] { listed.insert(m.to_string()); }
    if actual != listed {
        let mut diff: Vec<String> = actual.symmetric_difference(&listed).cloned().collect();
        diff.sort();
        return fail(format!("unlisted or missing vendored source: {:?}", diff));
    }
    for (name, digest) in &expected {
        let file = root.join(name);
        let data = fs::read(&file).map_err(|e| e.to_string())?;
        if data.len() > 8 * 1024 * 1024 { return fail("oversized vendored file"); }
        if sha256_hex(&data) != *digest { return fail(format!("vendored file digest mismatch: {name}")); }
    }
    Ok((inventory.len(), locked.len()))
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() != 2 {
        eprintln!("usage: verify_closed_vendor vendor/attoxp");
        return ExitCode::from(2);
    }
    match verify(Path::new(&args[1])) {
        Ok((files, repos)) => {
            println!("ATTOXP_VENDOR_CLOSURE_HOST_ONLY=PASS files={files} repos={repos}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("ATTOXP_VENDOR_CLOSURE=DENIED: {e}");
            ExitCode::from(3)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    fn root() -> PathBuf { env::current_dir().unwrap().join("vendor/attoxp") }
    fn copy_tree(src: &Path, dst: &Path) {
        fs::create_dir_all(dst).unwrap();
        for entry in fs::read_dir(src).unwrap() {
            let entry = entry.unwrap(); let p = entry.path();
            if p.is_dir() { copy_tree(&p, &dst.join(entry.file_name())); }
            else { fs::copy(&p, dst.join(entry.file_name())).unwrap(); }
        }
    }
    fn fresh_copy() -> (TempfileGuard, PathBuf) {
        let dir = env::temp_dir().join(format!("attoxp-vendor-test-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let copy = dir.join("vendor");
        copy_tree(&root(), &copy);
        (TempfileGuard(dir), copy)
    }
    struct TempfileGuard(PathBuf);
    impl Drop for TempfileGuard { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }
    fn denied(copy: &Path, fragment: &str) {
        let err = verify(copy).unwrap_err();
        assert!(err.contains(fragment), "expected denial containing {fragment:?}, got {err:?}");
    }
    #[test] fn actual_committed_vendor_is_closed() {
        assert_eq!(verify(&root()).unwrap(), (19, 4));
        let (_g, copy) = fresh_copy(); assert_eq!(verify(&copy).unwrap(), (19, 4));
    }
    #[test] fn extra_unmanifested_native_c_cannot_hide() {
        let (_g, copy) = fresh_copy();
        fs::write(copy.join("atto-xp-abi/native/unreviewed.c"), "int injected(void) { return 1; }\n").unwrap();
        denied(&copy, "unlisted or missing");
    }
    #[test] fn extra_unmanifested_llvm_cannot_hide() {
        let (_g, copy) = fresh_copy();
        fs::write(copy.join("atto-xp-examples/guest/unreviewed.ll"), "define i32 @main() { ret i32 0 }\n").unwrap();
        denied(&copy, "unlisted or missing");
    }
    #[test] fn missing_and_tampered_source_denied() {
        let (_g, copy) = fresh_copy();
        let p = copy.join("atto-xp-abi/native/attoxp_wire.c");
        fs::remove_file(&p).unwrap(); denied(&copy, "unlisted or missing");
        fs::copy(root().join("atto-xp-abi/native/attoxp_wire.c"), &p).unwrap();
        let mut data = fs::read(&p).unwrap(); data.push(b'\n'); fs::write(&p, data).unwrap();
        denied(&copy, "digest mismatch");
    }
    #[test] fn duplicate_and_traversal_in_inventory_denied() {
        let (_g, copy) = fresh_copy();
        let manifest = copy.join("vendor.txt");
        let original = fs::read_to_string(&manifest).unwrap();
        fs::write(&manifest, format!("{}{}\n", original, original.lines().next().unwrap())).unwrap();
        denied(&copy, "duplicate vendor inventory");
        fs::write(&manifest, original.replace("include/attoxp_guest_abi_v1.h", "../outside.h")).unwrap();
        denied(&copy, "unsafe vendor inventory");
    }
    #[test] fn duplicate_lock_or_wrong_sha_denied() {
        let (_g, copy) = fresh_copy();
        let f = copy.join("vendor.lock");
        let old = fs::read_to_string(&f).unwrap();
        fs::write(&f, format!("{}{}\n", old, old.lines().next().unwrap())).unwrap();
        denied(&copy, "duplicate pinned source");
        let first = old.lines().next().unwrap().to_string();
        let name = first.split(' ').next().unwrap();
        assert_eq!(first.split(' ').nth(1).unwrap().len(), 40);
        fs::write(&f, old.replace(&first, &format!("{} {}", name, "x".repeat(40)))).unwrap();
        denied(&copy, "malformed or duplicate");
    }
    #[test] fn manifest_missing_entry_denied() {
        let (_g, copy) = fresh_copy();
        let f = copy.join("SHA256SUMS");
        let binding = fs::read_to_string(&f).unwrap();
        let lines: Vec<&str> = binding.lines().collect();
        fs::write(&f, format!("{}\n", lines[..lines.len() - 1].join("\n"))).unwrap();
        denied(&copy, "inventory and SHA256SUMS differ");
    }
    #[test] fn manifest_extra_bytes_denied() {
        let (_g, copy) = fresh_copy();
        let f = copy.join("SHA256SUMS");
        fs::write(&f, format!("{}{}  atto-xp-abi/native/evil.c\n", fs::read_to_string(&f).unwrap(), "0".repeat(64))).unwrap();
        denied(&copy, "inventory and SHA256SUMS differ");
    }
    #[test] fn symlink_vendor_entry_denied() {
        let (_g, copy) = fresh_copy();
        std::os::unix::fs::symlink("attoxp_wire.c", copy.join("atto-xp-abi/native/evil-link.c")).unwrap();
        denied(&copy, "symlink");
    }
    #[test] fn metadata_byte_limit_and_noncanonical_line_endings() {
        let (_g, copy) = fresh_copy();
        let lock = copy.join("vendor.lock");
        let original = fs::read(&lock).unwrap();
        fs::write(&lock, original.iter().flat_map(|&b| if b == b'\n' { vec![b'\r', b'\n'] } else { vec![b] }).collect::<Vec<u8>>()).unwrap();
        denied(&copy, "invalid vendor metadata");
        let mut big = vec![b'x'; 128 * 1024 + 1]; big.push(b'\n');
        fs::write(&lock, big).unwrap();
        denied(&copy, "invalid vendor metadata");
    }
    #[test] fn unexpected_metadata_denied() {
        let (_g, copy) = fresh_copy();
        fs::write(copy.join("README.txt"), "unreviewed\n").unwrap();
        denied(&copy, "unlisted or missing");
    }
}
