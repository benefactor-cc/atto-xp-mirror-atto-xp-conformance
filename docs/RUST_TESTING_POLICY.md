# Rust test tooling and AttoLang source admission

This repository adopts the AttoXP Rust-over-Python test policy:
new project-owned CI helpers, test scripts, source-mirror validators and
mutation harnesses use Rust. Do not add .py/.pyw/.ipynb or Python-based
project-owned CI tests. Existing host/ABI/Node/C/Swift/Kotlin or device
integration tests remain legitimate when required by their target.

The dependency-free Rust gates (source-only, non-promoting) are:

    rustc --edition=2021 -D warnings --test tools/testing_language_guard.rs -o /tmp/rust_policy_tests
    /tmp/rust_policy_tests
    rustc --edition=2021 -D warnings tools/testing_language_guard.rs -o /tmp/rust_policy_guard
    /tmp/rust_policy_guard --all
    rustc --edition=2021 -D warnings --test tools/atto_source_admission.rs -o /tmp/atto_source_tests
    /tmp/atto_source_tests
    rustc --edition=2021 -D warnings tools/atto_source_admission.rs -o /tmp/atto_source_guard
    /tmp/atto_source_guard --all

The source guard rejects empty, oversized, BOM-prefixed, malformed UTF-8,
NUL/control-containing or symlinked tracked .atto files. Its seven Rust tests
exercise positive boundaries and adversarial inputs. The policy guard has
six Rust test groups and rejects Python scripts/notebooks/CI commands.

Do **not** represent this source-hygiene check as a compiler-produced .atto
guest, native ABI execution, simulator run, physical device certification or
independent source provenance. Record exact SHA-backed executed job/step
evidence; zero-step GitHub Actions is NOT_EXECUTED.

The atto-xp/.github policy repo is private and not automatically inherited
by repositories, so this local CI workflow explicitly enforces the rule.
