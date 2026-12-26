# AGENTS.md — SigmaOS-lintian

SigmaOS component: **SigmaOS-lintian** — Debian source-package policy
checker inspired by Debian `lintian`.

## Build & Test

```sh
cargo build
cargo test
cargo clippy -- -D warnings
cargo fmt
```

## Rules

- `#![forbid(unsafe_code)]`.
- GPL-3.0-or-later. SigmaOS identity only.
- Single `main` branch; feature branches only for work needing tests.
- Tests follow AAA pattern.
- No stubs — real policy checks only; findings are `(tag, severity, message)`.
- Keep `COMPONENT.toml`, `README.md`, `tools-sigmaos.sh` up to date.

## Component notes

- Source-package linting: `lint_source_pkg(dir)` checks `debian/control`
  fields, dependency syntax, changelog/control version agreement;
  findings are `(tag, severity, message)` triples via `Finding`/`Severity`.
- Binary-package linting (`src/deb.rs`, `deb::` module): `parse_ar`
  (System V/GNU ar incl. `//` long names), `parse_deb` (control.tar.*/
  data.tar.* via tar+flate2/xz2/zstd), `lint_deb`/`lint_deb_bytes`
  policy checks — required control fields, package-name/version/
  maintainer/section/priority validity, setuid/world-writable modes,
  absolute/`..` paths, symlink escapes, md5sums+conffiles consistency.
- CLI: `sigmaos-lintian <srcdir> [--info] [-t tag]` or
  `sigmaos-lintian --deb FILE.deb`.

## Repository Skill

- Read `.agents/skills/sigmaos-lintian-maintenance/SKILL.md` before changing code, tests, manifests, or documentation.
- Also load `~/.agents/skills/sigmaos-universal-component-maintenance/SKILL.md` (universal rules for all SigmaOS repos).
- Also load `~/.agents/skills/sigmaos-engineering-principles-extended/SKILL.md` (domain-specific rules).
- Also load `.agents/skills/sigmaos-debian-mint-parity/SKILL.md`, `.agents/skills/sigmaos-testing-and-verification/SKILL.md`, and `.agents/skills/sigmaos-docs-wiki-and-security/SKILL.md`.

## Debian / Mint Track (Stability & Packaging)

- [ ] Signed .deb publish into trixie-sigmaos via SigmaOS-pkgs-deb/scripts/publish-deb.sh
- [ ] Installed-system verification on clean trixie: apt install sigmaos-lintian
- [ ] Output byte-identical to Debian reference implementation on trixie

Maintenance & R&D (Debian-like stability):

- Track Debian stable releases and backport safe semantics compatible with SigmaOS identity.
- Maintain a compatibility matrix: every flag/option vs. Debian reference behavior.
- Regression watch: run differential tests on every Debian point release in CI; record results in wiki/Regression-matrix.md.
