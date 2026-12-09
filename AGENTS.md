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
