# SigmaOS-lintian Component Wiki

lintian-style Debian source package policy checker

## Overview

SigmaOS-lintian is a SigmaOS component. **Language:** rust · **Tier:** 2 · **Stability:** implemented

**Provides:** `sigmaos-lintian`, `lintian`

**Depends on:** (none)

**License:** GPL-3.0-or-later · **Maturity:** Implemented

**Test evidence:** cargo test; 19 lib tests + 2 AAA CLI integration tests (lintian-overrides, .dsc/.changes policy checks); clippy -D warnings and fmt clean; tests/build-deb.sh PASS

## Engineering principles

SigmaOS components follow fleet-wide rules: single responsibility,
fail-fast errors, secure defaults, SOLID/GRASP, DRY/KISS/YAGNI,
AAA + FIRST testing, SigmaOS identity only, GPL-3.0-or-later, and
`#![forbid(unsafe_code)]` outside kernel/driver modules.

## Development & verification

Run the build/test/lint gates before committing:

```sh
cargo build
cargo test
cargo clippy -- -D warnings
cargo fmt --check
```

See `AGENTS.md` and `COMPONENT.toml` for the full contract and agent rules.

## Roadmap

**Next milestone:** Expand binary ELF/hardening and systemd-unit policy tags

## See Also

- [Home](Home.md)
- [SigmaOS connector](https://github.com/AaryanSinghChauhan09/SigmaOS) — fleet registry and hub

---

*This page summarizes registry metadata; implementation details are established from the component repository's source, CI, and release evidence.*
