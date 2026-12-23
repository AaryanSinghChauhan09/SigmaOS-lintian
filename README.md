# SigmaOS-lintian

Debian package policy checker, inspired by Debian `lintian`.
Source-package mode checks `debian/control` fields, dependency syntax,
and changelog/control version agreement; binary mode (`--deb`)
lints `.deb` archives — control fields, file modes, path safety, and
md5sums/conffiles consistency. Reports findings as
`(tag, severity, message)` triples.

## Usage

```sh
cargo run -- path/to/package-root          # source package
cargo run -- --deb package_1.0_amd64.deb   # binary package
```

## Packaging

`scripts/build-deb.sh` builds the binary with cargo and packs it as
`sigmaos-lintian_<ver>_<arch>.deb` via `dpkg-deb` for the SigmaOS Debian overlay
(`SigmaOS-pkgs-deb`, suite `trixie-sigmaos`). The binary
installs as `/usr/bin/sigmaos-lintian` — never the upstream archive name — so
it cannot collide with the corresponding Debian package.
`tests/build-deb.sh` verifies the package. Flags: `--debug`,
`--output=DIR`, `--version=VER` (default `0.1.0-1` from `Cargo.toml`).

## What's next

- Declared next milestone: Expand binary ELF/hardening and systemd-unit policy tags
- Harden edge cases, extend differential tests against the reference behavior, and wire the component into the ISO image / dependent suites.
- Agent entry points: `AGENTS.md` (rules), `STATUS.md` (current state + fleet connections), `COMPONENT.toml` (contract), `wiki/` (full docs).

## See Also

- `COMPONENT.toml` — component manifest
- `tools-sigmaos.sh` — fleet interconnect
