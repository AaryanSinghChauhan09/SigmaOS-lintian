# SigmaOS-lintian

Debian source-package policy checker, inspired by Debian `lintian`.
Checks `debian/control` fields, dependency syntax, changelog/control
version agreement, and common packaging errors. Reports findings as
`(tag, severity, message)` triples.

## Usage

```sh
cargo run -- path/to/package-root
```

## See Also

- `COMPONENT.toml` — component manifest
- `tools-sigmaos.sh` — fleet interconnect
