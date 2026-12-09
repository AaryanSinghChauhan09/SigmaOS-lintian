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

## See Also

- `COMPONENT.toml` — component manifest
- `tools-sigmaos.sh` — fleet interconnect
