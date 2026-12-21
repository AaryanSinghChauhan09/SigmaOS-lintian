# Changelog

## Unreleased

### Added

- ship changelog.Debian.gz in .deb payload (2026-12-20, `014f935`)
- add .deb packaging for the SigmaOS Debian overlay (2026-12-20, `26d2dd2`)
- add lintian-overrides support, .dsc/.changes policy checks, and AAA CLI tests (2026-12-15, `da76e8b`)
- Add binary-package (.deb) linting via deb module (2026-12-09, `c0c3024`)

### Fixed

- strip ELF payload and repair changelog test (2026-12-20, `0d70dad`)
- reference common-licenses/GPL-3 in copyright (2026-12-20, `dd2fdec`)

### Changed

- Refresh AI-AGENT-STATUS.md (2026-12-09, `93d68bd`)
- add real maintainer-name-missing and synopsis article/question tags (2026-12-09, `29d7f39`)
- fix '<<' relation parsing + Description body detection (2026-12-09, `e1a5483`)
- lintian-inspired Debian source package policy checker (2026-12-09, `35818c2`)
