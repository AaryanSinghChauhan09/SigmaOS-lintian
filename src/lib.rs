#![forbid(unsafe_code)]
//! SigmaOS-lintian: Debian source-package policy checker, inspired by
//! Debian `lintian`. Checks `debian/control` fields, dependency syntax,
//! changelog/control version agreement, and common packaging errors.
//! Reports findings as `(tag, severity, message)` triples.
//!
//! `deb` submodule adds binary-package (`.deb`) checks: ar/tar member
//! parsing, control/data payload extraction, and policy findings for
//! control fields, file modes, paths, and md5sums/conffiles.

pub mod deb;

use std::fmt;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Error,
    Warning,
    Info,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Error => write!(f, "error"),
            Self::Warning => write!(f, "warning"),
            Self::Info => write!(f, "info"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub tag: String,
    pub severity: Severity,
    pub message: String,
}

impl Finding {
    fn error(tag: &str, msg: impl Into<String>) -> Self {
        Self {
            tag: tag.into(),
            severity: Severity::Error,
            message: msg.into(),
        }
    }
    fn warn(tag: &str, msg: impl Into<String>) -> Self {
        Self {
            tag: tag.into(),
            severity: Severity::Warning,
            message: msg.into(),
        }
    }
    fn info(tag: &str, msg: impl Into<String>) -> Self {
        Self {
            tag: tag.into(),
            severity: Severity::Info,
            message: msg.into(),
        }
    }
}

// ---------- deb822 ----------

/// Parse deb822 into stanzas of ordered (key, value-with-\n-continuations).
pub fn parse_deb822(text: &str) -> Vec<Vec<(String, String)>> {
    let mut stanzas = Vec::new();
    let mut cur: Vec<(String, String)> = Vec::new();
    let mut last_key: Option<usize> = None;
    for line in text.lines() {
        if line.trim().is_empty() {
            if !cur.is_empty() {
                stanzas.push(std::mem::take(&mut cur));
            }
            last_key = None;
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some(i) = last_key {
                cur[i].1.push('\n');
                // strip exactly one leading whitespace — the deb822
                // continuation marker — preserving deeper indentation
                let cont = line
                    .strip_prefix(' ')
                    .or_else(|| line.strip_prefix('\t'))
                    .unwrap_or(line);
                cur[i].1.push_str(cont);
            }
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            cur.push((k.trim().to_string(), v.trim().to_string()));
            last_key = Some(cur.len() - 1);
        }
    }
    if !cur.is_empty() {
        stanzas.push(cur);
    }
    stanzas
}

fn get<'a>(stanza: &'a [(String, String)], key: &str) -> Option<&'a str> {
    stanza
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.as_str())
}

// ---------- field validators ----------

pub fn valid_package_name(name: &str) -> bool {
    let b = name.as_bytes();
    (2..=64).contains(&b.len())
        && b[0].is_ascii_alphanumeric()
        && b.iter().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'+' || *c == b'-' || *c == b'.'
        })
}

pub fn valid_version(v: &str) -> bool {
    if v.is_empty() || v.starts_with('-') || v.ends_with('-') || v.contains("..") {
        return false;
    }
    let rest = match v.split_once(':') {
        Some((e, r)) => {
            if e.is_empty() || !e.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
            r
        }
        None => v,
    };
    !rest.is_empty() && !rest.chars().any(|c| c.is_whitespace())
}

const SECTIONS: &[&str] = &[
    "admin",
    "cli-mono",
    "comm",
    "database",
    "debug",
    "devel",
    "doc",
    "editors",
    "education",
    "electronics",
    "embedded",
    "fonts",
    "games",
    "gnome",
    "gnu-r",
    "graphics",
    "hamradio",
    "httpd",
    "interpreters",
    "java",
    "kernels",
    "libdevel",
    "libs",
    "localization",
    "mail",
    "math",
    "metapackages",
    "misc",
    "net",
    "news",
    "ocaml",
    "oldlibs",
    "otherosfs",
    "perl",
    "php",
    "python",
    "ruby",
    "rust",
    "science",
    "shells",
    "sound",
    "tasks",
    "tex",
    "text",
    "utils",
    "vcs",
    "video",
    "web",
    "x11",
];

const PRIORITIES: &[&str] = &["required", "important", "standard", "optional", "extra"];

const ARCHES: &[&str] = &[
    "all",
    "any",
    "amd64",
    "i386",
    "arm64",
    "armhf",
    "armel",
    "ppc64el",
    "s390x",
    "riscv64",
    "loong64",
    "mips64el",
    "alpha",
    "hppa",
    "m68k",
    "sh4",
    "sparc64",
    "x32",
    "kfreebsd-amd64",
    "kfreebsd-i386",
];

/// Validate a dependency relation string: `pkg (rel ver) [archs] <profile>, ...`
pub fn check_depends(dep: &str) -> Vec<String> {
    let mut errs = Vec::new();
    for alt_group in dep.split(',') {
        // '|' alternatives: each must be a valid relation
        for rel in alt_group.split('|') {
            let rel = rel.trim();
            if rel.is_empty() {
                errs.push("empty dependency alternative".into());
                continue;
            }
            // Strip trailing arch qualifier [..] and build profile <..>.
            // They only appear after the version relation — never inside
            // the parenthesized "(op version)" group, whose operators
            // (<<, <=, >=, >>) themselves contain '<' and '>'. Strip from
            // the end repeatedly so order doesn't matter.
            let mut core = rel;
            loop {
                let t = core.trim_end();
                if t.ends_with(']') {
                    if let Some(i) = t.rfind('[') {
                        core = t[..i].trim_end();
                        continue;
                    }
                }
                if t.ends_with('>') {
                    if let Some(i) = t.rfind('<') {
                        core = t[..i].trim_end();
                        continue;
                    }
                }
                break;
            }
            let core = core.trim();
            if core.is_empty() {
                errs.push(format!("empty relation in '{rel}'"));
                continue;
            }
            // first token = package name (may have :any / :native suffix)
            let name = core.split_whitespace().next().unwrap_or("");
            let bare = name.split(':').next().unwrap_or(name);
            if !valid_package_name(bare) {
                errs.push(format!("bad package name '{name}' in '{rel}'"));
            }
            // version relation if present
            let rest = core[name.len()..]
                .trim()
                .trim_matches(|c| c == '(' || c == ')');
            if !rest.is_empty() {
                let mut parts = rest.split_whitespace();
                let op = parts
                    .next()
                    .unwrap_or("")
                    .trim_matches(|c| c == '(' || c == ')');
                let ver = parts
                    .next()
                    .unwrap_or("")
                    .trim_matches(|c| c == '(' || c == ')');
                let ok_op = matches!(
                    op,
                    "<<" | "<=" | "=" | ">=" | ">>" | "<!" | "<" | ">" | "<!>"
                );
                // version may be "1:2.0-1" style; allow empty ver for <!nocheck>? rare
                if !ok_op || (ver.is_empty() && op != "<!") {
                    errs.push(format!("bad version relation '{rest}' in '{rel}'"));
                } else if !ver.is_empty() && !valid_version(ver) {
                    errs.push(format!("bad version '{ver}' in '{rel}'"));
                }
            }
        }
    }
    errs
}

// ---------- changelog ----------

/// Parse the first version from debian/changelog (dpkg-parsechangelog
/// first-stanza approximation: first `pkg (version) dist; urgency`).
pub fn first_changelog_version(text: &str) -> Option<String> {
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        // "name (version) distribution; urgency=..."
        if let Some(open) = t.find('(') {
            if let Some(close) = t[open..].find(')') {
                let ver = &t[open + 1..open + close];
                if valid_version(ver) {
                    return Some(ver.to_string());
                }
            }
        }
        // Non-conforming first line: keep scanning a few lines.
        if t.contains('(') {
            continue;
        }
        return None;
    }
    None
}

// ---------- main lint ----------

/// Lint a Debian source package directory (containing `debian/`).
pub fn lint_source_pkg(dir: &Path) -> Vec<Finding> {
    let mut out = Vec::new();
    let debian = dir.join("debian");
    let control_path = debian.join("control");
    if !control_path.is_file() {
        out.push(Finding::error(
            "no-debian-control",
            format!("{} not found", control_path.display()),
        ));
        return out;
    }
    let text = match fs::read_to_string(&control_path) {
        Ok(t) => t,
        Err(e) => {
            out.push(Finding::error("control-unreadable", e.to_string()));
            return out;
        }
    };
    let stanzas = parse_deb822(&text);
    if stanzas.is_empty() {
        out.push(Finding::error("control-empty", "debian/control is empty"));
        return out;
    }
    // debian/control: stanza 0 = source package, stanzas 1.. = binaries.
    let source = &stanzas[0];
    let sname = get(source, "Source")
        .or_else(|| get(source, "Package"))
        .unwrap_or("");
    if sname.is_empty() {
        out.push(Finding::error("missing-source", "Source field missing"));
    } else if !valid_package_name(sname) {
        out.push(Finding::error(
            "bad-source-name",
            format!("Source name '{sname}' violates Policy 5.6.7"),
        ));
    }
    let maint = get(source, "Maintainer").unwrap_or("");
    if maint.is_empty() {
        out.push(Finding::error("missing-maintainer", "Maintainer missing"));
    } else if !maint.contains('@') {
        out.push(Finding::warn(
            "maintainer-no-email",
            "Maintainer lacks an email address",
        ));
    } else {
        // Real format is "Name <email>". Warn when the display-name
        // portion is empty: "<a@b.c>" or a bare "a@b.c" with no name.
        let name_missing = if let Some(lt) = maint.find('<') {
            maint[..lt].trim().is_empty()
        } else {
            !maint.contains(char::is_whitespace)
        };
        if name_missing {
            out.push(Finding::warn(
                "maintainer-name-missing",
                "Maintainer lacks a name before the email address",
            ));
        }
    }
    let section = get(source, "Section").unwrap_or("");
    if section.is_empty() {
        out.push(Finding::warn("missing-section", "Section field missing"));
    } else if !SECTIONS.contains(&section) {
        out.push(Finding::warn(
            "unknown-section",
            format!("Section '{section}' not a Debian archive section"),
        ));
    }
    let priority = get(source, "Priority").unwrap_or("");
    if !priority.is_empty() && !PRIORITIES.contains(&priority) {
        out.push(Finding::warn(
            "bad-priority",
            format!("Priority '{priority}' invalid"),
        ));
    }
    if get(source, "Build-Depends").is_none()
        && get(source, "Build-Depends-Indep").is_none()
        && get(source, "Build-Depends-Arch").is_none()
    {
        out.push(Finding::info("no-build-depends", "no Build-Depends fields"));
    }

    let mut any_binary = false;
    for stanza in stanzas.iter().skip(1) {
        any_binary = true;
        let bname = get(stanza, "Package").unwrap_or("");
        if bname.is_empty() {
            out.push(Finding::error(
                "missing-binary-name",
                "binary stanza lacks Package",
            ));
            continue;
        }
        if !valid_package_name(bname) {
            out.push(Finding::error(
                "bad-binary-name",
                format!("binary package '{bname}' invalid name"),
            ));
        }
        let arch = get(stanza, "Architecture").unwrap_or("");
        if arch.is_empty() {
            out.push(Finding::error(
                "missing-architecture",
                format!("{bname}: Architecture missing"),
            ));
        } else if !ARCHES.contains(&arch) && !arch.starts_with("linux-") {
            out.push(Finding::warn(
                "unknown-arch",
                format!("{bname}: Architecture '{arch}' not in known arch list"),
            ));
        }
        let version = get(stanza, "Version").unwrap_or("");
        if version.is_empty() {
            // Inherits the source version — legal in debian/control.
            out.push(Finding::info(
                "inherited-version",
                format!("{bname}: Version inherits from source stanza"),
            ));
        } else if !valid_version(version) {
            out.push(Finding::error(
                "bad-version",
                format!("{bname}: Version '{version}' is not a valid Debian version"),
            ));
        }
        let desc = get(stanza, "Description").unwrap_or("");
        if desc.is_empty() {
            out.push(Finding::error(
                "missing-description",
                format!("{bname}: Description missing"),
            ));
        } else {
            let first_line = desc.lines().next().unwrap_or("").trim();
            let lower = first_line.to_lowercase();
            for article in ["a ", "an ", "the "] {
                if lower.starts_with(article) {
                    out.push(Finding::warn(
                        "description-synopsis-starts-with-article",
                        format!("{bname}: synopsis starts with an article ('{article}')"),
                    ));
                    break;
                }
            }
            if first_line.ends_with('?') {
                out.push(Finding::warn(
                    "description-synopsis-is-question",
                    format!("{bname}: synopsis is a question"),
                ));
            }
            if first_line.chars().count() > 80 {
                out.push(Finding::warn(
                    "long-synopsis",
                    format!("{bname}: synopsis exceeds 80 chars"),
                ));
            }
            let has_body = desc
                .lines()
                .nth(1)
                .map(|l| !l.trim().is_empty())
                .unwrap_or(false);
            if !has_body {
                out.push(Finding::info(
                    "short-description",
                    format!("{bname}: Description has no extended body"),
                ));
            }
        }
        for field in [
            "Depends",
            "Pre-Depends",
            "Recommends",
            "Suggests",
            "Enhances",
            "Breaks",
            "Conflicts",
            "Replaces",
            "Provides",
        ] {
            if let Some(v) = get(stanza, field) {
                for e in check_depends(v) {
                    out.push(Finding::warn(
                        "bad-dependency",
                        format!("{bname}: {field}: {e}"),
                    ));
                }
            }
        }
    }
    if !any_binary {
        out.push(Finding::warn(
            "no-binary",
            "control has no binary package stanzas",
        ));
    }

    // --- changelog agreement (source version vs binary Version) ---
    let changelog = debian.join("changelog");
    if changelog.is_file() {
        if let Ok(ctext) = fs::read_to_string(&changelog) {
            match first_changelog_version(&ctext) {
                Some(cv) => {
                    for stanza in stanzas.iter().skip(1) {
                        let bv = get(stanza, "Version").unwrap_or("");
                        if !bv.is_empty() && cv != bv {
                            out.push(Finding::warn(
                                "version-mismatch",
                                format!(
                                    "changelog '{cv}' != {} Version '{bv}'",
                                    get(stanza, "Package").unwrap_or("?")
                                ),
                            ));
                        }
                    }
                }
                None => out.push(Finding::warn(
                    "changelog-unparsed",
                    "could not parse version from debian/changelog",
                )),
            }
        }
    } else {
        out.push(Finding::info("no-changelog", "debian/changelog missing"));
    }

    // --- common files ---
    if !debian.join("copyright").exists() {
        out.push(Finding::warn(
            "no-copyright",
            "debian/copyright missing (Policy 12.5)",
        ));
    }
    if !debian.join("rules").is_file() && !debian.join("rules.d").is_dir() {
        // rules may be absent for native metapackages; warn only.
        out.push(Finding::info("no-rules", "debian/rules not found"));
    }

    out.sort_by(|a, b| a.tag.cmp(&b.tag).then(a.severity.cmp(&b.severity)));
    out
}

/// Convenience: lint and return exit-relevant counts.
pub fn lint_summary(findings: &[Finding]) -> (usize, usize, usize) {
    let mut e = 0;
    let mut w = 0;
    let mut i = 0;
    for f in findings {
        match f.severity {
            Severity::Error => e += 1,
            Severity::Warning => w += 1,
            Severity::Info => i += 1,
        }
    }
    (e, w, i)
}

/// A parsed Debian lintian-overrides rule (`[pkg[ arch]: ]tag[ info...]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverrideRule {
    pub package: Option<String>,
    pub tag: String,
    pub info: Option<String>,
}

/// Parse a `lintian-overrides` file.
pub fn parse_overrides(text: &str) -> Vec<OverrideRule> {
    let mut out = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (package, rest) = match line.split_once(':') {
            Some((lhs, rhs))
                if !lhs.contains(char::is_whitespace) || lhs.split_whitespace().count() <= 2 =>
            {
                let pkg = lhs.split_whitespace().next().map(str::to_string);
                (pkg, rhs.trim())
            }
            _ => (None, line),
        };
        let mut parts = rest.split_whitespace();
        let Some(tag) = parts.next() else {
            continue;
        };
        let extra: Vec<&str> = parts.collect();
        let info = if extra.is_empty() {
            None
        } else {
            Some(extra.join(" "))
        };
        out.push(OverrideRule {
            package,
            tag: tag.to_string(),
            info,
        });
    }
    out
}

/// Partition `findings` into `(active, overridden)` according to `overrides`.
pub fn apply_overrides(
    findings: Vec<Finding>,
    overrides: &[OverrideRule],
) -> (Vec<Finding>, Vec<Finding>) {
    let mut active = Vec::new();
    let mut overridden = Vec::new();
    for f in findings {
        let matched = overrides.iter().any(|rule| {
            if rule.tag != f.tag {
                return false;
            }
            match &rule.info {
                None => true,
                Some(pat) => {
                    let needle = pat.trim_end_matches('*');
                    f.message.contains(needle)
                }
            }
        });
        if matched {
            overridden.push(f);
        } else {
            active.push(f);
        }
    }
    (active, overridden)
}

fn check_referenced_files(stanza: &[(String, String)], base_dir: &Path, out: &mut Vec<Finding>) {
    if let Some(files_val) = get(stanza, "Files") {
        for row in files_val.lines() {
            let row = row.trim();
            if row.is_empty() {
                continue;
            }
            if let Some(fname) = row.split_whitespace().last() {
                if !base_dir.join(fname).exists() {
                    out.push(Finding::error(
                        "missing-referenced-file",
                        format!("referenced file missing: {fname}"),
                    ));
                }
            }
        }
    }
}

/// Lint a Debian `.dsc` source descriptor file.
pub fn lint_dsc(path: &Path) -> Vec<Finding> {
    let mut out = Vec::new();
    let Ok(text) = fs::read_to_string(path) else {
        out.push(Finding::error(
            "unreadable-dsc",
            format!("cannot read {}", path.display()),
        ));
        return out;
    };
    let stanzas = parse_deb822(&text);
    let Some(stanza) = stanzas.first() else {
        out.push(Finding::error("empty-dsc", "dsc file has no stanzas"));
        return out;
    };
    for req in ["Format", "Source", "Version", "Maintainer", "Files"] {
        if get(stanza, req).unwrap_or("").is_empty() {
            out.push(Finding::error(
                "missing-dsc-field",
                format!("dsc missing required field: {req}"),
            ));
        }
    }
    if get(stanza, "Checksums-Sha256").unwrap_or("").is_empty() {
        out.push(Finding::warn(
            "missing-checksums-sha256",
            "dsc missing Checksums-Sha256 field",
        ));
    }
    if let Some(v) = get(stanza, "Version") {
        if !v.is_empty() && !valid_version(v) {
            out.push(Finding::error(
                "bad-version",
                format!("dsc Version '{v}' is not a valid Debian version"),
            ));
        }
    }
    if let Some(parent) = path.parent() {
        check_referenced_files(stanza, parent, &mut out);
    }
    out.sort_by(|a, b| a.tag.cmp(&b.tag).then(a.severity.cmp(&b.severity)));
    out
}

/// Lint a Debian `.changes` upload manifest file.
pub fn lint_changes(path: &Path) -> Vec<Finding> {
    let mut out = Vec::new();
    let Ok(text) = fs::read_to_string(path) else {
        out.push(Finding::error(
            "unreadable-changes",
            format!("cannot read {}", path.display()),
        ));
        return out;
    };
    let stanzas = parse_deb822(&text);
    let Some(stanza) = stanzas.first() else {
        out.push(Finding::error(
            "empty-changes",
            "changes file has no stanzas",
        ));
        return out;
    };
    for req in [
        "Format",
        "Date",
        "Source",
        "Binary",
        "Architecture",
        "Version",
        "Distribution",
        "Maintainer",
        "Files",
    ] {
        if get(stanza, req).unwrap_or("").is_empty() {
            out.push(Finding::error(
                "missing-changes-field",
                format!("changes missing required field: {req}"),
            ));
        }
    }
    if let Some(v) = get(stanza, "Version") {
        if !v.is_empty() && !valid_version(v) {
            out.push(Finding::error(
                "bad-version",
                format!("changes Version '{v}' is not a valid Debian version"),
            ));
        }
    }
    if let Some(parent) = path.parent() {
        check_referenced_files(stanza, parent, &mut out);
    }
    out.sort_by(|a, b| a.tag.cmp(&b.tag).then(a.severity.cmp(&b.severity)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arrange_good_control_act_lint_assert_no_errors() {
        let dir = std::env::temp_dir().join(format!("lint-{}", std::process::id()));
        let deb = dir.join("debian");
        fs::create_dir_all(&deb).unwrap();
        fs::write(
            deb.join("control"),
            "Source: hello\nSection: utils\nPriority: optional\nMaintainer: A <a@b.c>\nBuild-Depends: debhelper-compat = 13\n\nPackage: hello\nArchitecture: amd64\nDepends: libc6 (>= 2.34)\nDescription: hello world\n A test package.\n",
        )
        .unwrap();
        fs::write(
            deb.join("changelog"),
            "hello (1.0-1) unstable; urgency=medium\n\n  * initial\n",
        )
        .unwrap();
        fs::write(
            deb.join("copyright"),
            "Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\n",
        )
        .unwrap();
        fs::write(deb.join("rules"), "#!/usr/bin/make -f\n").unwrap();
        let f = lint_source_pkg(&dir);
        let (e, _, _) = lint_summary(&f);
        assert_eq!(e, 0, "unexpected errors: {f:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn arrange_bad_depends_act_check_assert_errs() {
        let errs = check_depends("libc6 (>>= 2.0), Bad_Name!!, foo (= 1.0-1) [amd64]");
        assert!(errs.iter().any(|e| e.contains("Bad_Name")));
        assert!(check_depends("libc6 (>= 2.34), foo | bar").is_empty());
    }

    #[test]
    fn arrange_version_mismatch_act_lint_assert_warning() {
        let dir = std::env::temp_dir().join(format!("lint2-{}", std::process::id()));
        let deb = dir.join("debian");
        fs::create_dir_all(&deb).unwrap();
        fs::write(
            deb.join("control"),
            "Source: x\nSection: utils\nMaintainer: A <a@b.c>\n\nPackage: x\nVersion: 2.0-1\nArchitecture: all\nDescription: x pkg\n body\n",
        )
        .unwrap();
        fs::write(
            deb.join("changelog"),
            "x (1.0-1) unstable; urgency=low\n\n  * old\n",
        )
        .unwrap();
        let f = lint_source_pkg(&dir);
        assert!(f.iter().any(|x| x.tag == "version-mismatch"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn arrange_version_ops_act_check_assert_parsed() {
        // '<<' contains '<' — must not be eaten by profile stripping,
        // and a bad version inside must still be caught.
        assert!(check_depends("libfoo (<< 2.0) [amd64] <!nocheck>").is_empty());
        assert!(check_depends("libfoo (<< 1.0-)")
            .iter()
            .any(|e| { e.contains("bad version") || e.contains("bad version relation") }));
        assert!(check_depends("libfoo (>= 1:2.0-1) [linux-any]").is_empty());
    }

    #[test]
    fn arrange_desc_body_act_lint_assert_no_false_info() {
        let dir = std::env::temp_dir().join(format!("lint3-{}", std::process::id()));
        let deb = dir.join("debian");
        fs::create_dir_all(&deb).unwrap();
        fs::write(
            deb.join("control"),
            "Source: x\nSection: utils\nMaintainer: A <a@b.c>\n\nPackage: x\nArchitecture: all\nDescription: x pkg\n Extended body line.\n  .\n  More detail.\n",
        )
        .unwrap();
        let f = lint_source_pkg(&dir);
        assert!(
            !f.iter().any(|x| x.tag == "short-description"),
            "extended description must be detected: {f:?}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn arrange_bad_desc_act_lint_assert_new_tags() {
        let dir = std::env::temp_dir().join(format!("lint4-{}", std::process::id()));
        let deb = dir.join("debian");
        fs::create_dir_all(&deb).unwrap();
        fs::write(
            deb.join("control"),
            "Source: x\nSection: utils\nMaintainer: <a@b.c>\n\nPackage: x\nArchitecture: all\nDescription: The best tool?\n body\n",
        )
        .unwrap();
        let f = lint_source_pkg(&dir);
        assert!(f.iter().any(|x| x.tag == "maintainer-name-missing"));
        assert!(f
            .iter()
            .any(|x| x.tag == "description-synopsis-starts-with-article"));
        assert!(f
            .iter()
            .any(|x| x.tag == "description-synopsis-is-question"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn arrange_names_act_validate_assert_rules() {
        assert!(valid_package_name("hello-world"));
        assert!(valid_package_name("libfoo++"));
        assert!(!valid_package_name("Bad"));
        assert!(!valid_package_name("a"));
        assert!(valid_version("1:2.0-1"));
        assert!(!valid_version("1.0-"));
    }

    #[test]
    fn overrides_parse_and_suppress_matching_findings_aaa() {
        // Arrange
        let ov_text = "# comment\nfoo: no-copyright\nno-rules\n";
        let findings = vec![
            Finding::warn("no-copyright", "debian/copyright missing"),
            Finding::info("no-rules", "debian/rules not found"),
            Finding::error("bad-version", "bad"),
        ];

        // Act
        let rules = parse_overrides(ov_text);
        let (active, suppressed) = apply_overrides(findings, &rules);

        // Assert
        assert_eq!(suppressed.len(), 2);
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].tag, "bad-version");
    }

    #[test]
    fn lint_dsc_and_changes_detect_missing_fields_and_files_aaa() {
        // Arrange
        let dir = std::env::temp_dir().join(format!("lintian-dsc-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let dsc = dir.join("foo_1.0.dsc");
        fs::write(
            &dsc,
            "Format: 3.0 (native)\nSource: foo\nVersion: 1.0\nMaintainer: A <a@b>\nFiles:\n 0000 10 missing.tar.gz\n",
        )
        .unwrap();
        let changes = dir.join("foo_1.0_amd64.changes");
        fs::write(&changes, "Format: 1.8\nSource: foo\n").unwrap();

        // Act
        let dsc_findings = lint_dsc(&dsc);
        let chg_findings = lint_changes(&changes);

        // Assert
        assert!(dsc_findings
            .iter()
            .any(|f| f.tag == "missing-referenced-file"));
        assert!(dsc_findings
            .iter()
            .any(|f| f.tag == "missing-checksums-sha256"));
        assert!(chg_findings
            .iter()
            .any(|f| f.tag == "missing-changes-field"));
        let _ = fs::remove_dir_all(&dir);
    }
}
