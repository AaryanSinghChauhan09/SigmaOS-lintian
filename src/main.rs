#![forbid(unsafe_code)]
//! sigmaos-lintian — lint a Debian source package directory, .deb, .dsc, or .changes.

use sigmaos_lintian::{
    apply_overrides, lint_changes, lint_dsc, lint_source_pkg, lint_summary, parse_overrides,
    OverrideRule, Severity,
};
use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "usage: sigmaos-lintian <source-dir|--deb FILE.deb|FILE.dsc|FILE.changes> [--info] [--pedantic] [-t tag] [--override-file FILE] [--show-overrides] [--json] [--version] [-h|--help]";

fn usage() -> ! {
    eprintln!("{USAGE}");
    std::process::exit(2);
}

fn json_esc(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        usage();
    }
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("sigmaos-lintian {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }

    let show_info = args.iter().any(|a| a == "--info" || a == "-I");
    let pedantic = args.iter().any(|a| a == "--pedantic" || a == "-P");
    let show_overrides = args.iter().any(|a| a == "--show-overrides");
    let json = args.iter().any(|a| a == "--json");
    let tag_filter = args
        .iter()
        .position(|a| a == "-t")
        .and_then(|i| args.get(i + 1))
        .cloned();
    let override_file = args
        .iter()
        .position(|a| a == "--override-file")
        .and_then(|i| args.get(i + 1))
        .cloned();

    let mut overrides: Vec<OverrideRule> = Vec::new();
    if let Some(ov_path) = &override_file {
        match std::fs::read_to_string(ov_path) {
            Ok(text) => overrides.extend(parse_overrides(&text)),
            Err(e) => {
                eprintln!("sigmaos-lintian: {ov_path}: {e}");
                return ExitCode::FAILURE;
            }
        }
    }

    let deb_arg = if args[0] == "--deb" {
        args.get(1).cloned()
    } else if args[0].ends_with(".deb") {
        Some(args[0].clone())
    } else {
        None
    };

    if let Some(deb_path) = deb_arg {
        let bytes = match std::fs::read(&deb_path) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("sigmaos-lintian: {deb_path}: {e}");
                return ExitCode::FAILURE;
            }
        };
        let findings = match sigmaos_lintian::deb::lint_deb_bytes(&bytes) {
            Ok(f) => f,
            Err(e) => {
                eprintln!("sigmaos-lintian: {deb_path}: {e}");
                return ExitCode::FAILURE;
            }
        };
        let (active, suppressed) = apply_overrides(findings, &overrides);
        return report(
            &active,
            &suppressed,
            show_info || pedantic,
            show_overrides,
            json,
            tag_filter.as_deref(),
        );
    }

    let target = PathBuf::from(&args[0]);
    let findings = if args[0].ends_with(".dsc") {
        lint_dsc(&target)
    } else if args[0].ends_with(".changes") {
        lint_changes(&target)
    } else {
        if override_file.is_none() {
            let auto_ov = target.join("debian/source/lintian-overrides");
            if let Ok(text) = std::fs::read_to_string(auto_ov) {
                overrides.extend(parse_overrides(&text));
            }
        }
        lint_source_pkg(&target)
    };
    let (active, suppressed) = apply_overrides(findings, &overrides);
    report(
        &active,
        &suppressed,
        show_info || pedantic,
        show_overrides,
        json,
        tag_filter.as_deref(),
    )
}

fn report(
    findings: &[sigmaos_lintian::Finding],
    suppressed: &[sigmaos_lintian::Finding],
    show_info: bool,
    show_overrides: bool,
    json: bool,
    tag: Option<&str>,
) -> ExitCode {
    let (e, w, i) = lint_summary(findings);
    let filtered: Vec<&sigmaos_lintian::Finding> = findings
        .iter()
        .filter(|f| show_info || f.severity != Severity::Info)
        .filter(|f| tag.is_none_or(|t| f.tag == t))
        .collect();

    if json {
        let items: Vec<String> = filtered
            .iter()
            .map(|f| {
                format!(
                    "{{\"severity\":\"{}\",\"tag\":\"{}\",\"message\":\"{}\"}}",
                    f.severity,
                    json_esc(&f.tag),
                    json_esc(&f.message)
                )
            })
            .collect();
        println!(
            "{{\"errors\":{e},\"warnings\":{w},\"info\":{i},\"suppressed\":{},\"findings\":[{}]}}",
            suppressed.len(),
            items.join(",")
        );
        return if e > 0 {
            ExitCode::FAILURE
        } else {
            ExitCode::SUCCESS
        };
    }

    for f in &filtered {
        println!("{}: {}: {}", f.severity, f.tag, f.message);
    }
    if show_overrides {
        for f in suppressed {
            println!("override: {}: {}", f.tag, f.message);
        }
    }
    eprintln!(
        "# {} finding(s) ({} overridden): {} error(s), {} warning(s), {} info",
        findings.len(),
        suppressed.len(),
        e,
        w,
        i
    );
    if filtered.is_empty() {
        println!("# no findings");
    }
    if e > 0 {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
