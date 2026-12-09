#![forbid(unsafe_code)]
//! sigmaos-lintian — lint a Debian source package directory or .deb.

use sigmaos_lintian::{lint_source_pkg, lint_summary, Severity};
use std::path::PathBuf;
use std::process::ExitCode;

fn usage() -> ! {
    eprintln!("usage: sigmaos-lintian <source-package-dir|--deb FILE.deb> [--info] [-t tag]");
    std::process::exit(2);
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        usage();
    }
    let show_info = args.iter().any(|a| a == "--info");
    let tag_filter = args
        .iter()
        .position(|a| a == "-t")
        .and_then(|i| args.get(i + 1))
        .cloned();

    // --deb FILE or a path ending in .deb → binary-package lint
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
        return report(&findings, show_info, tag_filter.as_deref());
    }

    let dir = PathBuf::from(&args[0]);
    let findings = lint_source_pkg(&dir);
    report(&findings, show_info, tag_filter.as_deref())
}

fn report(findings: &[sigmaos_lintian::Finding], show_info: bool, tag: Option<&str>) -> ExitCode {
    let mut shown = 0;
    for f in findings {
        if !show_info && f.severity == Severity::Info {
            continue;
        }
        if let Some(t) = tag {
            if f.tag != t {
                continue;
            }
        }
        println!("{}: {}: {}", f.severity, f.tag, f.message);
        shown += 1;
    }
    let (e, w, i) = lint_summary(findings);
    eprintln!(
        "# {} finding(s): {} error(s), {} warning(s), {} info",
        findings.len(),
        e,
        w,
        i
    );
    if shown == 0 {
        println!("# no findings");
    }
    if e > 0 {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
