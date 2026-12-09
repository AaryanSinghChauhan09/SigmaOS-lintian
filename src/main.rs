#![forbid(unsafe_code)]
//! sigmaos-lintian — lint a Debian source package directory.

use sigmaos_lintian::{lint_source_pkg, lint_summary, Severity};
use std::path::PathBuf;
use std::process::ExitCode;

fn usage() -> ! {
    eprintln!("usage: sigmaos-lintian <source-package-dir> [--info] [-t tag]");
    std::process::exit(2);
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        usage();
    }
    let dir = PathBuf::from(&args[0]);
    let show_info = args.iter().any(|a| a == "--info");
    let tag_filter = args
        .iter()
        .position(|a| a == "-t")
        .and_then(|i| args.get(i + 1))
        .cloned();

    let findings = lint_source_pkg(&dir);
    let mut shown = 0;
    for f in &findings {
        if !show_info && f.severity == Severity::Info {
            continue;
        }
        if let Some(t) = &tag_filter {
            if &f.tag != t {
                continue;
            }
        }
        println!("{}: {}: {}", f.severity, f.tag, f.message);
        shown += 1;
    }
    let (e, w, i) = lint_summary(&findings);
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
