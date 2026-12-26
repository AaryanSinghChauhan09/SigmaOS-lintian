// SPDX-License-Identifier: GPL-3.0-or-later
#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_sigmaos-lintian")
}

fn fresh_temp_dir(label: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("sigmaos-lintian-{label}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).expect("create temp dir");
    d
}

#[test]
fn source_lint_applies_debian_source_lintian_overrides_aaa() {
    // Arrange
    let d = fresh_temp_dir("overrides");
    let deb = d.join("debian");
    fs::create_dir_all(deb.join("source")).unwrap();
    fs::write(
        deb.join("control"),
        "Source: foo\nSection: utils\nMaintainer: SigmaOS <dev@sigmaos.local>\n\nPackage: foo\nArchitecture: all\nDescription: clean summary\n extended body\n",
    )
    .unwrap();
    fs::write(deb.join("changelog"), "foo (1.0) unstable; urgency=low\n\n  * init\n\n -- SigmaOS <dev@sigmaos.local>  Mon, 01 Jan 2026 00:00:00 +0000\n").unwrap();
    fs::write(deb.join("source/lintian-overrides"), "foo: no-copyright\n").unwrap();

    // Act
    let out = Command::new(bin_path())
        .args([d.to_str().unwrap(), "--show-overrides"])
        .output()
        .expect("spawn sigmaos-lintian");

    // Assert
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("override: no-copyright:"));
    assert!(!stdout.contains("warning: no-copyright:"));
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn dsc_lint_fails_on_missing_referenced_file_aaa() {
    // Arrange
    let d = fresh_temp_dir("dsc");
    let dsc = d.join("pkg_1.0.dsc");
    fs::write(
        &dsc,
        "Format: 3.0 (native)\nSource: pkg\nVersion: 1.0\nMaintainer: SigmaOS <dev@sigmaos.local>\nFiles:\n 0000 10 nope.tar.gz\n",
    )
    .unwrap();

    // Act
    let out = Command::new(bin_path())
        .arg(dsc.to_str().unwrap())
        .output()
        .expect("spawn sigmaos-lintian");

    // Assert
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("missing-referenced-file"));
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn help_version_and_json_output_work_aaa() {
    // Arrange
    let d = fresh_temp_dir("json");
    let dsc = d.join("pkg_1.0.dsc");
    fs::write(
        &dsc,
        "Format: 3.0 (native)\nSource: pkg\nVersion: 1.0\nMaintainer: SigmaOS <dev@sigmaos.local>\nFiles:\n 0000 10 nope.tar.gz\n",
    )
    .unwrap();

    // Act
    let help = Command::new(bin_path()).arg("--help").output().unwrap();
    let ver = Command::new(bin_path()).arg("--version").output().unwrap();
    let json = Command::new(bin_path())
        .args([dsc.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    let _ = fs::remove_dir_all(&d);

    // Assert
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("sigmaos-lintian"));
    assert!(ver.status.success());
    assert!(String::from_utf8_lossy(&ver.stdout).contains("sigmaos-lintian"));
    assert!(!json.status.success());
    let stdout = String::from_utf8_lossy(&json.stdout);
    assert!(stdout.contains("\"findings\":["));
    assert!(stdout.contains("\"missing-referenced-file\""));
}
