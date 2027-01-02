//! A literal end date in a guide or an example config passes, and the command
//! or file a reader copies then stops working. CI skips a change that touches
//! only docs, so such a date fails the next run that builds the workspace.

use std::fs;
use std::path::{Path, PathBuf};

const END_DATE_KEYS: [&str; 4] = ["valid_until", "valid-until", "not_after", "not-after"];

/// `(file, date, reason)`.
const ALLOWED: [(&str, &str, &str); 2] = [
    (
        "docs/deployment-2machine-test.html",
        "2099-01-01",
        "throwaway test key and policy that must not expire during a test",
    ),
    (
        "docs/deployment-2machine-test.html",
        "2020-01-01",
        "valid_from of the test key, on the same line as its valid_until",
    ),
];

const SKIPPED_DOC_DIRS: [&str; 4] = [
    "docs/design",
    "docs/research",
    "docs/specs",
    "docs/superpowers",
];

/// `(line number, date)` for each literal date on a line that names an end date.
fn end_dates(text: &str) -> Vec<(usize, &str)> {
    let mut found = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let lower = line.to_ascii_lowercase();
        if !END_DATE_KEYS.iter().any(|key| lower.contains(key)) {
            continue;
        }
        for (start, window) in line.as_bytes().windows(10).enumerate() {
            let is_date = window.iter().enumerate().all(|(i, byte)| match i {
                4 | 7 => *byte == b'-',
                _ => byte.is_ascii_digit(),
            });
            if is_date {
                found.push((index + 1, &line[start..start + 10]));
            }
        }
    }
    found
}

fn files_under(root: &Path, relative: &str, out: &mut Vec<String>) {
    for entry in fs::read_dir(root.join(relative)).expect(relative) {
        let entry = entry.expect(relative);
        let child = format!("{relative}/{}", entry.file_name().to_string_lossy());
        if entry.file_type().expect(&child).is_dir() {
            if !SKIPPED_DOC_DIRS.contains(&child.as_str()) {
                files_under(root, &child, out);
            }
        } else {
            out.push(child);
        }
    }
}

#[test]
fn finds_a_date_next_to_each_end_date_name() {
    let text = "--valid-until 2027-01-02T00:00:00Z\n\
                \"valid_until\":\"2027-03-04\"\n\
                NOT_AFTER='2027-05-06'\n\
                --not-after 2027-07-08\n\
                released 2027-09-10\n\
                --not-after \"$NOT_AFTER\"\n";
    assert_eq!(
        end_dates(text),
        [
            (1, "2027-01-02"),
            (2, "2027-03-04"),
            (3, "2027-05-06"),
            (4, "2027-07-08"),
        ]
    );
}

/// The user-facing guides, the package notes and the example configs.
fn guide_files(root: &Path) -> Vec<String> {
    let mut docs = Vec::new();
    files_under(root, "docs", &mut docs);
    docs.retain(|file| file.ends_with(".md") || file.ends_with(".html"));
    let mut files = vec!["README.md".to_string(), "packaging/README.md".to_string()];
    files.append(&mut docs);
    files_under(root, "config", &mut files);
    files
}

/// One line per refused date, then one per allow entry that no file used.
fn problems(files: &[(String, String)], allowed: &[(&str, &str, &str)]) -> Vec<String> {
    let mut used = vec![false; allowed.len()];
    let mut out = Vec::new();
    for (file, text) in files {
        for (line, date) in end_dates(text) {
            match allowed.iter().position(|(f, d, _)| f == file && *d == date) {
                Some(entry) => used[entry] = true,
                None => out.push(format!("{file}:{line}: {date}")),
            }
        }
    }
    for ((file, date, _), _) in allowed.iter().zip(used).filter(|(_, used)| !used) {
        out.push(format!("ALLOWED entry matches nothing: {file} {date}"));
    }
    out
}

/// `None` in a packaged copy of the crate, where there are no guides to read. In the
/// repository a missing `docs/` fails.
fn repo_root() -> Option<PathBuf> {
    repo_root_from(Path::new(env!("CARGO_MANIFEST_DIR")))
}

fn repo_root_from(manifest: &Path) -> Option<PathBuf> {
    let root = manifest.join("../..");
    // cargo writes `.cargo_vcs_info.json` into a packaged crate and never into a checkout.
    let packaged = manifest.join(".cargo_vcs_info.json").exists();
    if packaged || !root.join("Cargo.toml").is_file() {
        return None;
    }
    assert!(
        root.join("docs").is_dir(),
        "no docs/ folder at the repository root {}; this check reads the guides there",
        root.display()
    );
    Some(root)
}

#[test]
fn skips_only_a_copy_without_the_repository_around_it() {
    let dir = tempfile::tempdir().unwrap();
    let manifest = dir.path().join("crates/signer");
    fs::create_dir_all(&manifest).unwrap();
    assert!(repo_root_from(&manifest).is_none(), "no workspace root");

    fs::write(dir.path().join("Cargo.toml"), "").unwrap();
    let refused = std::panic::catch_unwind(|| repo_root_from(&manifest));
    assert!(refused.is_err(), "a repository without docs/ passed");

    fs::write(manifest.join(".cargo_vcs_info.json"), "{}").unwrap();
    assert!(repo_root_from(&manifest).is_none(), "packaged copy");

    fs::remove_file(manifest.join(".cargo_vcs_info.json")).unwrap();
    fs::create_dir(dir.path().join("docs")).unwrap();
    assert!(repo_root_from(&manifest).is_some(), "repository");
}

#[test]
fn reads_the_guides_the_package_notes_and_the_example_configs() {
    let Some(root) = repo_root() else {
        return;
    };
    let files = guide_files(&root);
    for expected in [
        "README.md",
        "packaging/README.md",
        "docs/install-server.md",
        "docs/deployment-2machine-test.html",
        "config/server.example.yaml",
    ] {
        assert!(files.iter().any(|file| file == expected), "{expected}");
    }
    assert!(!files.iter().any(|file| file.starts_with("docs/specs/")));
}

#[test]
fn refuses_an_unlisted_date_and_an_unused_allow_entry() {
    let files = [(
        "a.md".to_string(),
        "valid_until 2027-01-02 2099-01-01".to_string(),
    )];
    let allowed = [("a.md", "2099-01-01", ""), ("b.md", "2099-01-01", "")];
    assert_eq!(
        problems(&files, &allowed),
        [
            "a.md:1: 2027-01-02",
            "ALLOWED entry matches nothing: b.md 2099-01-01",
        ]
    );
}

#[test]
fn guides_and_example_configs_hold_no_fixed_end_date() {
    let Some(root) = repo_root() else {
        return;
    };
    let files: Vec<_> = guide_files(&root)
        .into_iter()
        .map(|file| {
            let text = fs::read_to_string(root.join(&file)).expect(&file);
            (file, text)
        })
        .collect();
    let found = problems(&files, &ALLOWED);
    assert!(
        found.is_empty(),
        "fixed end dates; compute the date in the command, or allow it in ALLOWED with a reason:\n{}",
        found.join("\n")
    );
}
