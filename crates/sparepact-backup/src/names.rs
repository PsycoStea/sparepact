//! Names a restore target can hold (docs/research/restore-every-os.md).
//!
//! Snapshot names are kept exactly as the source OS had them. What a target
//! can hold depends on its filesystem more than its OS: Windows' character
//! rules also hold on an exFAT stick under Linux, and a case-sensitive APFS
//! volume has no case clashes. So a restore probes its folder once
//! ([`Rules::probe`]) and works out each folder's names before creating
//! anything ([`Folder::plan`]):
//! - a name Windows can't hold gets `_` for what it can't hold
//!   ([`windows_safe`]): before creating on Windows, after a failed create
//!   elsewhere; a trailing dot also before creating on a disk that drops it
//!   without an error (Linux's exFAT driver);
//! - two names that are one name on this disk, or a name already in the
//!   restore folder, are both kept: the one from the backup becomes
//!   `name (2).ext` (what the conflict prompt does when there's no one to ask)
//!   unless the file there already holds the backup's content
//!   (or an earlier restore's `name (2).ext` does: [`Folder::existing_files`]),
//!   then the restore leaves it as it is;
//! - a folder already in the restore folder is merged into.
//!
//! A file numbered because of another *file* records that file
//! ([`Placed::clash`]): that's a conflict the restore can ask about.

use std::{
    borrow::Cow,
    collections::HashMap,
    fs, io,
    path::{Component, Path},
    time::{SystemTime, UNIX_EPOCH},
};

use unicode_normalization::UnicodeNormalization;

/// How the restore target treats names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rules {
    /// Windows' name rules apply before anything is created.
    pub windows: bool,
    /// `File` and `file` are one name.
    pub fold_case: bool,
    /// The Unicode forms of a name (NFC, NFD) are one name.
    pub fold_unicode: bool,
    /// A name's trailing dots are dropped without an error (Linux's exFAT
    /// driver does what Windows does), so `notes.` would quietly become
    /// `notes`: those dots get `_` before anything is created.
    pub drops_trailing_dots: bool,
}

/// Whether two names (or paths) differ at most in case and Unicode form.
pub fn same_folded(a: &str, b: &str) -> bool {
    let r = Rules { windows: false, fold_case: true, fold_unicode: true, drops_trailing_dots: false };
    r.key(a) == r.key(b)
}

impl Rules {
    /// This OS's rules, and what the folder at `dir` (which must exist)
    /// treats as one name.
    pub fn probe(dir: &Path) -> Rules {
        let (fold_case, fold_unicode, drops_trailing_dots) = probe_folding(dir);
        Rules { windows: cfg!(windows), fold_case, fold_unicode, drops_trailing_dots }
    }

    /// Names with the same key are one name on the target.
    fn key(&self, name: &str) -> String {
        let s: String = if self.fold_unicode { name.nfc().collect() } else { name.to_owned() };
        // Lower-casing stands in for the filesystem's own case table (NTFS,
        // APFS): the same for real names, not exact for every character.
        if self.fold_case { s.to_lowercase() } else { s }
    }
}

/// Creates a temporary file in `dir` and looks for its upper-case and NFD
/// variants, then one named with a trailing dot and looks for it without the
/// dot. If the probe can't run, all three are assumed: a wrong guess that way
/// only renames, the other way would overwrite.
fn probe_folding(dir: &Path) -> (bool, bool, bool) {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.subsec_nanos());
    let name = format!(".sparepact-probe-{:x}{nanos:x}-\u{e9}", std::process::id());
    let path = dir.join(&name);
    let create = |p: &Path| fs::OpenOptions::new().write(true).create_new(true).open(p).is_ok();
    if !create(&path) {
        return (true, true, true);
    }
    let exists = |n: String| fs::symlink_metadata(dir.join(n)).is_ok();
    let folds = (exists(name.to_uppercase()), exists(name.nfd().collect()));
    let _ = fs::remove_file(&path);
    let dotted = dir.join(format!("{name}."));
    if !create(&dotted) {
        return (folds.0, folds.1, true);
    }
    let drops = exists(name.clone());
    let _ = fs::remove_file(if drops { &path } else { &dotted });
    (folds.0, folds.1, drops)
}

/// Why a name can't be restored on any target: it would leave its folder,
/// or no real filesystem could have produced it.
pub fn unusable(name: &str) -> Option<&'static str> {
    if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\0']) {
        return Some("the backup holds a name that isn't a file name");
    }
    None
}

/// `name` with `_` for whatever Windows can't hold: `< > : " \ | ? *` and
/// control characters, a reserved device name (`aux.txt` -> `aux_.txt`), and
/// trailing dots and spaces, which Windows would drop.
pub fn windows_safe(name: &str) -> Cow<'_, str> {
    let forbidden = |c: char| matches!(c, '<' | '>' | ':' | '"' | '\\' | '|' | '?' | '*' | '\u{1}'..='\u{1f}');
    let mut s: String = name.chars().map(|c| if forbidden(c) { '_' } else { c }).collect();
    let stem = s.find('.').unwrap_or(s.len());
    if reserved(&s[..stem]) {
        s.insert(stem, '_');
    }
    let kept = s.trim_end_matches(['.', ' ']).len();
    if kept < s.len() {
        let n = s.len() - kept;
        s.replace_range(kept.., &"_".repeat(n));
    }
    if s == name { Cow::Borrowed(name) } else { Cow::Owned(s) }
}

fn reserved(stem: &str) -> bool {
    let u = stem.to_uppercase();
    if matches!(u.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$") {
        return true;
    }
    let mut c = u.chars();
    let (a, b, cc, n, end) = (c.next(), c.next(), c.next(), c.next(), c.next());
    let port = matches!((a, b, cc), (Some('C'), Some('O'), Some('M')) | (Some('L'), Some('P'), Some('T')));
    port && matches!(n, Some('1'..='9' | '¹' | '²' | '³')) && end.is_none()
}

/// What's already in a restore folder.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Taken {
    /// A file, under its name on the disk.
    File(String),
    Dir,
    /// Given to an entry of this restore: the index of a file entry of the
    /// plan that kept its backup name, which another file can clash with.
    Claimed(Option<usize>),
}

/// The other file a numbered file's name met.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Clash {
    /// A file already in the restore folder, under its name on the disk.
    OnDisk(String),
    /// The file at this index of the entries given to [`Folder::plan`]: two
    /// backup names that are one name on this disk (`File`, `file`).
    InBackup(usize),
}

/// Where one snapshot entry goes in its folder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Placed {
    /// The name on the target.
    pub name: String,
    /// It's a folder that's already there: restore into it.
    pub merge: bool,
    /// The target can't hold the backup's name.
    pub not_allowed: bool,
    /// Another name in the backup or in the restore folder is the same name
    /// on this disk, so this one got a number.
    pub numbered: bool,
    /// Numbered because of another file, which one: the restore can ask
    /// which to keep. `None` for a file meeting a folder (both kept, no
    /// question) and for a renamed name meeting another file of the backup.
    pub clash: Option<Clash>,
}

impl Placed {
    /// Why the name changed, for the restore's list of renames.
    pub fn reason(&self) -> Option<&'static str> {
        match (self.not_allowed, self.numbered) {
            (false, false) => None,
            (true, false) => Some("this disk can't use that name"),
            (false, true) => Some("another file or folder has the same name on this disk"),
            (true, true) => Some("this disk can't use that name, and its new name was taken"),
        }
    }
}

/// The names of one restore folder: what's in it already, and what this
/// restore has given out.
pub struct Folder {
    rules: Rules,
    taken: HashMap<String, Taken>,
}

impl Folder {
    pub fn new<'a>(rules: Rules, existing: impl IntoIterator<Item = (&'a str, bool)>) -> Folder {
        let mut f = Folder { rules, taken: HashMap::new() };
        for (name, is_dir) in existing {
            f.taken.insert(rules.key(name), if is_dir { Taken::Dir } else { Taken::File(name.to_owned()) });
        }
        f
    }

    /// The names already in `dir`.
    pub fn read(rules: Rules, dir: &Path) -> io::Result<Folder> {
        let mut existing = Vec::new();
        for d in fs::read_dir(dir)? {
            let d = d?;
            // A name that isn't UTF-8 can't clash with a snapshot name, which always is.
            if let Ok(name) = d.file_name().into_string() {
                existing.push((name, d.file_type().is_ok_and(|t| t.is_dir())));
            }
        }
        Ok(Folder::new(rules, existing.iter().map(|(n, d)| (n.as_str(), *d))))
    }

    /// Places the entries of one snapshot folder (`(name, is_folder)`), in
    /// the order given. Names that need no change go first, so a changed
    /// name never takes a name the backup itself has (`a:b` -> `a_b` beside
    /// a real `a_b`).
    pub fn plan(&mut self, entries: &[(&str, bool)]) -> Vec<Result<Placed, &'static str>> {
        let mut out: Vec<Option<Result<Placed, &'static str>>> = vec![None; entries.len()];
        let fitted: Vec<_> = entries.iter().map(|(name, _)| self.fit(name)).collect();
        for pass in [false, true] {
            for (i, (name, is_dir)) in entries.iter().enumerate() {
                match &fitted[i] {
                    Err(why) if !pass => out[i] = Some(Err(*why)),
                    Ok(f) if (f.as_str() != *name) == pass => {
                        out[i] = Some(Ok(self.place(f.clone(), f.as_str() != *name, *is_dir, Some(i))));
                    }
                    _ => {}
                }
            }
        }
        out.into_iter().map(|p| p.expect("every entry placed")).collect()
    }

    /// The files already in the folder that an earlier restore of the
    /// snapshot file `name` would have made: its own name on this disk, then
    /// `name (2)`, `name (3)`... while they exist. The restore leaves the file
    /// as it is when one of them holds the backup's content.
    pub fn existing_files(&self, name: &str) -> Vec<&str> {
        let Ok(fitted) = self.fit(name) else { return Vec::new() };
        let file = |n: &str| match self.taken.get(&self.rules.key(n)) {
            Some(Taken::File(n)) => Some(n.as_str()),
            _ => None,
        };
        let mut out: Vec<&str> = file(&fitted).into_iter().collect();
        out.extend((2..).map_while(|n| file(&numbered(&fitted, n, false))));
        out
    }

    /// The file `name` (as on the disk) holds a backup file's content and
    /// stays as that file: another file meeting its name keeps both without
    /// a question.
    pub fn restored(&mut self, name: &str) {
        self.taken.insert(self.rules.key(name), Taken::Claimed(None));
    }

    /// A second name for an entry whose create under `failed` didn't work:
    /// its `_` name, numbered if that's taken. `None` when there's nothing
    /// different to try. The failed name stays taken.
    pub fn retry(&mut self, original: &str, failed: &str, is_dir: bool) -> Option<Placed> {
        let safe = windows_safe(original);
        let p = self.place(safe.to_string(), safe != original, is_dir, None);
        (p.name != failed).then_some(p)
    }

    /// The name this target takes for `name`, before any clash.
    fn fit(&self, name: &str) -> Result<String, &'static str> {
        if let Some(why) = unusable(name) {
            return Err(why);
        }
        let fitted = if self.rules.windows {
            windows_safe(name)
        } else if self.rules.drops_trailing_dots && name.ends_with('.') {
            let kept = name.trim_end_matches('.').len();
            Cow::Owned(format!("{}{}", &name[..kept], "_".repeat(name.len() - kept)))
        } else {
            Cow::Borrowed(name)
        };
        let mut parts = Path::new(fitted.as_ref()).components();
        if !matches!(parts.next(), Some(Component::Normal(_))) || parts.next().is_some() {
            return Err("the backup holds a name that isn't a file name");
        }
        Ok(fitted.into_owned())
    }

    /// Claims `name`, or a numbered one. `entry`: the index in a plan's
    /// entries, so a later file of the plan can name what it clashed with.
    fn place(&mut self, name: String, not_allowed: bool, is_dir: bool, entry: Option<usize>) -> Placed {
        let key = self.rules.key(&name);
        let claim = Taken::Claimed(entry.filter(|_| !is_dir && !not_allowed));
        match self.taken.get(&key) {
            None => {
                self.taken.insert(key, claim);
                Placed { name, merge: false, not_allowed, numbered: false, clash: None }
            }
            Some(Taken::Dir) if is_dir => {
                self.taken.insert(key, claim);
                Placed { name, merge: true, not_allowed, numbered: false, clash: None }
            }
            Some(held) => {
                let clash = match held {
                    _ if is_dir => None,
                    Taken::File(on_disk) => Some(Clash::OnDisk(on_disk.clone())),
                    Taken::Claimed(Some(j)) if !not_allowed => Some(Clash::InBackup(*j)),
                    _ => None,
                };
                let name = (2..)
                    .map(|n| numbered(&name, n, is_dir))
                    .find(|c| !self.taken.contains_key(&self.rules.key(c)))
                    .expect("some number is free");
                self.taken.insert(self.rules.key(&name), Taken::Claimed(None));
                Placed { name, merge: false, not_allowed, numbered: true, clash }
            }
        }
    }
}

/// `report.pdf` -> `report (2).pdf`, `.bashrc` -> `.bashrc (2)`, folder
/// `photos.2024` -> `photos.2024 (2)`.
pub(crate) fn numbered(name: &str, n: u32, is_dir: bool) -> String {
    match name.rfind('.').filter(|&i| i > 0 && !is_dir) {
        Some(i) => format!("{} ({n}){}", &name[..i], &name[i..]),
        None => format!("{name} ({n})"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLAIN: Rules = Rules { windows: false, fold_case: false, fold_unicode: false, drops_trailing_dots: false };
    const WINDOWS: Rules = Rules { windows: true, fold_case: true, fold_unicode: false, drops_trailing_dots: true };
    const MAC: Rules = Rules { windows: false, fold_case: true, fold_unicode: true, drops_trailing_dots: false };
    /// Linux onto an exFAT stick: case folds, trailing dots are dropped.
    const EXFAT_ON_LINUX: Rules =
        Rules { windows: false, fold_case: true, fold_unicode: false, drops_trailing_dots: true };

    fn names(rules: Rules, existing: &[(&str, bool)], entries: &[(&str, bool)]) -> Vec<String> {
        Folder::new(rules, existing.iter().copied())
            .plan(entries)
            .into_iter()
            .map(|p| match p {
                Ok(p) => format!("{}{}", p.name, if p.merge { " (merge)" } else { "" }),
                Err(_) => "SKIP".into(),
            })
            .collect()
    }

    #[test]
    fn windows_safe_maps_every_row_of_the_table() {
        for (from, to) in [
            ("notes:2024.txt", "notes_2024.txt"),
            ("a:b", "a_b"),
            (r"a\b", "a_b"),
            (r#"<>:"|?*"#, "_______"),
            ("tab\there", "tab_here"),
            ("aux.txt", "aux_.txt"),
            ("AUX", "AUX_"),
            ("Com1.tar.gz", "Com1_.tar.gz"),
            ("lpt9", "lpt9_"),
            ("COM¹", "COM¹_"),
            ("conout$", "conout$_"),
            ("x.", "x_"),
            ("x. .", "x___"),
            ("trailing ", "trailing_"),
            ("auxiliary.txt", "auxiliary.txt"),
            ("com10", "com10"),
            ("com0", "com0"),
            ("normal name.txt", "normal name.txt"),
            ("été.txt", "été.txt"),
        ] {
            assert_eq!(windows_safe(from), to, "{from:?}");
        }
        assert!(matches!(windows_safe("fine.txt"), Cow::Borrowed(_)));
    }

    #[test]
    fn names_no_target_can_hold_are_skipped() {
        for bad in ["", ".", "..", "a/b", "nul\0byte"] {
            assert!(unusable(bad).is_some(), "{bad:?}");
            assert_eq!(names(PLAIN, &[], &[(bad, false)]), ["SKIP"]);
            assert_eq!(names(WINDOWS, &[], &[(bad, false)]), ["SKIP"]);
        }
    }

    // Unix rules: on Windows `\` and `a:` are path syntax, and Windows rules
    // always rename them first.
    #[cfg(unix)]
    #[test]
    fn unix_keeps_backslash_and_colon() {
        assert_eq!(names(PLAIN, &[], &[(r"a\b", false), ("a:b", false), ("aux.txt", false)]), [r"a\b", "a:b", "aux.txt"]);
    }

    #[test]
    fn windows_renames_before_creating() {
        assert_eq!(names(WINDOWS, &[], &[("a:b", false), ("aux", true)]), ["a_b", "aux_"]);
    }

    #[test]
    fn a_disk_that_drops_trailing_dots_gets_them_renamed_before_creating() {
        // Linux's exFAT driver would store `notes.` as `notes` without an error.
        let e = [("notes.", false), ("notes", false), ("a..", true), ("v1.2", false), ("x. y", false)];
        assert_eq!(names(EXFAT_ON_LINUX, &[], &e), ["notes_", "notes", "a__", "v1.2", "x. y"]);
        let p = Folder::new(EXFAT_ON_LINUX, []).plan(&[("notes.", false)]).remove(0).unwrap();
        assert_eq!(p.reason(), Some("this disk can't use that name"));
        assert_eq!(names(PLAIN, &[], &[("notes.", false)]), ["notes."]);
    }

    #[test]
    fn a_renamed_name_never_takes_a_real_one() {
        // `a:b` comes first in the backup, but the real `a_b` keeps its name.
        assert_eq!(names(WINDOWS, &[], &[("a:b", false), ("a_b", false)]), ["a_b (2)", "a_b"]);
    }

    #[test]
    fn case_clashes_keep_both() {
        let e = [("File.txt", false), ("file.txt", false), ("FILE.TXT", false)];
        assert_eq!(names(WINDOWS, &[], &e), ["File.txt", "file (2).txt", "FILE (3).TXT"]);
        assert_eq!(names(PLAIN, &[], &e), ["File.txt", "file.txt", "FILE.TXT"]);
    }

    #[test]
    fn unicode_form_clashes_keep_both_where_the_disk_folds_them() {
        let (nfc, nfd) = ("caf\u{e9}", "cafe\u{301}");
        assert_eq!(names(MAC, &[], &[(nfc, false), (nfd, false)]), [nfc.to_string(), format!("{nfd} (2)")]);
        assert_eq!(names(WINDOWS, &[], &[(nfc, false), (nfd, false)]), [nfc, nfd]);
    }

    #[test]
    fn files_already_there_are_kept_and_folders_merged() {
        let existing = [("report.pdf", false), ("photos", true), ("notes", false)];
        let e = [("report.pdf", false), ("photos", true), ("notes", true)];
        assert_eq!(names(PLAIN, &existing, &e), ["report (2).pdf", "photos (merge)", "notes (2)"]);
        // A file meeting a folder: kept, renamed.
        assert_eq!(names(PLAIN, &[("photos", true)], &[("photos", false)]), ["photos (2)"]);
        // Case-folding disk: `Photos` from the backup goes into `photos`.
        assert_eq!(names(WINDOWS, &existing, &[("Photos", true)]), ["Photos (merge)"]);
    }

    #[test]
    fn existing_files_are_found_under_their_disk_name() {
        let f = Folder::new(WINDOWS, [("report.PDF", false), ("photos", true), ("a_b", false), ("report (2).pdf", false), ("report (4).pdf", false)]);
        assert_eq!(f.existing_files("Report.pdf"), ["report.PDF", "report (2).pdf"], "stops at the first missing number");
        assert_eq!(f.existing_files("a:b"), ["a_b"], "the name this disk takes for it");
        assert!(f.existing_files("photos").is_empty(), "a folder");
        assert!(f.existing_files("new.txt").is_empty());
        assert!(Folder::new(PLAIN, [("report.PDF", false)]).existing_files("Report.pdf").is_empty());
    }

    #[test]
    fn clashes_name_the_other_file() {
        let mut f = Folder::new(WINDOWS, [("report.PDF", false), ("photos", true), ("a_b", false)]);
        let p: Vec<_> = f
            .plan(&[("Report.pdf", false), ("File", false), ("file", false), ("photos", false), ("a:b", false), ("x", true), ("X", false)])
            .into_iter()
            .map(|p| p.unwrap().clash)
            .collect();
        assert_eq!(
            p,
            [
                Some(Clash::OnDisk("report.PDF".into())),
                None,
                Some(Clash::InBackup(1)),
                None, // a file meeting a folder: both kept, no question
                Some(Clash::OnDisk("a_b".into())), // renamed, but the file there has its new name
                None,
                None, // a file meeting a backup folder
            ]
        );
        // A renamed name meeting a backup file: not one name in the backup.
        let mut f = Folder::new(WINDOWS, []);
        assert_eq!(f.plan(&[("a:b", false), ("a_b", false)])[0].as_ref().unwrap().clash, None);
        // A file there that already holds a backup file's content isn't asked about.
        let mut f = Folder::new(WINDOWS, [("a.txt", false)]);
        f.restored("a.txt");
        assert_eq!(f.plan(&[("A.txt", false)])[0].as_ref().unwrap().clash, None);
    }

    #[test]
    fn two_backup_folders_that_are_one_name_are_not_merged() {
        assert_eq!(names(WINDOWS, &[], &[("Docs", true), ("docs", true)]), ["Docs", "docs (2)"]);
    }

    #[test]
    fn numbering_skips_taken_numbers() {
        let existing = [("a.txt", false), ("a (2).txt", false)];
        assert_eq!(names(PLAIN, &existing, &[("a.txt", false)]), ["a (3).txt"]);
        assert_eq!(numbered(".bashrc", 2, false), ".bashrc (2)");
        assert_eq!(numbered("photos.2024", 2, true), "photos.2024 (2)");
        assert_eq!(numbered("archive.tar.gz", 2, false), "archive.tar (2).gz");
    }

    #[test]
    fn reasons_say_what_happened() {
        let mut f = Folder::new(WINDOWS, [("a_b", false)]);
        let p = f.plan(&[("a:b", false), ("x", false)]);
        assert_eq!(p[0].as_ref().unwrap().reason(), Some("this disk can't use that name, and its new name was taken"));
        assert_eq!(p[1].as_ref().unwrap().reason(), None);
    }

    // Unix rules: on Windows `\` and `a:` are path syntax, and Windows rules
    // always rename them first.
    #[cfg(unix)]
    #[test]
    fn retry_tries_the_safe_name_once() {
        let mut f = Folder::new(PLAIN, []);
        let p = f.plan(&[("a:b", false), ("plain", false)]);
        let r = f.retry("a:b", &p[0].as_ref().unwrap().name, false).unwrap();
        assert_eq!((r.name.as_str(), r.not_allowed), ("a_b", true));
        // Already safe: retry numbers it, so the second create isn't the same call.
        assert_eq!(f.retry("plain", "plain", false).unwrap().name, "plain (2)");
    }

    #[test]
    fn probe_finds_this_disks_folding() {
        let d = tempfile::tempdir().unwrap();
        let r = Rules::probe(d.path());
        assert_eq!(r.windows, cfg!(windows));
        if cfg!(target_os = "linux") {
            assert!(!r.fold_case && !r.fold_unicode && !r.drops_trailing_dots, "tmp on ext4/tmpfs folds nothing");
        }
        assert_eq!(fs::read_dir(d.path()).unwrap().count(), 0, "probe files removed");
        assert_eq!(probe_folding(&d.path().join("missing")), (true, true, true));
    }
}
