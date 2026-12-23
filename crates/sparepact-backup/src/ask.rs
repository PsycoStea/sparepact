//! Asking on a terminal what to do with a restore's conflicts
//! (restore-every-os.md, decision 2).

use std::io::{self, BufRead, IsTerminal, Write};

use std::borrow::Cow;

use crate::restore::{Conflict, Keep, utc};

/// A name or path from a backup, safe to print on a terminal: whoever made
/// the file chose its name, and a terminal obeys the control characters in
/// it (clear the line, move up). Those, and the ones that reverse or hide
/// text, show as the replacement character.
pub fn plain(s: &str) -> Cow<'_, str> {
    let hides = |c: char| c.is_control() || matches!(c, '\u{061c}' | '\u{200b}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}' | '\u{2066}'..='\u{2069}' | '\u{feff}');
    if s.contains(hides) { s.replace(hides, "\u{fffd}").into() } else { s.into() }
}

/// The answers for `conflicts`, asked on this terminal when there is one
/// (stdin and stdout both). With no one to ask, both files are kept.
pub fn on_terminal(conflicts: &[Conflict]) -> Vec<Keep> {
    let all_both = vec![Keep::Both; conflicts.len()];
    if conflicts.is_empty() || !(io::stdin().is_terminal() && io::stdout().is_terminal()) {
        return all_both;
    }
    ask(conflicts, &mut io::stdin().lock(), &mut io::stdout()).unwrap_or(all_both)
}

/// Asks about each conflict in turn. A capital letter gives the same answer
/// to the rest of that kind (a file already there, or two of the backup's);
/// the end of the input keeps both for the rest.
pub fn ask(conflicts: &[Conflict], input: &mut impl BufRead, out: &mut impl Write) -> io::Result<Vec<Keep>> {
    let n = conflicts.len();
    let mut keep = Vec::with_capacity(n);
    let mut for_all: [Option<Keep>; 2] = [None, None];
    writeln!(
        out,
        "{n} file{} of the backup {} a name another file has on this disk. Nothing is replaced unless you choose so.",
        if n == 1 { "" } else { "s" },
        if n == 1 { "has" } else { "have" }
    )?;
    for (i, c) in conflicts.iter().enumerate() {
        let kind = usize::from(c.in_backup);
        if let Some(k) = for_all[kind] {
            keep.push(k);
            continue;
        }
        let like = conflicts[i + 1..].iter().filter(|o| o.in_backup == c.in_backup).count();
        describe(out, i, n, c, like)?;
        let (this, other) = if c.in_backup { ('s', 'f') } else { ('r', 'k') };
        let k = loop {
            write!(out, "> ")?;
            out.flush()?;
            let mut line = String::new();
            if input.read_line(&mut line)? == 0 {
                writeln!(out, "\nNo answer: both files are kept for the rest.")?;
                keep.resize(n, Keep::Both);
                return Ok(keep);
            }
            let t = line.trim();
            let mut chars = t.chars();
            let (Some(ch), None) = (chars.next(), chars.next()) else {
                writeln!(out, "Type one letter: {this}, {other} or b (a capital letter: the same for the others like it).")?;
                continue;
            };
            let k = match ch.to_ascii_lowercase() {
                x if x == this => Keep::This,
                x if x == other => Keep::Other,
                'b' => Keep::Both,
                _ => {
                    writeln!(out, "Type one letter: {this}, {other} or b (a capital letter: the same for the others like it).")?;
                    continue;
                }
            };
            if ch.is_ascii_uppercase() {
                for_all[kind] = Some(k);
            }
            break k;
        };
        keep.push(k);
    }
    Ok(keep)
}

fn describe(out: &mut impl Write, i: usize, n: usize, c: &Conflict, like: usize) -> io::Result<()> {
    let newer = |a: i64, b: Option<i64>| if b.is_some_and(|b| a > b) { " (newer)" } else { "" };
    let other_newer = |a: Option<i64>, b: i64| if a.is_some_and(|a| a > b) { " (newer)" } else { "" };
    let when = |t: Option<i64>| t.map_or("modified at an unknown time".to_string(), |t| format!("modified {}", utc(t)));
    let both_as = format!("{:?}", c.both_name);
    writeln!(out)?;
    if c.in_backup {
        let (this, other) = c.labels();
        let (this, other) = (plain(&this), plain(&other));
        writeln!(out, "[{}/{n}] {other} and {this} are both in the backup, and are one name on this disk:", i + 1)?;
        writeln!(out, "    {other}:  {}, {}{}", size(c.other_size), when(c.other_modified), other_newer(c.other_modified, c.modified))?;
        writeln!(out, "    {this}:  {}, {}{}", size(c.size), when(Some(c.modified)), newer(c.modified, c.other_modified))?;
        writeln!(out, "  f  keep {other}")?;
        writeln!(out, "  s  keep {this}")?;
        writeln!(out, "  b  keep both: {this} is restored as {both_as}")?;
    } else {
        writeln!(out, "[{}/{n}] {}: a different file of that name is already there, {}", i + 1, plain(&c.path), plain(&c.other))?;
        writeln!(out, "    from the backup:  {}, {}{}", size(c.size), when(Some(c.modified)), newer(c.modified, c.other_modified))?;
        writeln!(out, "    already there:    {}, {}{}", size(c.other_size), when(c.other_modified), other_newer(c.other_modified, c.modified))?;
        writeln!(out, "  r  replace it with the backup's")?;
        writeln!(out, "  k  keep the one there (the backup's isn't restored)")?;
        writeln!(out, "  b  keep both: the backup's is restored as {both_as}")?;
    }
    let letters = if c.in_backup { "F, S or B" } else { "R, K or B" };
    match like {
        0 => Ok(()),
        1 => writeln!(out, "  {letters}: the same for this and the 1 other like it."),
        _ => writeln!(out, "  {letters}: the same for this and the {like} others like it."),
    }
}

/// `1.2 MB`, `512 bytes`.
pub fn size(b: u64) -> String {
    match b {
        0..1_000 => format!("{b} bytes"),
        1_000..1_000_000 => format!("{:.1} KB", b as f64 / 1e3),
        1_000_000..1_000_000_000 => format!("{:.1} MB", b as f64 / 1e6),
        _ => format!("{:.2} GB", b as f64 / 1e9),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(path: &str, in_backup: bool) -> Conflict {
        Conflict {
            path: path.into(),
            size: 2_100_000,
            modified: 1_760_000_000,
            other: if in_backup { "docs/File.txt".into() } else { "/r/docs/a.txt".into() },
            other_size: 900,
            other_modified: Some(1_700_000_000),
            in_backup,
            both_name: "a (2).txt".into(),
        }
    }

    fn answers(conflicts: &[Conflict], input: &str) -> (Vec<Keep>, String) {
        let mut out = Vec::new();
        let k = ask(conflicts, &mut input.as_bytes(), &mut out).unwrap();
        (k, String::from_utf8(out).unwrap())
    }

    #[test]
    fn each_letter_answers_one_conflict() {
        let cs = [c("docs/a.txt", false), c("docs/b.txt", false), c("docs/c.txt", false), c("docs/file.txt", true), c("docs/x.txt", true)];
        let (k, out) = answers(&cs, "r\nwhat\nk\nb\nf\ns\n");
        assert_eq!(k, [Keep::This, Keep::Other, Keep::Both, Keep::Other, Keep::This]);
        assert!(out.contains("[1/5] docs/a.txt: a different file of that name is already there, /r/docs/a.txt"), "{out}");
        assert!(out.contains("from the backup:  2.1 MB, modified 2025-10-09 08:53 UTC (newer)"), "{out}");
        assert!(out.contains("already there:    900 bytes, modified 2023-11-14 22:13 UTC\n"), "{out}");
        assert!(out.contains("R, K or B: the same for this and the 2 others like it."), "{out}");
        assert!(out.contains("Type one letter: r, k or b"), "{out}");
        assert!(out.contains("[4/5] docs/File.txt and docs/file.txt are both in the backup"), "{out}");
        assert!(out.contains("b  keep both: docs/file.txt is restored as \"a (2).txt\""), "{out}");
    }

    #[test]
    fn a_capital_answers_the_rest_of_that_kind() {
        let cs = [c("a", false), c("file", true), c("b", false), c("c", false), c("x", true)];
        let (k, out) = answers(&cs, "K\nb\nS\n");
        assert_eq!(k, [Keep::Other, Keep::Both, Keep::Other, Keep::Other, Keep::This]);
        assert_eq!(out.matches("> ").count(), 3, "{out}");
    }

    #[test]
    fn names_that_look_the_same_say_their_form() {
        let mut x = c("docs/caf\u{e9}.txt", true);
        x.other = "docs/cafe\u{301}.txt".into();
        let (_, out) = answers(&[x], "b\n");
        assert!(out.contains("docs/cafe\u{301}.txt (NFD: accented letters as a letter plus an accent) and docs/caf\u{e9}.txt (NFC: accented letters as one character)"), "{out}");
        // Names that differ on screen stay as they are.
        let (_, out) = answers(&[c("docs/file.txt", true)], "b\n");
        assert!(out.contains("docs/File.txt and docs/file.txt are both"), "{out}");
    }

    #[test]
    fn names_cannot_steer_the_terminal() {
        assert_eq!(plain("a\u{1b}[2K\r\nb\u{202e}gpj.exe\u{9b}"), "a\u{fffd}[2K\u{fffd}\u{fffd}b\u{fffd}gpj.exe\u{fffd}");
        assert_eq!(plain("caf\u{e9} \u{65e5}\u{672c} \u{1f600}.txt"), "caf\u{e9} \u{65e5}\u{672c} \u{1f600}.txt");
        for in_backup in [false, true] {
            let mut x = c("docs/\u{1b}[1A\u{1b}[2Kx", in_backup);
            x.other = "docs/\u{1b}]0;y\u{7}".into();
            x.both_name = "\u{1b}[8mz".into();
            let (_, out) = answers(&[x], "b\n");
            assert!(!out.contains(['\u{1b}', '\u{7}']), "{out:?}");
        }
    }

    #[test]
    fn no_answer_keeps_both() {
        let cs = [c("a", false), c("b", false), c("c", false)];
        let (k, out) = answers(&cs, "r\n");
        assert_eq!(k, [Keep::This, Keep::Both, Keep::Both]);
        assert!(out.contains("No answer: both files are kept for the rest."));
    }
}
