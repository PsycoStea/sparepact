//! The service's decisions, kept apart from the Windows calls so they're
//! tested on every system.

use std::{path::PathBuf, time::Duration};

/// The agent's exit code asking to be started again at once (an update or an
/// undo: `sparepact_agent::update::EXIT_RESTART`). Any other exit, 0
/// included, waits first. Never changes: see "What must stay stable" in
/// docs/research/windows-installer.md.
pub const EXIT_RESTART: u32 = 75;
/// Set to `1` in the agent's environment (`sparepact_agent::update::SUPERVISED_ENV`).
pub const SUPERVISED_ENV: &str = "SPAREPACT_SUPERVISED";

const FIRST: Duration = Duration::from_secs(5);
const MAX: Duration = Duration::from_secs(300);
/// A start that stayed up this long resets the wait to `FIRST`.
const STEADY: Duration = Duration::from_secs(600);
const RESTART_DELAY: Duration = Duration::from_secs(1);
/// Restart requests from agents that ran less than this...
const QUICK: Duration = Duration::from_secs(10);
/// ...are honoured this many times in a row, then waited on like failures.
const MAX_QUICK: u32 = 3;

/// How long to wait before starting the agent again.
#[derive(Debug)]
pub struct Backoff {
    next: Duration,
    quick: u32,
}

impl Default for Backoff {
    fn default() -> Self {
        Backoff { next: FIRST, quick: 0 }
    }
}

impl Backoff {
    /// `code`: the agent's exit code, `None` if it couldn't be started.
    /// `ran`: how long it ran.
    pub fn after_exit(&mut self, code: Option<u32>, ran: Duration) -> Duration {
        if ran >= STEADY {
            self.next = FIRST;
        }
        if ran >= QUICK {
            self.quick = 0;
        }
        if code == Some(EXIT_RESTART) && self.quick < MAX_QUICK {
            if ran < QUICK {
                self.quick += 1;
            }
            return RESTART_DELAY;
        }
        let wait = self.next;
        self.next = (self.next * 2).min(MAX);
        wait
    }
}

/// The agent's command line: everything the service passes it.
pub fn agent_args(state: Option<&str>) -> Vec<String> {
    let mut args = vec![];
    if let Some(s) = state.filter(|s| !s.is_empty()) {
        args.extend(["--state".to_string(), s.to_string()]);
    }
    args.extend(["run".to_string(), "--log-file".to_string()]);
    args
}

/// Quotes one argument for a Windows command line (CommandLineToArgvW rules).
pub fn quote_arg(a: &str) -> String {
    if !a.is_empty() && !a.contains([' ', '\t', '"']) {
        return a.to_string();
    }
    let mut out = String::from("\"");
    let mut slashes = 0;
    for c in a.chars() {
        match c {
            '\\' => slashes += 1,
            '"' => {
                out.extend(std::iter::repeat_n('\\', slashes * 2 + 1));
                out.push('"');
                slashes = 0;
            }
            _ => {
                out.extend(std::iter::repeat_n('\\', slashes));
                out.push(c);
                slashes = 0;
            }
        }
    }
    out.extend(std::iter::repeat_n('\\', slashes * 2));
    out.push('"');
    out
}

pub fn command_line(exe: &str, args: &[String]) -> String {
    std::iter::once(quote_arg(exe)).chain(args.iter().map(|a| quote_arg(a))).collect::<Vec<_>>().join(" ")
}

/// The agent token's default DACL: the user and SYSTEM. Without it, an
/// admin's filtered token keeps a default DACL for Administrators (now
/// deny-only) and every process fails to start, 0xC0000142 (spike/windows-s4u).
pub fn default_dacl_sddl(user_sid: &str) -> String {
    format!("D:(A;;GA;;;SY)(A;;GA;;;{user_sid})")
}

/// Adds `name=value` to a Windows environment block (as UTF-16 units,
/// `k=v\0k=v\0\0`), replacing any earlier value of `name`.
pub fn env_block_with(block: &[u16], name: &str, value: &str) -> Vec<u16> {
    let prefix: Vec<u16> = format!("{name}=").encode_utf16().collect();
    let upper = |s: &[u16]| String::from_utf16_lossy(s).to_uppercase();
    let mut out = vec![];
    for var in block.split(|&c| c == 0).take_while(|v| !v.is_empty()) {
        if var.len() >= prefix.len() && upper(&var[..prefix.len()]) == upper(&prefix) {
            continue;
        }
        out.extend_from_slice(var);
        out.push(0);
    }
    out.extend(format!("{name}={value}").encode_utf16());
    out.extend([0, 0]);
    out
}

/// What the installer takes over from a hand install's scheduled task (as
/// the Windows PC's "Sparepact donor"): the agent it runs and its state folder.
#[derive(Debug, PartialEq, Eq)]
pub struct OldTask {
    pub exe: PathBuf,
    pub state: Option<String>,
}

/// Reads a task's action (its program and arguments, joined by a space):
/// the agent's path, quoted or not, maybe inside a PowerShell `-Command`,
/// and its `--state`.
pub fn parse_task_action(action: &str) -> Option<OldTask> {
    const NAME: &str = "sparepact-agent.exe";
    let name = action.to_ascii_lowercase().find(NAME)?;
    let end = name + NAME.len();
    let before = &action[..name];
    let start = match before.rfind(['\'', '"']) {
        // Quoted: the same quote closes it right after the name.
        Some(q) if action[end..].starts_with(&before[q..q + 1]) => q + 1,
        // Unquoted: from the last space before the name.
        _ => before.rfind(char::is_whitespace).map_or(0, |i| i + 1),
    };
    let exe = PathBuf::from(&action[start..end]);
    let state = action[end..].find("--state").map(|i| {
        let rest = action[end + i + "--state".len()..].trim_start_matches([' ', '=']);
        match rest.chars().next() {
            Some(q @ ('\'' | '"')) => rest[1..].split(q).next().unwrap_or("").to_string(),
            _ => rest.split(char::is_whitespace).next().unwrap_or("").to_string(),
        }
    });
    Some(OldTask { exe, state: state.filter(|s| !s.is_empty()) })
}

/// `x.y.z` as numbers.
pub fn parse_version(v: &str) -> Option<(u64, u64, u64)> {
    let mut it = v.trim().split('.').map(|p| p.parse::<u64>().ok());
    Some((it.next()??, it.next()??, it.next()??))
}

/// The version in `sparepact-agent --version`'s output.
pub fn version_in(output: &str) -> Option<String> {
    output.split_whitespace().find(|w| parse_version(w).is_some()).map(str::to_string)
}

pub fn newer(a: &str, b: &str) -> bool {
    matches!((parse_version(a), parse_version(b)), (Some(a), Some(b)) if a > b)
}

/// The app page's port, from the agent's `app.json`.
pub fn app_port(app_json: &[u8]) -> Option<u16> {
    serde_json::from_slice::<serde_json::Value>(app_json).ok()?.get("port")?.as_u64()?.try_into().ok()
}

/// Whether the device donates space, from the agent's `config.json`.
pub fn donates(config_json: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(config_json)
        .ok()
        .and_then(|v| v.get("can_donate")?.as_bool())
        .unwrap_or(false)
}

/// What the removal helper deletes as the user (account-control-p3.md):
/// the agent's folder (it updates itself there), the window's data, the
/// Start menu shortcut, the Startup folder's (the tray icon at sign-in),
/// and for a deleted account the state folder. Every
/// one is the user's to write, so it is deleted with the user's token, never
/// as SYSTEM (a junction would only lead the user to their own files).
pub fn own_paths(kind: &str, agent_dir: &str, app_data_dir: &str, shortcut: &str, startup: &str, state_dir: &str) -> Vec<String> {
    let mut v = vec![agent_dir, app_data_dir, shortcut, startup];
    if kind == sparepact_protocol::removal_kind::ACCOUNT_DELETED {
        v.push(state_dir);
    }
    v.into_iter().filter(|p| !p.trim().is_empty()).map(str::to_string).collect()
}

/// The uninstaller's arguments when the removal helper starts it: silent,
/// and `/HELPER` so it leaves the user's folders to the helper.
pub const UNINSTALL_ARGS: [&str; 2] = ["/S", "/HELPER"];

#[cfg(test)]
mod tests {
    use super::*;

    const S: fn(u64) -> Duration = Duration::from_secs;

    #[test]
    fn failures_back_off_and_a_steady_run_resets() {
        let mut b = Backoff::default();
        let waits: Vec<_> = (0..8).map(|_| b.after_exit(Some(1), S(1)).as_secs()).collect();
        assert_eq!(waits, [5, 10, 20, 40, 80, 160, 300, 300]);
        assert_eq!(b.after_exit(Some(1), S(601)), S(5), "ran 10 minutes");
        assert_eq!(b.after_exit(None, S(0)), S(10), "couldn't start: same back-off");
    }

    #[test]
    fn exit_0_waits_like_a_failure() {
        let mut b = Backoff::default();
        assert_eq!(b.after_exit(Some(0), S(3600)), S(5));
        assert_eq!(b.after_exit(Some(0), S(1)), S(10));
    }

    #[test]
    fn restart_requests_are_quick_but_not_endless() {
        let mut b = Backoff::default();
        // An update after a long run, then the new version undoes itself at once.
        assert_eq!(b.after_exit(Some(EXIT_RESTART), S(86400)), S(1));
        assert_eq!(b.after_exit(Some(EXIT_RESTART), S(2)), S(1));
        assert_eq!(b.after_exit(Some(EXIT_RESTART), S(2)), S(1));
        assert_eq!(b.after_exit(Some(EXIT_RESTART), S(2)), S(1));
        // A fourth quick one in a row is waited on.
        assert_eq!(b.after_exit(Some(EXIT_RESTART), S(2)), S(5));
        assert_eq!(b.after_exit(Some(EXIT_RESTART), S(2)), S(10));
        // A longer run makes restart requests quick again.
        assert_eq!(b.after_exit(Some(EXIT_RESTART), S(60)), S(1));
    }

    #[test]
    fn agent_command_line() {
        assert_eq!(agent_args(None), ["run", "--log-file"]);
        assert_eq!(agent_args(Some("")), ["run", "--log-file"]);
        assert_eq!(agent_args(Some(r"D:\SparePact\state")), ["--state", r"D:\SparePact\state", "run", "--log-file"]);
        assert_eq!(
            command_line(r"C:\Users\A B\AppData\Local\Programs\Sparepact\sparepact-agent.exe", &agent_args(Some(r"D:\x y\"))),
            r#""C:\Users\A B\AppData\Local\Programs\Sparepact\sparepact-agent.exe" --state "D:\x y\\" run --log-file"#
        );
        assert_eq!(quote_arg(r#"a"b"#), r#""a\"b""#);
    }

    #[test]
    fn dacl() {
        assert_eq!(default_dacl_sddl("S-1-5-21-1-2-3-1001"), "D:(A;;GA;;;SY)(A;;GA;;;S-1-5-21-1-2-3-1001)");
    }

    fn w(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    #[test]
    fn environment_block() {
        let block = w("=C:=C:\\\0Path=C:\\Windows\0sparepact_supervised=0\0TEMP=C:\\T\0\0");
        assert_eq!(
            env_block_with(&block, SUPERVISED_ENV, "1"),
            w("=C:=C:\\\0Path=C:\\Windows\0TEMP=C:\\T\0SPAREPACT_SUPERVISED=1\0\0")
        );
        assert_eq!(env_block_with(&w("\0\0"), "A", "1"), w("A=1\0\0"));
    }

    #[test]
    fn old_donor_task() {
        let action = r#"powershell.exe -NoProfile -WindowStyle Hidden -Command "& 'D:\SparePact\bin\sparepact-agent.exe' --state D:\SparePact\state run *>> D:\SparePact\agent.log""#;
        assert_eq!(
            parse_task_action(action),
            Some(OldTask { exe: r"D:\SparePact\bin\sparepact-agent.exe".into(), state: Some(r"D:\SparePact\state".into()) })
        );
    }

    #[test]
    fn other_task_shapes() {
        assert_eq!(
            parse_task_action(r#""C:\Program Files\Spare Pact\sparepact-agent.exe" --state "D:\My State" run"#),
            Some(OldTask { exe: r"C:\Program Files\Spare Pact\sparepact-agent.exe".into(), state: Some(r"D:\My State".into()) })
        );
        assert_eq!(
            parse_task_action(r"C:\sp\sparepact-agent.exe run"),
            Some(OldTask { exe: r"C:\sp\sparepact-agent.exe".into(), state: None })
        );
        assert_eq!(
            parse_task_action(r"C:\sp\Sparepact-Agent.exe --state=C:\st run"),
            Some(OldTask { exe: r"C:\sp\Sparepact-Agent.exe".into(), state: Some(r"C:\st".into()) })
        );
        assert_eq!(
            parse_task_action(r#"powershell -Command "& 'C:\a b\sparepact-agent.exe' --state 'C:\c d' run""#),
            Some(OldTask { exe: r"C:\a b\sparepact-agent.exe".into(), state: Some(r"C:\c d".into()) })
        );
        assert_eq!(parse_task_action("notepad.exe"), None);
    }

    #[test]
    fn versions() {
        assert_eq!(version_in("sparepact-agent 0.2.3\r\n").as_deref(), Some("0.2.3"));
        assert!(newer("0.2.10", "0.2.9"));
        assert!(!newer("0.2.3", "0.2.3"));
        assert!(!newer("junk", "0.2.3"));
    }

    #[test]
    fn agent_files() {
        assert_eq!(app_port(br#"{"port": 7450}"#), Some(7450));
        assert_eq!(app_port(b"{}"), None);
        assert!(donates(b"{\n  \"can_donate\": true\n}"));
        assert!(!donates(br#"{"can_donate": false}"#));
        assert!(!donates(b"not json"));
    }

    #[test]
    fn the_user_side_of_a_removal() {
        use sparepact_protocol::removal_kind::{ACCOUNT_DELETED, REMOVED};
        let p = |k| own_paths(k, r"C:\U\a\Programs\Sparepact", r"C:\U\a\org.sparepact.desktop", "", r"C:\U\a\Startup\Sparepact.lnk", r"C:\U\a\sparepact");
        assert_eq!(p(REMOVED), [r"C:\U\a\Programs\Sparepact", r"C:\U\a\org.sparepact.desktop", r"C:\U\a\Startup\Sparepact.lnk"], "the state folder stays");
        // An install from before the tray icon has no Startup shortcut recorded.
        assert_eq!(own_paths(REMOVED, "A", "B", "C", "", "S"), ["A", "B", "C"]);
        assert_eq!(p(ACCOUNT_DELETED).last().unwrap(), r"C:\U\a\sparepact");
        assert_eq!(UNINSTALL_ARGS, ["/S", "/HELPER"]);
    }
}
