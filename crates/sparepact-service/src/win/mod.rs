//! The Windows side: the service (`svc`), starting the agent as the user
//! (`launch`) and the installer's helper commands (`setup`).

mod launch;
mod removed;
mod setup;
mod svc;

use std::{
    ffi::OsStr,
    fs::{self, OpenOptions},
    io::Write,
    os::windows::ffi::OsStrExt,
    path::{Path, PathBuf},
    ptr::{null, null_mut},
};

use windows_sys::Win32::{
    Foundation::{CloseHandle, GetLastError, HANDLE, INVALID_HANDLE_VALUE, LocalFree},
    Security::{
        Authorization::{ConvertSidToStringSidW, ConvertStringSidToSidW},
        GetTokenInformation, LookupAccountSidW, PSID, TOKEN_USER, TokenUser,
    },
    System::{
        Registry::{
            HKEY, HKEY_LOCAL_MACHINE, KEY_WRITE, REG_OPTION_NON_VOLATILE, REG_SZ, RRF_RT_REG_SZ, RegCloseKey,
            RegCreateKeyExW, RegGetValueW, RegSetValueExW,
        },
        SystemInformation::GetSystemTime,
    },
};

pub type Result<T> = std::result::Result<T, String>;

pub const SERVICE_NAME: &str = "Sparepact";
const PARAMS_KEY: &str = r"SYSTEM\CurrentControlSet\Services\Sparepact\Parameters";

pub fn main() -> i32 {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(String::as_str).unwrap_or("");
    let rest = args.get(1..).unwrap_or(&[]);
    match cmd {
        "--version" | "version" => {
            println!("sparepact-service {}", crate::VERSION);
            0
        }
        "run" => match svc::dispatch() {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("{e} (this command is for Windows' service manager)");
                1
            }
        },
        "check-user" | "stop" | "keep-agent" | "install" | "wait-page" | "is-donor" | "uninstall" => setup::run(cmd, rest),
        // Run as the user by the service during a removal (removed.rs), and
        // by the uninstaller.
        "remove-own-files" => {
            let paths: Vec<String> = rest.chunks(2).filter(|c| c.len() == 2 && c[0] == "--path").map(|c| c[1].clone()).collect();
            removed::remove_own_files(&paths).unwrap_or_else(|e| {
                eprintln!("{e}");
                1
            })
        }
        _ => {
            eprintln!("usage: sparepact-service run | check-user | stop | keep-agent | install | wait-page | is-donor | uninstall (see the source)");
            2
        }
    }
}

/// `--name value` from a command's arguments.
pub fn flag<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).map(String::as_str)
}

pub fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain([0]).collect()
}

/// # Safety
/// `p` points to a NUL-terminated UTF-16 string.
pub unsafe fn from_wide(p: *const u16) -> String {
    unsafe {
        let mut n = 0;
        while *p.add(n) != 0 {
            n += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
    }
}

pub fn last_error(what: &str) -> String {
    format!("{what}: Windows error {}", unsafe { GetLastError() })
}

/// A handle closed when dropped.
pub struct Handle(pub HANDLE);

impl Handle {
    pub fn valid(h: HANDLE, what: &str) -> Result<Handle> {
        if h.is_null() || h == INVALID_HANDLE_VALUE { Err(last_error(what)) } else { Ok(Handle(h)) }
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe { CloseHandle(self.0) };
        }
    }
}

// Kernel handles may be used from any thread.
unsafe impl Send for Handle {}
unsafe impl Sync for Handle {}

/// A token's user as a string SID (`S-1-5-21-...`).
pub fn token_user_sid(token: HANDLE) -> Result<String> {
    unsafe {
        let mut buf = vec![0u64; 128];
        let mut n = 0u32;
        if GetTokenInformation(token, TokenUser, buf.as_mut_ptr() as _, 1024, &mut n) == 0 {
            return Err(last_error("reading the token's user"));
        }
        sid_string((*(buf.as_ptr() as *const TOKEN_USER)).User.Sid)
    }
}

pub fn sid_string(sid: PSID) -> Result<String> {
    unsafe {
        let mut s = null_mut();
        if ConvertSidToStringSidW(sid, &mut s) == 0 {
            return Err(last_error("ConvertSidToStringSidW"));
        }
        let out = from_wide(s);
        LocalFree(s as _);
        Ok(out)
    }
}

/// A string SID as a SID, freed when dropped.
pub struct Sid(pub PSID);

impl Sid {
    pub fn parse(s: &str) -> Result<Sid> {
        let mut p = null_mut();
        if unsafe { ConvertStringSidToSidW(wide(s).as_ptr(), &mut p) } == 0 {
            return Err(last_error(&format!("reading the SID {s}")));
        }
        Ok(Sid(p))
    }
}

impl Drop for Sid {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0 as _) };
    }
}

/// An account's domain (the computer, for a local account) and name,
/// looked up each time so a renamed account still works.
pub fn account_of(sid: &str) -> Result<(String, String)> {
    let sid = Sid::parse(sid)?;
    unsafe {
        let (mut n, mut d) = ([0u16; 256], [0u16; 256]);
        let (mut nn, mut dn, mut kind) = (256u32, 256u32, 0);
        if LookupAccountSidW(null(), sid.0, n.as_mut_ptr(), &mut nn, d.as_mut_ptr(), &mut dn, &mut kind) == 0 {
            return Err(last_error("looking up the account (was it removed?)"));
        }
        Ok((from_wide(d.as_ptr()), from_wide(n.as_ptr())))
    }
}

/// The service's settings, written by `install`.
#[derive(Debug, Default)]
pub struct Params {
    pub user_sid: String,
    pub agent_path: String,
    /// Empty: the agent's default (`%LOCALAPPDATA%\sparepact`).
    pub state_path: String,
}

impl Params {
    pub fn load() -> Result<Params> {
        Ok(Params {
            user_sid: reg_get("UserSid")?.ok_or("the service has no UserSid setting: reinstall Sparepact")?,
            agent_path: reg_get("AgentPath")?.ok_or("the service has no AgentPath setting: reinstall Sparepact")?,
            state_path: reg_get("StatePath")?.unwrap_or_default(),
        })
    }

    pub fn save(&self) -> Result<()> {
        unsafe {
            let mut key: HKEY = null_mut();
            let e = RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                wide(PARAMS_KEY).as_ptr(),
                0,
                null(),
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE,
                null(),
                &mut key,
                null_mut(),
            );
            if e != 0 {
                return Err(format!("opening the service's settings: Windows error {e}"));
            }
            let mut result = Ok(());
            for (name, value) in [("UserSid", &self.user_sid), ("AgentPath", &self.agent_path), ("StatePath", &self.state_path)] {
                let v = wide(value);
                let e = RegSetValueExW(key, wide(name).as_ptr(), 0, REG_SZ, v.as_ptr() as _, (v.len() * 2) as u32);
                if e != 0 {
                    result = Err(format!("saving the service's {name} setting: Windows error {e}"));
                }
            }
            RegCloseKey(key);
            result
        }
    }

    /// The state folder the agent uses.
    pub fn state_dir(&self) -> PathBuf {
        if self.state_path.is_empty() { default_state_dir() } else { PathBuf::from(&self.state_path) }
    }
}

/// The agent's default state folder for the user running this program
/// (the installer runs elevated as that user).
pub fn default_state_dir() -> PathBuf {
    PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap_or_default()).join("sparepact")
}

fn reg_get(name: &str) -> Result<Option<String>> {
    reg_get_in(PARAMS_KEY, name)
}

/// A string value under `HKLM\{key}` (64-bit view), if it exists.
pub fn reg_get_in(key: &str, name: &str) -> Result<Option<String>> {
    unsafe {
        let mut buf = vec![0u16; 2048];
        let mut len = (buf.len() * 2) as u32;
        let e = RegGetValueW(
            HKEY_LOCAL_MACHINE,
            wide(key).as_ptr(),
            wide(name).as_ptr(),
            RRF_RT_REG_SZ,
            null_mut(),
            buf.as_mut_ptr() as _,
            &mut len,
        );
        match e {
            0 => Ok(Some(from_wide(buf.as_ptr()))),
            2 => Ok(None), // ERROR_FILE_NOT_FOUND
            e => Err(format!("reading the service's {name} setting: Windows error {e}")),
        }
    }
}

/// The SID of the user this process runs as.
pub fn process_user_sid() -> Result<String> {
    use windows_sys::Win32::{
        Security::TOKEN_QUERY,
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };
    unsafe {
        let mut raw = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) == 0 {
            return Err(last_error("OpenProcessToken"));
        }
        let h = Handle(raw);
        token_user_sid(h.0)
    }
}

/// The service's own log, `service.log` beside this program, kept to 1 MB
/// with one old file. In Program Files only administrators can write, so
/// nobody else can lead SYSTEM's writes elsewhere (until 0.2.49 it was in
/// `C:\ProgramData\Sparepact`, a folder any user could make first).
pub struct Log {
    path: PathBuf,
}

impl Log {
    pub fn service() -> Log {
        let exe = std::env::current_exe().unwrap_or_default();
        Log { path: exe.with_file_name("service.log") }
    }

    pub fn say(&self, msg: &str) {
        if fs::metadata(&self.path).is_ok_and(|m| m.len() > 1024 * 1024) {
            let mut old = self.path.clone().into_os_string();
            old.push(".1");
            let _ = fs::rename(&self.path, old);
        }
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&self.path) {
            let _ = writeln!(f, "{} {msg}", now());
        }
    }
}

/// UTC, `2026-10-11 14:03:07Z`.
fn now() -> String {
    let mut t = unsafe { std::mem::zeroed() };
    unsafe { GetSystemTime(&mut t) };
    let t: windows_sys::Win32::Foundation::SYSTEMTIME = t;
    format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}Z", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond)
}

pub fn exists(p: &str) -> bool {
    Path::new(p).is_file()
}
