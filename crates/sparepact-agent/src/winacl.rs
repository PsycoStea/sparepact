//! The state folder's permissions on Windows: this user, SYSTEM and
//! Administrators, nobody else, whatever the folder carried before.
//!
//! `icacls /grant:r` (until 0.2.49) replaced only those three entries: one
//! naming somebody else, on a folder that existed already, stayed, and the
//! keys written next inherited it. Here the whole list is replaced.

use std::{io, os::windows::ffi::OsStrExt, path::Path, ptr::null_mut};

use anyhow::{Result, bail};
use windows_sys::Win32::{
    Foundation::{CloseHandle, LocalFree},
    Security::{
        ACL,
        Authorization::{
            ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
            SetNamedSecurityInfoW,
        },
        DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, GetTokenInformation, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSID,
        TOKEN_QUERY, TOKEN_USER, TokenUser,
    },
    System::Threading::{GetCurrentProcess, OpenProcessToken},
};

const SYSTEM: &str = "S-1-5-18";
const ADMINISTRATORS: &str = "S-1-5-32-544";

/// Freed with `LocalFree` when dropped.
struct Local(*mut core::ffi::c_void);

impl Drop for Local {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0) };
    }
}

fn wide(p: &std::ffi::OsStr) -> Vec<u16> {
    p.encode_wide().chain([0]).collect()
}

fn win(code: u32) -> Result<()> {
    if code == 0 { Ok(()) } else { Err(io::Error::from_raw_os_error(code as i32).into()) }
}

fn sid_text(sid: PSID) -> Result<String> {
    unsafe {
        let mut s = null_mut();
        if ConvertSidToStringSidW(sid, &mut s) == 0 {
            return Err(io::Error::last_os_error().into());
        }
        let _free = Local(s as _);
        let n = (0..).take_while(|&i| *s.add(i) != 0).count();
        Ok(String::from_utf16_lossy(std::slice::from_raw_parts(s, n)))
    }
}

/// The user this program runs as (its token, not the USERNAME variable).
fn me() -> Result<String> {
    unsafe {
        let mut t = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut t) == 0 {
            return Err(io::Error::last_os_error().into());
        }
        let mut buf = [0u64; 128];
        let mut n = 0;
        let ok = GetTokenInformation(t, TokenUser, buf.as_mut_ptr() as _, size_of_val(&buf) as u32, &mut n);
        let e = io::Error::last_os_error();
        CloseHandle(t);
        if ok == 0 {
            return Err(e.into());
        }
        sid_text((*(buf.as_ptr() as *const TOKEN_USER)).User.Sid)
    }
}

fn owner(dir: &Path) -> Result<String> {
    unsafe {
        let (mut sid, mut sd) = (null_mut(), null_mut());
        win(GetNamedSecurityInfoW(wide(dir.as_os_str()).as_ptr(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &mut sid, null_mut(), null_mut(), null_mut(), &mut sd))?;
        let _free = Local(sd);
        sid_text(sid)
    }
}

/// Whether a state folder owned by `owner` can hold `me`'s keys. An owner can
/// always change the permissions back, so nobody else's folder will do.
/// Administrators owns what an elevated program makes.
fn owner_ok(owner: &str, me: &str) -> bool {
    [me, SYSTEM, ADMINISTRATORS].contains(&owner)
}

/// Leaves `dir` to this user, SYSTEM and Administrators, and to nothing
/// inherited. Refuses a folder that belongs to anyone else.
pub fn own_only(dir: &Path) -> Result<()> {
    let me = me()?;
    let owner = owner(dir)?;
    if !owner_ok(&owner, &me) {
        bail!("the folder belongs to another account on this PC ({owner}): choose another one");
    }
    let sddl = format!("D:P(A;OICI;FA;;;{me})(A;OICI;FA;;;{SYSTEM})(A;OICI;FA;;;{ADMINISTRATORS})");
    unsafe {
        let mut sd = null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(wide(sddl.as_ref()).as_ptr(), SDDL_REVISION_1, &mut sd, null_mut()) == 0 {
            return Err(io::Error::last_os_error().into());
        }
        let _free = Local(sd);
        let (mut present, mut defaulted) = (0, 0);
        let mut acl: *mut ACL = null_mut();
        // A null list would let everybody in.
        if GetSecurityDescriptorDacl(sd, &mut present, &mut acl, &mut defaulted) == 0 || present == 0 || acl.is_null() {
            bail!("couldn't build the folder's permissions");
        }
        win(SetNamedSecurityInfoW(
            wide(dir.as_os_str()).as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            acl,
            null_mut(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `icacls`' entries for `p`, one a line.
    fn entries(p: &Path) -> Vec<String> {
        let o = std::process::Command::new("icacls").arg(p).output().unwrap();
        let t = String::from_utf8_lossy(&o.stdout).replace(&p.display().to_string(), "");
        t.lines().map(str::trim).filter(|l| l.contains(":(")).map(str::to_string).collect()
    }

    #[test]
    fn only_the_user_system_and_administrators_are_left() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("state");
        std::fs::create_dir(&dir).unwrap();
        // Everyone (S-1-1-0), as on a folder someone prepared.
        assert!(std::process::Command::new("icacls").arg(&dir).args(["/grant", "*S-1-1-0:(OI)(CI)F"]).output().unwrap().status.success());
        let before = entries(&dir).len();
        own_only(&dir).unwrap();
        std::fs::write(dir.join("device.key"), b"k").unwrap();
        let (d, f) = (entries(&dir), entries(&dir.join("device.key")));
        assert!(before > 3, "the control: the folder did carry more ({before})");
        assert_eq!((d.len(), f.len()), (3, 3), "{d:?} {f:?}");
        assert!(d.iter().all(|l| !l.contains("(I)")), "nothing inherited: {d:?}");
        own_only(&dir).unwrap();
        assert_eq!(entries(&dir).len(), 3, "the same again");
    }

    #[test]
    fn whose_folder() {
        assert!(owner_ok("S-1-5-21-1", "S-1-5-21-1") && owner_ok(SYSTEM, "S-1-5-21-1") && owner_ok(ADMINISTRATORS, "S-1-5-21-1"));
        assert!(!owner_ok("S-1-5-21-2", "S-1-5-21-1"));
    }
}
