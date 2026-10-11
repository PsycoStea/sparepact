//! Starting the agent as the user, the sequence spike/windows-s4u proved
//! (run 5): an S4U logon, the token filtered to what UAC gives a normal
//! sign-in, the user's profile and environment, an empty desktop name. Plus
//! a job object that kills the agent when the service lets go of it.

use std::{
    mem::{size_of, zeroed},
    ptr::{null, null_mut},
};

use windows_sys::Win32::{
    Foundation::*,
    Security::{
        Authentication::Identity::*,
        Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1},
        *,
    },
    System::{Environment::*, JobObjects::*, Pipes::CreatePipe, Threading::*},
    UI::Shell::{LoadUserProfileW, PROFILEINFOW, UnloadUserProfile},
};

use super::{Handle, Result, Sid, last_error, token_user_sid, wide};
use crate::logic::default_dacl_sddl;

/// NTSTATUS when the account lacks "Log on as a batch job".
pub const STATUS_LOGON_TYPE_NOT_GRANTED: u32 = 0xC000_015B;

#[derive(Debug)]
pub struct LogonError {
    pub status: u32,
    pub substatus: u32,
    pub what: String,
}

impl LogonError {
    pub fn not_granted(&self) -> bool {
        self.status == STATUS_LOGON_TYPE_NOT_GRANTED || self.substatus == STATUS_LOGON_TYPE_NOT_GRANTED
    }
}

impl std::fmt::Display for LogonError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: 0x{:08x} (sub 0x{:08x})", self.what, self.status, self.substatus)
    }
}

fn lsa_string(s: &'static [u8]) -> LSA_STRING {
    LSA_STRING { Length: s.len() as u16, MaximumLength: s.len() as u16, Buffer: s.as_ptr() as *mut u8 }
}

/// An MSV1_0 S4U logon (Batch, as Task Scheduler's S4U tasks): a token for
/// the account without its password. Needs SeTcbPrivilege (SYSTEM).
pub fn s4u_logon(domain: &str, user: &str) -> std::result::Result<Handle, LogonError> {
    let err = |what: &str, status: i32, sub: i32| LogonError { status: status as u32, substatus: sub as u32, what: what.to_string() };
    unsafe {
        let origin = lsa_string(b"sparepact-service");
        let (mut lsa, mut mode): (HANDLE, u32) = (null_mut(), 0);
        let st = LsaRegisterLogonProcess(&origin, &mut lsa, &mut mode);
        if st != 0 {
            return Err(err("connecting to the LSA", st, 0));
        }
        let result = (|| {
            let pkg = lsa_string(b"MICROSOFT_AUTHENTICATION_PACKAGE_V1_0");
            let mut pkg_id = 0u32;
            let st = LsaLookupAuthenticationPackage(lsa, &pkg, &mut pkg_id);
            if st != 0 {
                return Err(err("finding MSV1_0", st, 0));
            }
            // MSV1_0_S4U_LOGON with its two strings right after it.
            let u: Vec<u16> = user.encode_utf16().collect();
            let d: Vec<u16> = domain.encode_utf16().collect();
            let head = size_of::<MSV1_0_S4U_LOGON>();
            let total = head + (u.len() + d.len()) * 2;
            let mut buf = vec![0u64; total.div_ceil(8)];
            let base = buf.as_mut_ptr() as *mut u8;
            let up = base.add(head) as *mut u16;
            std::ptr::copy_nonoverlapping(u.as_ptr(), up, u.len());
            let dp = up.add(u.len());
            std::ptr::copy_nonoverlapping(d.as_ptr(), dp, d.len());
            let s4u = base as *mut MSV1_0_S4U_LOGON;
            (*s4u).MessageType = MsV1_0S4ULogon;
            (*s4u).Flags = 0;
            (*s4u).UserPrincipalName = LSA_UNICODE_STRING { Length: (u.len() * 2) as u16, MaximumLength: (u.len() * 2) as u16, Buffer: up };
            (*s4u).DomainName = LSA_UNICODE_STRING { Length: (d.len() * 2) as u16, MaximumLength: (d.len() * 2) as u16, Buffer: dp };

            let mut source: TOKEN_SOURCE = zeroed();
            for (i, b) in b"Sprpct\0\0".iter().enumerate() {
                source.SourceName[i] = *b as i8;
            }
            AllocateLocallyUniqueId(&mut source.SourceIdentifier);
            let (mut profile, mut profile_len) = (null_mut(), 0u32);
            let (mut luid, mut quotas): (LUID, QUOTA_LIMITS) = (zeroed(), zeroed());
            let (mut token, mut sub): (HANDLE, i32) = (null_mut(), 0);
            let st = LsaLogonUser(
                lsa,
                &origin,
                SECURITY_LOGON_TYPE::Batch,
                pkg_id,
                base as _,
                total as u32,
                null(),
                &source,
                &mut profile,
                &mut profile_len,
                &mut luid,
                &mut token,
                &mut quotas,
                &mut sub,
            );
            if !profile.is_null() {
                LsaFreeReturnBuffer(profile);
            }
            if st != 0 {
                return Err(err(&format!("S4U logon for {domain}\\{user}"), st, sub));
            }
            Ok(Handle(token))
        })();
        LsaDeregisterLogonProcess(lsa);
        result
    }
}

/// Grants the account "Log on as a batch job", which S4U needs (held by
/// Administrators by default; unverified on Home edition).
pub fn grant_batch_logon(sid: &str) -> Result<()> {
    let sid = Sid::parse(sid)?;
    unsafe {
        let attrs: LSA_OBJECT_ATTRIBUTES = zeroed();
        let mut policy: LSA_HANDLE = 0;
        let st = LsaOpenPolicy(null(), &attrs, (POLICY_CREATE_ACCOUNT | POLICY_LOOKUP_NAMES) as u32, &mut policy);
        if st != 0 {
            return Err(format!("opening the local security policy: 0x{:08x}", st as u32));
        }
        let mut right: Vec<u16> = "SeBatchLogonRight".encode_utf16().collect();
        let name = LSA_UNICODE_STRING { Length: (right.len() * 2) as u16, MaximumLength: (right.len() * 2) as u16, Buffer: right.as_mut_ptr() };
        let st = LsaAddAccountRights(policy, sid.0, &name, 1);
        LsaClose(policy);
        if st != 0 {
            return Err(format!("granting \"Log on as a batch job\": 0x{:08x}", st as u32));
        }
        Ok(())
    }
}

/// Makes a token what UAC gives a normal sign-in: Administrators deny-only,
/// privileges removed, medium integrity, the user as owner and a default
/// DACL for the user + SYSTEM. Leaving out any step gives either an elevated
/// agent or 0xC0000142 at every start (spike/windows-s4u).
pub fn filter_token(token: &Handle) -> Result<Handle> {
    unsafe {
        let mut raw: HANDLE = null_mut();
        if CreateRestrictedToken(token.0, LUA_TOKEN | DISABLE_MAX_PRIVILEGE, 0, null(), 0, null(), 0, null(), &mut raw) == 0 {
            return Err(last_error("CreateRestrictedToken"));
        }
        let lua = Handle(raw);
        let medium = Sid::parse("S-1-16-8192")?;
        let label = TOKEN_MANDATORY_LABEL { Label: SID_AND_ATTRIBUTES { Sid: medium.0, Attributes: 0x20 } }; // SE_GROUP_INTEGRITY
        let len = size_of::<TOKEN_MANDATORY_LABEL>() as u32 + GetLengthSid(medium.0);
        if SetTokenInformation(lua.0, TokenIntegrityLevel, &label as *const _ as _, len) == 0 {
            return Err(last_error("setting medium integrity"));
        }
        let mut buf = vec![0u64; 128];
        let mut n = 0u32;
        if GetTokenInformation(lua.0, TokenUser, buf.as_mut_ptr() as _, 1024, &mut n) == 0 {
            return Err(last_error("reading the token's user"));
        }
        let owner = TOKEN_OWNER { Owner: (*(buf.as_ptr() as *const TOKEN_USER)).User.Sid };
        if SetTokenInformation(lua.0, TokenOwner, &owner as *const _ as _, size_of::<TOKEN_OWNER>() as u32) == 0 {
            return Err(last_error("setting the token's owner"));
        }
        let sddl = default_dacl_sddl(&token_user_sid(lua.0)?);
        let mut sd = null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(wide(&sddl).as_ptr(), SDDL_REVISION_1, &mut sd, null_mut()) == 0 {
            return Err(last_error(&format!("reading {sddl}")));
        }
        let (mut present, mut defaulted, mut acl) = (0, 0, null_mut());
        GetSecurityDescriptorDacl(sd, &mut present, &mut acl, &mut defaulted);
        let dd = TOKEN_DEFAULT_DACL { DefaultDacl: acl };
        let ok = SetTokenInformation(lua.0, TokenDefaultDacl, &dd as *const _ as _, size_of::<TOKEN_DEFAULT_DACL>() as u32);
        LocalFree(sd as _);
        if ok == 0 {
            return Err(last_error("setting the token's default DACL"));
        }
        Ok(lua)
    }
}

/// This process's own token, filtered (the elevated installer running the
/// user's agent: never elevated, since the agent's folder is the user's).
pub fn own_filtered_token() -> Result<Handle> {
    unsafe {
        let mut raw = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT, &mut raw) == 0 {
            return Err(last_error("OpenProcessToken"));
        }
        filter_token(&Handle(raw))
    }
}

/// The user's profile loaded (HKCU, the known folders) for as long as this
/// lives.
pub struct Profile<'a> {
    token: &'a Handle,
    profile: HANDLE,
}

impl<'a> Profile<'a> {
    pub fn load(token: &'a Handle, user: &str) -> Result<Profile<'a>> {
        unsafe {
            let mut name = wide(user);
            let mut pi: PROFILEINFOW = zeroed();
            pi.dwSize = size_of::<PROFILEINFOW>() as u32;
            pi.dwFlags = 1; // PI_NOUI
            pi.lpUserName = name.as_mut_ptr();
            if LoadUserProfileW(token.0, &mut pi) == 0 {
                return Err(last_error("loading the user's profile"));
            }
            Ok(Profile { token, profile: pi.hProfile })
        }
    }
}

impl Drop for Profile<'_> {
    fn drop(&mut self) {
        unsafe { UnloadUserProfile(self.token.0, self.profile) };
    }
}

/// The user's environment block (LOCALAPPDATA, USERPROFILE, TEMP, and their
/// own variables from HKCU\Environment), as UTF-16 units.
pub fn environment(token: &Handle) -> Result<Vec<u16>> {
    unsafe {
        let mut env = null_mut();
        if CreateEnvironmentBlock(&mut env, token.0, 0) == 0 {
            return Err(last_error("building the user's environment"));
        }
        let p = env as *const u16;
        let mut n = 0;
        while !(*p.add(n) == 0 && *p.add(n + 1) == 0) {
            n += 1;
        }
        let block = std::slice::from_raw_parts(p, n + 2).to_vec();
        DestroyEnvironmentBlock(env);
        Ok(block)
    }
}

pub struct Started {
    pub process: Handle,
    pub pid: u32,
    /// Closing it kills the agent and anything it started.
    pub job: Option<Handle>,
}

pub struct StartOptions<'a> {
    pub env: Option<&'a [u16]>,
    /// An empty desktop name: Windows gives the logon session a window
    /// station of its own (the service). `false`: inherit ours (the installer).
    pub own_desktop: bool,
    pub job: bool,
    /// Where the program's output goes (inheritable handle).
    pub stdout: Option<HANDLE>,
}

pub fn start(token: &Handle, command_line: &str, opts: StartOptions) -> Result<Started> {
    unsafe {
        let job = if opts.job {
            let job = Handle::valid(CreateJobObjectW(null(), null()), "CreateJobObjectW")?;
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if SetInformationJobObject(
                job.0,
                JobObjectExtendedLimitInformation,
                &info as *const _ as _,
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            ) == 0
            {
                return Err(last_error("SetInformationJobObject"));
            }
            Some(job)
        } else {
            None
        };
        let mut line = wide(command_line);
        let mut desktop = wide("");
        let mut si: STARTUPINFOW = zeroed();
        si.cb = size_of::<STARTUPINFOW>() as u32;
        if opts.own_desktop {
            si.lpDesktop = desktop.as_mut_ptr();
        }
        if let Some(out) = opts.stdout {
            si.dwFlags |= STARTF_USESTDHANDLES;
            si.hStdOutput = out;
            si.hStdError = out;
        }
        let mut flags = CREATE_NO_WINDOW | CREATE_SUSPENDED;
        if opts.env.is_some() {
            flags |= CREATE_UNICODE_ENVIRONMENT;
        }
        let mut proc: PROCESS_INFORMATION = zeroed();
        let ok = CreateProcessAsUserW(
            token.0,
            null(),
            line.as_mut_ptr(),
            null(),
            null(),
            opts.stdout.is_some() as i32,
            flags,
            opts.env.map_or(null(), |e| e.as_ptr() as _),
            null(),
            &si,
            &mut proc,
        );
        if ok == 0 {
            return Err(last_error(&format!("starting {command_line}")));
        }
        let process = Handle(proc.hProcess);
        let thread = Handle(proc.hThread);
        if let Some(job) = &job {
            if AssignProcessToJobObject(job.0, process.0) == 0 {
                let e = last_error("AssignProcessToJobObject");
                TerminateProcess(process.0, 1);
                return Err(e);
            }
        }
        ResumeThread(thread.0);
        Ok(Started { process, pid: proc.dwProcessId, job })
    }
}

/// Runs a program with `token` and returns its exit code and output.
pub fn output(token: &Handle, command_line: &str, timeout_ms: u32) -> Result<(u32, String)> {
    unsafe {
        let sa = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: null_mut(), bInheritHandle: 1 };
        let (mut read, mut write) = (null_mut(), null_mut());
        if CreatePipe(&mut read, &mut write, &sa, 0) == 0 {
            return Err(last_error("CreatePipe"));
        }
        let (read, write) = (Handle(read), Handle(write));
        // Only the write end is the child's.
        SetHandleInformation(read.0, HANDLE_FLAG_INHERIT, 0);
        let child = start(token, command_line, StartOptions { env: None, own_desktop: false, job: true, stdout: Some(write.0) })?;
        drop(write);
        let mut out = vec![];
        let mut buf = [0u8; 4096];
        loop {
            let mut n = 0u32;
            if windows_sys::Win32::Storage::FileSystem::ReadFile(read.0, buf.as_mut_ptr(), buf.len() as u32, &mut n, null_mut()) == 0 || n == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n as usize]);
        }
        if WaitForSingleObject(child.process.0, timeout_ms) != WAIT_OBJECT_0 {
            return Err(format!("{command_line} didn't finish in time"));
        }
        let mut code = 0u32;
        GetExitCodeProcess(child.process.0, &mut code);
        Ok((code, String::from_utf8_lossy(&out).into_owned()))
    }
}
