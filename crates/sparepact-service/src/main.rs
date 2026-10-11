//! `sparepact-service`: the Windows service that starts the Sparepact agent
//! as the user who installed it, keeps it running and stops it
//! (docs/research/windows-installer.md). It never touches backups, the
//! network or the user's files, and it never runs the agent as SYSTEM: the
//! agent's folder is the user's to write.
//!
//! The same program has the installer's helper commands, run elevated by the
//! NSIS script (packaging/windows/sparepact.nsi):
//!
//! ```text
//! sparepact-service run                       started by Windows
//! sparepact-service check-user [--user-sid S] the elevated user is the one signed in
//! sparepact-service stop                      stops the service if it's installed
//! sparepact-service keep-agent --agent P --version V
//!                                             exit 0: the agent at P is newer than V
//! sparepact-service install --agent P --user-sid S [--state P]
//!                                             takes over a hand install's task,
//!                                             registers and starts the service
//! sparepact-service wait-page [--secs N]      waits for the app's page
//! sparepact-service is-donor [--state P]      exit 0: this device donates space
//! sparepact-service uninstall                 stops and deletes the service
//! ```
//!
//! Exit codes: 0 done, 1 failed (or "no" for keep-agent, is-donor and
//! wait-page), 2 bad arguments, 10 the elevated user isn't the signed-in user
//! (a standard user who typed an administrator's password), 11 no signed-in
//! user found.

// Used only by the Windows code; tested everywhere.
#[cfg_attr(not(windows), allow(dead_code))]
mod logic;
#[cfg(windows)]
mod win;

/// This build's version (`SPAREPACT_BUILD_VERSION` at build time overrides
/// Cargo's, for lab builds), as the agent's.
pub const VERSION: &str = match option_env!("SPAREPACT_BUILD_VERSION") {
    Some(v) if !v.is_empty() => v,
    _ => env!("CARGO_PKG_VERSION"),
};

#[cfg(not(windows))]
fn main() {
    eprintln!("sparepact-service {VERSION} is the Windows service; on this system run `sparepact-agent run`");
    std::process::exit(2);
}

#[cfg(windows)]
fn main() {
    std::process::exit(win::main())
}
