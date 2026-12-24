//! Leaving the network and deleting the account: the coordinator calls and
//! the plain-words lines, shared by the commands and the app
//! (docs/research/app-leave-delete.md), so the two can't disagree.

use anyhow::{Result, bail};
use sparepact_protocol::{AccountStatus, ChangeEmail, ConfirmEmail, EmailCodeSent, LeaveStatus, PendingChange, change};

use crate::coord::Coordinator;

/// The word the app asks to be typed before it deletes an account.
pub const DELETE_WORD: &str = "DELETE";

fn leave_path(device_id: &str) -> String {
    format!("/v0/devices/{device_id}/leave")
}

/// Starts a proper leave of this device (it stops getting pieces; the
/// service moves the ones it holds).
pub async fn leave_start(c: &Coordinator, device_id: &str) -> Result<LeaveStatus> {
    c.send::<(), _>("POST", &leave_path(device_id), None).await
}

pub async fn leave_status(c: &Coordinator, device_id: &str) -> Result<LeaveStatus> {
    c.get(&leave_path(device_id)).await
}

/// Changes its mind: stay on as a donor.
pub async fn leave_cancel(c: &Coordinator, device_id: &str) -> Result<LeaveStatus> {
    c.send::<(), _>("DELETE", &leave_path(device_id), None).await
}

/// Starts the 7-day countdown to deleting the account.
pub async fn delete_start(c: &Coordinator) -> Result<PendingChange> {
    c.send::<(), _>("DELETE", "/v0/account", None).await
}

/// Cancels the pending account deletion.
pub async fn delete_cancel(c: &Coordinator) -> Result<()> {
    let acct: AccountStatus = c.get("/v0/account").await?;
    let Some(p) = acct.pending.iter().find(|p| p.kind == change::DELETE_ACCOUNT) else {
        bail!("no account deletion is pending");
    };
    c.send_empty::<()>("DELETE", &format!("/v0/pending/{}", p.id), None).await
}

/// Has the coordinator email the account a new code.
pub async fn email_code(c: &Coordinator) -> Result<EmailCodeSent> {
    c.send::<(), _>("POST", "/v0/email/code", None).await
}

/// Confirms the account's address with the code from the email.
pub async fn email_confirm(c: &Coordinator, typed: &str) -> Result<()> {
    let Some(code) = email_code_digits(typed) else { bail!("the code is six digits; copy it from the email") };
    c.send_empty("POST", "/v0/email/confirm", Some(&ConfirmEmail { code })).await
}

/// Corrects an address that isn't confirmed yet.
pub async fn email_change(c: &Coordinator, email: &str) -> Result<()> {
    c.send_empty("POST", "/v0/email", Some(&ChangeEmail { email: email.trim().to_string() })).await
}

/// The six digits of a code as people type or paste it ("123 456").
pub fn email_code_digits(typed: &str) -> Option<String> {
    let digits: String = typed.chars().filter(|c| !c.is_whitespace() && *c != '-').collect();
    (digits.len() == 6 && digits.bytes().all(|b| b.is_ascii_digit())).then_some(digits)
}

/// How far a leave has got, in one line.
pub fn leave_summary(s: &LeaveStatus) -> String {
    format!(
        "{}: {} pieces ({:.2} GB) still here",
        if s.leaving_since.is_some() { "leaving" } else { "not leaving" },
        s.pieces_left,
        s.bytes_left as f64 / 1e9
    )
}

/// Whether the typed word and the tick box allow deleting the account.
pub fn delete_confirmed(word: &str, understood: bool) -> bool {
    understood && word.trim() == DELETE_WORD
}

/// What leaving means for a device that backs up (none for a donate-only
/// one). `other_backup_devices` counts the account's other devices that back up.
pub fn leave_note(can_backup: bool, other_backup_devices: usize) -> Option<&'static str> {
    if !can_backup {
        None
    } else if other_backup_devices == 0 {
        Some(
            "This is your only device that backs up. After it leaves nothing runs your backups; \
             you can still restore with your recovery kit on another computer.",
        )
    } else {
        Some("This device stops backing up. Your other devices and your backups are not affected.")
    }
}

/// Why this device may not remove itself with `remove-device`, if it may
/// not: the coordinator removes the calling device at once, so a donating
/// device's pieces would be dropped (and rebuilt elsewhere by repair) instead
/// of moved first. A device that doesn't donate holds nothing and may.
pub fn own_removal_refused(can_donate: bool) -> Option<&'static str> {
    can_donate.then_some(
        "this device donates space: removing it would drop the pieces it holds; \
         use `sparepact-agent leave` (or \"Leave properly\" in the app) so they move to other donors first",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_code_is_six_digits_however_it_is_typed() {
        for ok in ["123456", " 123 456 ", "123-456"] {
            assert_eq!(email_code_digits(ok).as_deref(), Some("123456"), "{ok}");
        }
        for bad in ["", "12345", "1234567", "12345a", "١٢٣٤٥٦"] {
            assert_eq!(email_code_digits(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_donating_device_leaves_rather_than_removing_itself() {
        assert!(own_removal_refused(true).is_some_and(|m| m.contains("sparepact-agent leave")));
        assert_eq!(own_removal_refused(false), None);
    }

    #[test]
    fn deleting_needs_the_word_and_the_tick() {
        assert!(delete_confirmed("DELETE", true));
        assert!(delete_confirmed("  DELETE ", true));
        assert!(!delete_confirmed("DELETE", false));
        assert!(!delete_confirmed("delete", true));
        assert!(!delete_confirmed("", true));
        assert!(!delete_confirmed("DELETE ME", true));
    }

    #[test]
    fn the_leave_note_depends_on_the_other_backup_devices() {
        assert_eq!(leave_note(false, 0), None);
        assert!(leave_note(true, 0).unwrap().contains("only device that backs up"));
        assert!(leave_note(true, 2).unwrap().contains("Your other devices"));
    }

    #[test]
    fn the_summary_reads_like_the_command_always_did() {
        let s = LeaveStatus { leaving_since: Some(1), pieces_left: 312, bytes_left: 1_234_000_000 };
        assert_eq!(leave_summary(&s), "leaving: 312 pieces (1.23 GB) still here");
        let s = LeaveStatus { leaving_since: None, pieces_left: 0, bytes_left: 0 };
        assert_eq!(leave_summary(&s), "not leaving: 0 pieces (0.00 GB) still here");
    }
}
