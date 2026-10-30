//! Linux notification backend using `notify-rust` with XDG action buttons.
//!
//! On Linux, `notify-rust` supports interactive action buttons via the
//! XDG Desktop Notification specification. The user can click one of
//! four actions directly in the notification, corresponding to the
//! session-scoped choices: allow_once / allow_session / deny_once /
//! deny_session.

use super::DialogChoice;

/// Show a Linux desktop notification with action buttons for network approval.
///
/// Uses `notify-rust` to create an XDG notification with action buttons.
/// Blocks until the user clicks a button or the notification is
/// closed/dismissed.
///
/// The caller sanitizes the (untrusted) host before it reaches the
/// notification body markup.
pub fn show_linux_notification(host: &str, timeout_secs: u64) -> DialogChoice {
    use notify_rust::{Notification, Timeout};

    let result = Notification::new()
        .appname("nono")
        .summary("nono: Network access blocked")
        .body(&format!(
            "Request to <b>{host}</b> was blocked.\n\
             Allow this host to access the network?"
        ))
        .action("allow_once", "Allow once")
        .action("allow_session", "Always allow (this session)")
        .action("deny_once", "Deny once")
        .action("deny_session", "Always deny (this session)")
        .timeout(Timeout::Milliseconds(
            // Cap at i32::MAX ms: notify-rust falls back to its default
            // timeout for anything larger, and the saturating mul guards
            // the (config-derived) u64 from overflow.
            timeout_secs
                .saturating_mul(1000)
                .min(i32::MAX as u64)
                .try_into()
                .unwrap_or(u32::MAX),
        ))
        .show();

    match result {
        Ok(handle) => {
            let mut action_result = DialogChoice::Dismissed;
            handle.wait_for_action(|action| {
                action_result = match action {
                    "allow_once" => DialogChoice::AllowOnce,
                    "allow_session" => DialogChoice::AllowSession,
                    "deny_once" => DialogChoice::DenyOnce,
                    "deny_session" => DialogChoice::DenySession,
                    "__closed" => DialogChoice::Dismissed,
                    _ => {
                        tracing::warn!("Unknown Linux notification action: {action}");
                        DialogChoice::Dismissed
                    }
                };
            });
            action_result
        }
        Err(e) => {
            tracing::warn!("Failed to show Linux notification: {e}");
            DialogChoice::Dismissed
        }
    }
}
