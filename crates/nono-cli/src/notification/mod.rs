//! Cross-platform OS-native approval dialogs for the `dialog` approval backend.
//!
//! Shows an interactive OS-native dialog when the sandbox proxy blocks a
//! CONNECT request to a non-allowlisted host and a `dialog` approval backend
//! is configured. The user picks one of four session-scoped choices
//! (upstream `ApprovalDecision` has no persistent scope):
//! Allow once / Always allow (this session) / Deny once / Always deny (this
//! session). A dismissed, timed-out, or failed dialog denies the request
//! (fail secure).
//!
//! Platform implementations:
//! - **macOS**: `osascript choose from list` (native modal)
//! - **Linux**: `notify-rust` with XDG action buttons
//!
//! Other platforms deny with a warning (fail secure).

#[cfg(target_os = "macos")]
mod macos;

#[cfg(target_os = "linux")]
mod linux;

/// The user's answer to an approval dialog.
///
/// There is no persistent ("always") scope: `AllowSession`/`DenySession`
/// last for the remainder of the proxy session, matching upstream's
/// `ApprovalDecision::GrantedForSession`/`DeniedForSession`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialogChoice {
    /// Allow this single request; the next request to the same host prompts again.
    AllowOnce,
    /// Allow for the remainder of this session.
    AllowSession,
    /// Deny this single request; the next request to the same host prompts again.
    DenyOnce,
    /// Deny for the remainder of this session.
    DenySession,
    /// Dialog was dismissed, timed out, or failed; callers must deny.
    Dismissed,
}

/// Show an OS-level approval dialog for a blocked network request.
///
/// This is a **blocking** call — it waits until the user responds or the
/// timeout expires. Callers should wrap this in `tokio::task::spawn_blocking()`
/// to avoid blocking the async runtime (the proxy's approval path already does).
///
/// # Arguments
///
/// * `host` - The hostname that was blocked
/// * `timeout_secs` - How long to wait before returning `Dismissed`
///
/// # Security
///
/// The host is untrusted input. The caller ([`crate::dialog_approval`])
/// sanitizes it via [`sanitize_host`] before it reaches this function and
/// the platform commands it feeds. Any error, unknown answer, or timeout
/// yields `Dismissed` — never a grant.
pub fn show_approval_dialog(host: &str, timeout_secs: u64) -> DialogChoice {
    #[cfg(target_os = "macos")]
    {
        macos::show_macos_dialog(host, timeout_secs)
    }
    #[cfg(target_os = "linux")]
    {
        linux::show_linux_notification(host, timeout_secs)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        tracing::warn!("OS-native approval dialogs are not supported on this platform");
        DialogChoice::Dismissed
    }
}

/// Sanitize a hostname for safe display in dialogs.
///
/// Strips control characters and characters that could be used for
/// shell/AppleScript/PowerShell injection. Hostnames are restricted to
/// alphanumeric characters, hyphens, dots, and underscores by RFC 952/1123;
/// colons are kept for `host:port` display.
pub(crate) fn sanitize_host(host: &str) -> String {
    host.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '_' || c == ':' {
                c
            } else {
                '?'
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_host_replaces_unsafe_chars() {
        let sanitized = sanitize_host("evil' $(rm -rf) \"h\"");
        assert!(
            sanitized
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | ':' | '?')),
            "unexpected characters in sanitized host: {sanitized}"
        );
        assert!(!sanitized.contains('"'));
        assert!(!sanitized.contains('\''));
        assert!(!sanitized.contains('$'));
        assert!(!sanitized.contains(' '));
    }

    #[test]
    fn sanitize_host_passes_normal_hosts() {
        assert_eq!(sanitize_host("api.example.com:443"), "api.example.com:443");
    }
}
