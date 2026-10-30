//! macOS approval dialog using `osascript`.
//!
//! macOS `display dialog` only supports up to 3 buttons, so we use
//! `choose from list` for the approval dialog. The dialog presents the
//! four session-scoped choices: Allow once / Always allow (this session) /
//! Deny once / Always deny (this session). The default item is
//! "Deny once" (fail secure).
//!
//! This approach:
//! - Works without an app bundle
//! - Gives a real modal dialog (not a fleeting banner)
//! - Supports timeout by killing the osascript process after N seconds
//! - Returns which option was selected

use super::DialogChoice;

/// Show a macOS dialog asking the user to approve a network request.
///
/// Uses `osascript` with `choose from list` to present the four choices.
/// If the user cancels the dialog (presses Cancel or it times out),
/// returns `DialogChoice::Dismissed`.
///
/// The caller sanitizes the (untrusted) host before it reaches the
/// AppleScript interpolation.
pub fn show_macos_dialog(host: &str, timeout_secs: u64) -> DialogChoice {
    let script = format!(
        "try\n\
         \tset theChoice to choose from list {{\"Allow once\", \"Always allow (this session)\", \"Deny once\", \"Always deny (this session)\"}} \
         with title \"nono: Network access blocked\" \
         with prompt \"Host: {host}\" \
         default items {{\"Deny once\"}}\n\
         \tif theChoice is false then\n\
         \t\treturn \"Dismissed\"\n\
         \telse\n\
         \t\treturn item 1 of theChoice\n\
         \tend if\n\
         on error number -128\n\
         \treturn \"Dismissed\"\n\
         end try"
    );

    let mut child = match std::process::Command::new("osascript")
        .arg("-e")
        .arg(&script)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!("Failed to run osascript for network approval: {e}");
            return DialogChoice::Dismissed;
        }
    };

    // Absurd timeouts would overflow the clock; deny rather than hang
    // (fail secure).
    let Some(deadline) =
        std::time::Instant::now().checked_add(std::time::Duration::from_secs(timeout_secs))
    else {
        return DialogChoice::Dismissed;
    };
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if !status.success() {
                    return DialogChoice::Dismissed;
                }
                let stdout = child.stdout.take().map_or(String::new(), |mut out| {
                    let mut buf = String::new();
                    let _ = std::io::Read::read_to_string(&mut out, &mut buf);
                    buf
                });
                return parse_response(&stdout);
            }
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return DialogChoice::Dismissed;
                }
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
            Err(e) => {
                tracing::warn!("osascript wait error: {e}");
                let _ = child.kill();
                let _ = child.wait();
                return DialogChoice::Dismissed;
            }
        }
    }
}

/// Map an `osascript` dialog response to a `DialogChoice`.
///
/// Unknown or empty responses deny (fail secure).
fn parse_response(stdout: &str) -> DialogChoice {
    let trimmed = stdout.trim();
    match trimmed {
        "Allow once" => DialogChoice::AllowOnce,
        "Always allow (this session)" => DialogChoice::AllowSession,
        "Deny once" => DialogChoice::DenyOnce,
        "Always deny (this session)" => DialogChoice::DenySession,
        "Dismissed" | "" => DialogChoice::Dismissed,
        other => {
            tracing::warn!("Unknown osascript dialog response: {other}");
            DialogChoice::Dismissed
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_response_covers_all_choices() {
        assert_eq!(parse_response("Allow once"), DialogChoice::AllowOnce);
        assert_eq!(
            parse_response("Always allow (this session)"),
            DialogChoice::AllowSession
        );
        assert_eq!(parse_response("Deny once"), DialogChoice::DenyOnce);
        assert_eq!(
            parse_response("Always deny (this session)"),
            DialogChoice::DenySession
        );
    }

    #[test]
    fn parse_response_denies_on_dismissed_empty_and_unknown() {
        assert_eq!(parse_response("Dismissed"), DialogChoice::Dismissed);
        assert_eq!(parse_response(""), DialogChoice::Dismissed);
        assert_eq!(parse_response("nonsense"), DialogChoice::Dismissed);
    }
}
