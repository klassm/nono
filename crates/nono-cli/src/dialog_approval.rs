//! `dialog` approval backend: routes network approval prompts to an
//! OS-native dialog (macOS `osascript`, Linux `notify-rust`) via the
//! shared [`crate::notification`] module.
//!
//! Semantics mirror the upstream `terminal` backend, adapted to a dialog:
//! - Only [`ApprovalRequest::Network`] prompts; every other request variant
//!   is denied with a reason (the dialog UX is host-centric).
//! - The four dialog choices map onto the four upstream decisions
//!   (once/session × allow/deny). There is no persistent scope.
//! - Dismissed, timed-out, or failed dialogs deny the request (fail secure).
//! - The (untrusted) host is sanitized before display and never appears in
//!   decision reasons.
//!
//! The proxy already invokes [`ApprovalBackend::request_approval_with_deadline`]
//! inside `tokio::task::spawn_blocking`, so the blocking dialog call here is
//! safe on the async runtime.

use std::sync::Arc;
use std::time::{Duration, Instant};

use nono::{ApprovalBackend, ApprovalDecision, ApprovalRequest};

use crate::notification::{DialogChoice, sanitize_host, show_approval_dialog};

/// Default dialog timeout when the profile does not set `timeout_secs`.
pub(crate) const DIALOG_APPROVAL_TIMEOUT: Duration = Duration::from_secs(60);

/// pluggable dialog shower, for tests.
type Shower = Arc<dyn Fn(&str, Duration) -> DialogChoice + Send + Sync>;

/// Approval backend that shows an OS-native dialog for network requests.
pub struct DialogApproval {
    name: String,
    timeout: Duration,
    shower: Shower,
}

impl DialogApproval {
    /// Create a backend that shows the real OS-native dialog.
    pub(crate) fn new(name: &str, timeout: Duration) -> Self {
        // `show_approval_dialog` takes whole seconds; sub-second remainder is
        // not meaningful for a human-facing dialog. Zero is not: a zero
        // timeout would dismiss instantly, so keep at least one second.
        let shower: Shower = Arc::new(|host: &str, budget: Duration| {
            let secs = budget.as_secs().max(1);
            show_approval_dialog(host, secs)
        });
        Self {
            name: name.to_string(),
            timeout,
            shower,
        }
    }

    /// Create a backend with a replacement shower (test seam).
    #[cfg(test)]
    pub(crate) fn new_with_shower(name: &str, timeout: Duration, shower: Shower) -> Self {
        Self {
            name: name.to_string(),
            timeout,
            shower,
        }
    }

    /// Single decision path for both trait entry points, mirroring the
    /// `terminal` backend's `request_approval_with_timeout` shape.
    ///
    /// `None` grants the full backend timeout with no late-answer check;
    /// `Some(deadline)` bounds the dialog by the earlier of the backend
    /// timeout and the deadline.
    fn decide(
        &self,
        request: &ApprovalRequest,
        deadline: Option<Instant>,
    ) -> nono::Result<ApprovalDecision> {
        // Fail secure: an already-expired deadline never prompts.
        let budget = match deadline {
            None => self.timeout,
            Some(d) => match d.checked_duration_since(Instant::now()) {
                Some(remaining) => self.timeout.min(remaining),
                None => return Ok(ApprovalDecision::Timeout),
            },
        };
        let ApprovalRequest::Network { host, .. } = request else {
            // The dialog is host-centric; deny other request kinds without
            // prompting (fail secure, no UI for paths/commands).
            return Ok(ApprovalDecision::Denied {
                reason: format!(
                    "dialog backend '{}' only supports network approval",
                    self.name
                ),
            });
        };
        // Untrusted input: sanitize before it reaches the shower, so test
        // showers and platform dialogs alike only ever see safe characters.
        let sanitized = sanitize_host(host);
        let choice = (self.shower)(&sanitized, budget);
        let decision = choice_to_decision(choice, &self.name);
        // A late answer is still valid: the proxy applies its own backstop,
        // and a deny that arrives after the deadline remains a deny. But a
        // grant that slips past the deadline must not bypass the budget.
        if deadline.is_some_and(|d| Instant::now() >= d) && decision.is_granted() {
            return Ok(ApprovalDecision::Timeout);
        }
        Ok(decision)
    }
}

impl ApprovalBackend for DialogApproval {
    fn request_approval(&self, request: &ApprovalRequest) -> nono::Result<ApprovalDecision> {
        self.decide(request, None)
    }

    fn request_approval_with_deadline(
        &self,
        request: &ApprovalRequest,
        deadline: Instant,
    ) -> nono::Result<ApprovalDecision> {
        self.decide(request, Some(deadline))
    }

    fn backend_name(&self) -> &str {
        &self.name
    }

    fn approval_timeout(&self) -> Option<Duration> {
        Some(self.timeout)
    }
}

/// Map a dialog answer to an approval decision.
///
/// `Dismissed` (dialog dismissed, timed out, or failed) denies the request;
/// it is never a grant.
pub(crate) fn choice_to_decision(choice: DialogChoice, backend_name: &str) -> ApprovalDecision {
    match choice {
        DialogChoice::AllowOnce => ApprovalDecision::Granted,
        DialogChoice::AllowSession => ApprovalDecision::GrantedForSession,
        DialogChoice::DenyOnce => ApprovalDecision::Denied {
            reason: format!("denied by user via dialog backend '{backend_name}'"),
        },
        DialogChoice::DenySession => ApprovalDecision::DeniedForSession,
        DialogChoice::Dismissed => ApprovalDecision::Denied {
            reason: format!("approval dialog '{backend_name}' dismissed"),
        },
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use nono::{AccessMode, ApprovalBackend, ApprovalDecision, ApprovalRequest};

    use crate::dialog_approval::{DialogApproval, choice_to_decision};
    use crate::notification::DialogChoice;

    /// Records every shower invocation: (host, timeout) pairs plus a counter.
    struct Recorder {
        calls: Mutex<Vec<(String, Duration)>>,
        counter: AtomicUsize,
        response: DialogChoice,
    }

    impl Recorder {
        fn new(response: DialogChoice) -> Arc<Self> {
            Arc::new(Self {
                calls: Mutex::new(Vec::new()),
                counter: AtomicUsize::new(0),
                response,
            })
        }

        fn shower(self: &Arc<Self>) -> crate::dialog_approval::Shower {
            let recorder = Arc::clone(self);
            Arc::new(move |host, timeout| {
                recorder
                    .calls
                    .lock()
                    .expect("recorder mutex poisoned")
                    .push((host.to_string(), timeout));
                recorder.counter.fetch_add(1, Ordering::SeqCst);
                recorder.response
            })
        }

        fn calls(&self) -> Vec<(String, Duration)> {
            self.calls.lock().expect("recorder mutex poisoned").clone()
        }

        fn count(&self) -> usize {
            self.counter.load(Ordering::SeqCst)
        }
    }

    fn capability_request() -> ApprovalRequest {
        ApprovalRequest::Capability {
            request_id: "test-req".to_string(),
            path: PathBuf::from("/tmp/thing"),
            access: AccessMode::Read,
            reason: Some("unit test".to_string()),
            child_pid: 1234,
            session_id: "test-session".to_string(),
        }
    }

    fn network_request(host: &str) -> ApprovalRequest {
        ApprovalRequest::Network {
            request_id: "test-req".to_string(),
            host: host.to_string(),
            port: 443,
            protocol: "tcp".to_string(),
            resolved_ips: Vec::new(),
            reason: None,
            child_pid: 1234,
            session_id: "test-session".to_string(),
        }
    }

    /// Assert `decision` is `Denied` with the exact expected reason.
    fn assert_denied_with(decision: &ApprovalDecision, expected_reason: &str) {
        match decision {
            ApprovalDecision::Denied { reason } => assert_eq!(
                reason, expected_reason,
                "deny reason must name the backend and nothing else"
            ),
            other => panic!("expected Denied, got {other:?}"),
        }
    }

    #[test]
    fn choice_mapping_covers_all_variants() {
        use DialogChoice::*;

        assert!(matches!(
            choice_to_decision(AllowOnce, "ask"),
            ApprovalDecision::Granted
        ));
        assert!(matches!(
            choice_to_decision(AllowSession, "ask"),
            ApprovalDecision::GrantedForSession
        ));
        assert_denied_with(
            &choice_to_decision(DenyOnce, "ask"),
            "denied by user via dialog backend 'ask'",
        );
        assert!(matches!(
            choice_to_decision(DenySession, "ask"),
            ApprovalDecision::DeniedForSession
        ));
        assert_denied_with(
            &choice_to_decision(Dismissed, "ask"),
            "approval dialog 'ask' dismissed",
        );
    }

    #[test]
    fn non_network_requests_are_denied_without_dialog() {
        let recorder = Recorder::new(DialogChoice::AllowSession);
        let backend =
            DialogApproval::new_with_shower("ask", Duration::from_secs(60), recorder.shower());

        let decision = backend
            .request_approval(&capability_request())
            .expect("non-network request must not error");

        assert_denied_with(
            &decision,
            "dialog backend 'ask' only supports network approval",
        );
        assert_eq!(
            recorder.count(),
            0,
            "no dialog may be shown for non-network requests"
        );
    }

    #[test]
    fn expired_deadline_times_out_without_dialog() {
        let recorder = Recorder::new(DialogChoice::AllowSession);
        let backend =
            DialogApproval::new_with_shower("ask", Duration::from_secs(60), recorder.shower());

        let past_deadline = Instant::now() - Duration::from_secs(1);
        let decision = backend
            .request_approval_with_deadline(&network_request("api.example.com"), past_deadline)
            .expect("expired deadline must not error");

        assert!(
            matches!(decision, ApprovalDecision::Timeout),
            "an expired deadline must yield Timeout, fail-secure, got {decision:?}"
        );
        assert_eq!(
            recorder.count(),
            0,
            "no dialog may be shown when the deadline has passed"
        );
    }

    #[test]
    fn network_request_prompts_with_sanitized_host() {
        let recorder = Recorder::new(DialogChoice::AllowSession);
        let backend =
            DialogApproval::new_with_shower("ask", Duration::from_secs(60), recorder.shower());

        let decision = backend
            .request_approval(&network_request("evil' $(rm -rf) \"h"))
            .expect("network request must not error");

        assert!(
            matches!(decision, ApprovalDecision::GrantedForSession),
            "AllowSession from the dialog must become a session grant, got {decision:?}"
        );

        let calls = recorder.calls();
        assert_eq!(calls.len(), 1, "exactly one dialog per request");
        let (host, timeout) = &calls[0];
        assert!(
            !host.contains('$') && !host.contains('\'') && !host.contains('"'),
            "host passed to the dialog must be sanitized, got {host:?}"
        );
        assert_eq!(
            timeout,
            &Duration::from_secs(60),
            "shower receives the backend timeout while no deadline applies"
        );

        // The deny reason must never embed the (untrusted) host.
        let deny_backend = DialogApproval::new_with_shower(
            "ask",
            Duration::from_secs(60),
            Recorder::new(DialogChoice::DenyOnce).shower(),
        );
        let denied = deny_backend
            .request_approval(&network_request("evil' $(rm -rf) \"h"))
            .expect("request must not error");
        assert_denied_with(&denied, "denied by user via dialog backend 'ask'");
    }
}
