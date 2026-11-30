// VEZHA-36 O4b: the backend's side of the mail port. The SENDING (the message, the relay, STARTTLS, the credentials, the bounds on the
// dialogue, the class of a failure) is `vezha-adapter-smtp`'s; what stays here is what belongs to the callers: the two bounds they pass
// (`MailLimits`), the ONE table that turns a failed send into the answer `send-otp` gives (`mail_api_error`), the facade of `send-otp`
// (`send_verification_email`), the cut of an over-long subject (`mail_for`), and the log helpers for an address (`mail_log_recipient`).
//
// What is NOT logged, anywhere in a mail path: the subject (member text: an alert names a rule, a server, a group), the body (the one-time
// code of a verification mail), the address (a third party's personal data), the credentials. `Mail` has a `Debug` that prints lengths only.
use crate::*;
use vezha_application::{Mail, MailError, MailLimits, MailStage, Mailer};

/// The bound on connecting to the SMTP relay (VEZHA-134). lettre's async transport applies its
/// `timeout` to the TCP connect only (a relay that accepts and then says nothing is not bounded
/// by it), so the dialogue itself is bounded by the caller: the notification worker wraps every
/// delivery in `notify::DeliveryLimits::delivery`.
#[cfg(not(test))]
pub(crate) const SMTP_CONNECT_TIMEOUT: StdDuration = notify::NOTIFY_SMTP_CONNECT_TIMEOUT;

/// The same bound in a test process, long enough never to fire by itself (the reason of
/// `OIDC_HTTP_TIMEOUT`); the bound is tested through the limits a caller passes.
#[cfg(test)]
pub(crate) const SMTP_CONNECT_TIMEOUT: StdDuration = StdDuration::from_secs(300);

/// The bound on the whole SMTP dialogue of a mail sent from a request (`send-otp`, VEZHA-134):
/// a relay that accepts the connection and then goes silent is not bounded by the connect
/// timeout, and without this the HTTP request would hang with it. The same bound as one delivery
/// of the notification worker.
#[cfg(not(test))]
pub(crate) const SMTP_DIALOGUE_TIMEOUT: StdDuration = notify::NOTIFY_DELIVERY_TIMEOUT;

/// The same bound in a test process, long enough never to fire by itself; a test gives a call a
/// short one through [`TEST_SMTP_DIALOGUE_TIMEOUT`].
#[cfg(test)]
pub(crate) const SMTP_DIALOGUE_TIMEOUT: StdDuration = StdDuration::from_secs(300);

#[cfg(test)]
tokio::task_local! {
    /// TEST BUILDS ONLY: lets one test give `send_verification_email` a short dialogue bound for the task it
    /// runs in (the constant is 300 s there), so the wiring `send-otp` -> the port is exercised with its real bound.
    pub(crate) static TEST_SMTP_DIALOGUE_TIMEOUT: StdDuration;
}

fn smtp_dialogue_timeout() -> StdDuration {
    #[cfg(test)]
    if let Ok(bound) = TEST_SMTP_DIALOGUE_TIMEOUT.try_with(|bound| *bound) {
        return bound;
    }
    SMTP_DIALOGUE_TIMEOUT
}

/// What the caller of `send-otp` is told when the mail could not be built or sent (VEZHA-103).
/// Fixed: the failure's own text (the relay, the stored address) goes to the server log only (and the adapter's text is a fixed
/// vocabulary anyway), never into the answer.
pub(crate) const MAIL_FAILURE_TEXT: &str = "failed to send the verification email, try again later";

/// The longest subject a mail is sent with, in octets: a header line is at most 998 octets (RFC 5322 section 2.1.1) and `Subject: ` is nine
/// of them. A subject is member text (an alert names a rule, a server and a group; `alert_rule_groups.name` is unbounded `TEXT`), and the
/// adapter REFUSES a longer ASCII header line (`BuildMessage`, which the worker dead-letters as permanent): the facade cuts it instead
/// (VEZHA-36 O4b, QA-F4; before the migration a 3000-octet subject went out on one line and the relay decided).
pub(crate) const MAX_SUBJECT_OCTETS: usize = 989;

/// `subject` cut to at most [`MAX_SUBJECT_OCTETS`] octets, at a character boundary (never in the middle of a character).
pub(crate) fn truncate_subject(subject: &str) -> &str {
    if subject.len() <= MAX_SUBJECT_OCTETS {
        return subject;
    }
    let mut end = MAX_SUBJECT_OCTETS;
    while !subject.is_char_boundary(end) {
        end -= 1;
    }
    &subject[..end]
}

/// The mail a caller asks the port to send: the subject cut to what a header line can carry.
pub(crate) fn mail_for(to: &str, subject: &str, body: &str) -> Mail {
    Mail {
        to: to.to_string(),
        subject: truncate_subject(subject).to_string(),
        body: body.to_string(),
    }
}

/// The error code of a failed send (`0x00FF0008..C`, the codes `send_email_classified` used for the five places it could fail; a send and
/// a timeout share `0x00FF000C`).
pub(crate) fn mail_stage_code(stage: MailStage) -> u64 {
    match stage {
        MailStage::InvalidFrom => 0x00FF0008,
        MailStage::InvalidTo => 0x00FF0009,
        MailStage::BuildMessage => 0x00FF000A,
        MailStage::RelaySetup => 0x00FF000B,
        MailStage::Send | MailStage::TimedOut => 0x00FF000C,
    }
}

/// The ApiError a failed mail is answered with: the whole table in ONE function (the shape of `identity_api_error`). The caller of
/// `send-otp` sees a code and [`MAIL_FAILURE_TEXT`], never the failure's own text. `NotConfigured` is the answer `send-otp` gives before it
/// reads the channel (it asks `is_configured` first, so this row only keeps the mapping total); `NotWired` is the port that was never
/// wired: an ordinary send failure to the caller, and a loud line in the log (see [`log_mail_failure`]).
pub(crate) fn mail_api_error(error: &MailError) -> ApiError {
    match error {
        MailError::Failed { stage, .. } => {
            ApiError::internal(mail_stage_code(*stage), MAIL_FAILURE_TEXT)
        }
        MailError::NotConfigured => ApiError::internal(0x00060009, "SMTP not configured"),
        MailError::NotWired(_) => ApiError::internal(0x00FF000C, MAIL_FAILURE_TEXT),
    }
}

/// One log line for a failed send: the recipient's DOMAIN, the code, the stage, the class and the adapter's text (a fixed vocabulary, no
/// address, no relay text). Never the subject, the body or the address.
pub(crate) fn log_mail_failure(to: &str, error: &MailError) {
    match error {
        MailError::Failed {
            stage,
            class,
            detail,
        } => error!(
            recipient_domain = %mail_log_recipient(to),
            code = format_args!("{:#010X}", mail_stage_code(*stage)),
            stage = ?stage,
            class = class.as_str(),
            detail = %detail,
            "failed to send email"
        ),
        MailError::NotConfigured => warn!(
            recipient_domain = %mail_log_recipient(to),
            "failed to send email: no mail relay is configured"
        ),
        MailError::NotWired(_) => error!(
            recipient_domain = %mail_log_recipient(to),
            "failed to send email: the mail port is not wired (a composition error)"
        ),
    }
}

/// The mail of `send-otp`: the port's `send` with the two bounds of a request (the connect bound and [`smtp_dialogue_timeout`]), the
/// failure the CALLER sees reduced to its code (`0x00FF0008..C`, 500) and [`MAIL_FAILURE_TEXT`] by [`mail_api_error`]. The failure is
/// logged here (domain, code, stage, class and the adapter's fixed text); nothing else about the mail is.
pub(crate) async fn send_verification_email(
    mailer: &dyn Mailer,
    to: &str,
    subject: &str,
    body: &str,
) -> Result<(), ApiError> {
    let limits = MailLimits {
        connect_timeout: SMTP_CONNECT_TIMEOUT,
        total_timeout: smtp_dialogue_timeout(),
    };
    match mailer.send(&mail_for(to, subject, body), limits).await {
        Ok(()) => {
            info!(recipient_domain = %mail_log_recipient(to), "email sent");
            Ok(())
        }
        Err(error) => {
            log_mail_failure(to, &error);
            Err(mail_api_error(&error))
        }
    }
}

/// A character a log line must never carry: a control character (a line break, an escape sequence
/// that recolours or rewrites a terminal), a Unicode line or paragraph separator, or a bidirectional
/// override / invisible mark (the text would read differently from what it says). The mail log
/// helpers drop these from anything that came from a mailbox name or an SMTP server.
pub(crate) fn is_log_unsafe(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{200B}' | '\u{200E}' | '\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

/// What the mail log says about a recipient: the domain after the last `@` (lower case, log-unsafe
/// characters dropped, at most 255 characters), or `-` when there is none (no `@`, or nothing
/// after it). Never the local part, never a display name.
pub(crate) fn mail_log_recipient(to: &str) -> String {
    let domain: String = match to.trim().trim_end_matches('>').rsplit_once('@') {
        Some((_, domain)) => domain
            .trim()
            .to_lowercase()
            .chars()
            .filter(|c| !is_log_unsafe(*c))
            .take(255)
            .collect(),
        None => String::new(),
    };
    if domain.is_empty() {
        "-".to_string()
    } else {
        domain
    }
}
