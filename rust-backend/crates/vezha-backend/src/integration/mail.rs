use crate::*;

/// The bound on connecting to the SMTP relay (VEZHA-134). lettre's async transport applies its
/// `timeout` to the TCP connect only (a relay that accepts and then says nothing is not bounded
/// by it), so the dialogue itself is bounded by the caller: the notification worker wraps every
/// delivery in `notify::DeliveryLimits::delivery`.
#[cfg(not(test))]
pub(crate) const SMTP_CONNECT_TIMEOUT: StdDuration = notify::NOTIFY_SMTP_CONNECT_TIMEOUT;

/// The same bound in a test process, long enough never to fire by itself (the reason of
/// `OIDC_HTTP_TIMEOUT`); the bound is tested through `send_email_within` with its own limit.
#[cfg(test)]
pub(crate) const SMTP_CONNECT_TIMEOUT: StdDuration = StdDuration::from_secs(300);

/// The bound on the whole SMTP dialogue of a mail sent from a request (`send-otp`, VEZHA-134):
/// a relay that accepts the connection and then goes silent is not bounded by the connect
/// timeout, and without this the HTTP request would hang with it. The same bound as one delivery
/// of the notification worker.
#[cfg(not(test))]
pub(crate) const SMTP_DIALOGUE_TIMEOUT: StdDuration = notify::NOTIFY_DELIVERY_TIMEOUT;

/// The same bound in a test process, long enough never to fire by itself; tested through
/// `send_email_bounded` with its own limits.
#[cfg(test)]
pub(crate) const SMTP_DIALOGUE_TIMEOUT: StdDuration = StdDuration::from_secs(300);

#[cfg(test)]
tokio::task_local! {
    /// TEST BUILDS ONLY: lets one test give `send_email` a short dialogue bound for the task it
    /// runs in (the constant is 300 s there), so the wiring `send_email` -> `send_email_bounded`
    /// is exercised and not only the bounded function.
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
/// Fixed: the failure's own text (an SMTP server's reply, which may quote the recipient or name the
/// relay, a relay host, the stored address) goes to the server log only, never into the answer.
const MAIL_FAILURE_TEXT: &str = "failed to send the verification email, try again later";

/// The mail of `send-otp`: [`send_email`] with the failure the CALLER sees reduced to its code
/// (`0x00FF0008..C`, 500) and `MAIL_FAILURE_TEXT`. The SMTP failure and the timeout are logged
/// where they happen (domain only, the reply scrubbed of the address); the failures that happen
/// before any network (a configured sender or a stored recipient that does not parse, the relay
/// setup) are logged here, with their text scrubbed of the recipient the same way.
pub(crate) async fn send_verification_email(
    config: &SmtpConfig,
    to: &str,
    subject: &str,
    body: &str,
) -> Result<(), ApiError> {
    send_email(config, to, subject, body).await.map_err(|e| {
        if e.code != 0x00FF000C {
            error!(
                recipient_domain = %mail_log_recipient(to),
                %subject,
                code = format_args!("{:#010X}", e.code),
                error = %redact_mail_address(&e.message, to),
                "failed to send email: the message could not be prepared"
            );
        }
        ApiError::internal(e.code, MAIL_FAILURE_TEXT)
    })
}

pub(crate) async fn send_email(
    config: &SmtpConfig,
    to: &str,
    subject: &str,
    body: &str,
) -> Result<(), ApiError> {
    send_email_bounded(
        config,
        to,
        subject,
        body,
        SMTP_CONNECT_TIMEOUT,
        smtp_dialogue_timeout(),
    )
    .await
}

/// [`send_email_within`] under an outer bound on the whole dialogue. On a timeout the caller
/// gets the same 500 / `0x00FF000C` as for any other failed send, and the log names the domain.
pub(crate) async fn send_email_bounded(
    config: &SmtpConfig,
    to: &str,
    subject: &str,
    body: &str,
    connect_timeout: StdDuration,
    total_timeout: StdDuration,
) -> Result<(), ApiError> {
    match tokio::time::timeout(
        total_timeout,
        send_email_within(config, to, subject, body, connect_timeout),
    )
    .await
    {
        Ok(result) => result,
        Err(_) => {
            error!(
                recipient_domain = %mail_log_recipient(to),
                %subject,
                bound_ms = total_timeout.as_millis() as u64,
                "failed to send email: the SMTP dialogue timed out"
            );
            Err(ApiError::internal(
                0x00FF000C,
                format!(
                    "failed to send email: timed out after {} ms",
                    total_timeout.as_millis()
                ),
            ))
        }
    }
}

pub(crate) async fn send_email_within(
    config: &SmtpConfig,
    to: &str,
    subject: &str,
    body: &str,
    connect_timeout: StdDuration,
) -> Result<(), ApiError> {
    send_email_classified(config, to, subject, body, connect_timeout)
        .await
        .map_err(|failure| failure.error)
}

/// Why a mail could not be sent, for the notification worker's retry (VEZHA-116): the failure as
/// [`send_email_within`] has always returned it, plus whether a later attempt can succeed.
pub(crate) struct MailFailure {
    pub(crate) error: ApiError,
    /// A fixed word for the class of failure (never a reply text, an address or a host):
    /// `smtp_transient` (4xx), `timeout` and `network` can pass; `smtp_permanent` (5xx),
    /// `smtp_setup` (TLS, client) and `invalid_request` (an address, a sender or a relay setting
    /// that cannot be built into a message) cannot. `notify::retry::FailureClass::from_mail` reads it.
    pub(crate) class: &'static str,
}

impl MailFailure {
    pub(crate) fn permanent(class: &'static str, error: ApiError) -> Self {
        MailFailure { error, class }
    }
}

/// [`send_email_within`] that also says what kind of failure it was. The message and the code of
/// the error are exactly those `send_email_within` returned before.
pub(crate) async fn send_email_classified(
    config: &SmtpConfig,
    to: &str,
    subject: &str,
    body: &str,
    connect_timeout: StdDuration,
) -> Result<(), MailFailure> {
    use lettre::message::header::ContentType;
    use lettre::transport::smtp::authentication::Credentials;
    use lettre::{AsyncSmtpTransport, AsyncTransport, Tokio1Executor};
    let email = lettre::Message::builder()
        .from(config.from.parse().map_err(|e| {
            MailFailure::permanent(
                "invalid_request",
                ApiError::internal(0x00FF0008, format!("invalid from address: {e}")),
            )
        })?)
        .to(to.parse().map_err(|e| {
            MailFailure::permanent(
                "invalid_request",
                ApiError::internal(0x00FF0009, format!("invalid to address: {e}")),
            )
        })?)
        .subject(subject)
        .header(ContentType::TEXT_PLAIN)
        .body(body.to_string())
        .map_err(|e| {
            MailFailure::permanent(
                "invalid_request",
                ApiError::internal(0x00FF000A, format!("failed to build email: {e}")),
            )
        })?;
    let creds = Credentials::new(config.user.clone(), config.pass.clone());
    #[cfg(not(test))]
    let relay =
        AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&config.host).map_err(|e| {
            MailFailure::permanent(
                "invalid_request",
                ApiError::internal(0x00FF000B, format!("SMTP relay error: {e}")),
            )
        })?;
    // TEST BUILDS ONLY (VEZHA-47): the same transport without the TLS upgrade
    // and for loopback hosts only; see `mail_stub`. Production is unchanged.
    #[cfg(test)]
    let relay = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(
        mail_stub::checked_host(&config.host)
            .map_err(|e| MailFailure::permanent("invalid_request", e))?,
    );
    let mailer = relay
        .port(config.port)
        .credentials(creds)
        .timeout(Some(connect_timeout))
        .build();
    // The log names the recipient's DOMAIN only: the address is a third party's personal data
    // (any member can make the platform mail any address) and does not belong in log storage.
    let recipient = mail_log_recipient(to);
    mailer.send(email).await.map_err(|e| {
        // An SMTP server's refusal often quotes the address ("550 <person@x> unknown"): the text
        // is scrubbed of the recipient before it is logged AND before it is returned (VEZHA-239).
        let shown = redact_mail_address(&e.to_string(), to);
        error!(recipient_domain = %recipient, %subject, error = %shown, "failed to send email");
        // permanent: a 5xx reply (an unknown mailbox, a refused login, a refused message), a TLS
        // problem or a client error; everything else (a refused or dropped connection, a
        // timeout, a 4xx reply) can pass
        let class = if e.is_permanent() {
            "smtp_permanent"
        } else if e.is_tls() || e.is_client() {
            "smtp_setup"
        } else if e.is_transient() {
            "smtp_transient"
        } else if e.is_timeout() {
            "timeout"
        } else {
            "network"
        };
        MailFailure {
            error: ApiError::internal(0x00FF000C, format!("failed to send email: {shown}")),
            class,
        }
    })?;
    info!(recipient_domain = %recipient, %subject, "email sent");
    Ok(())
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

/// A character that can be part of the local part or the domain of an address in running text.
pub(crate) fn is_address_char(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '.' | '_' | '%' | '+' | '-')
}

/// A character with its simple lower-case form (the character itself when the lower case is not
/// exactly one character), so a comparison keeps the character count and never splits one.
pub(crate) fn fold_char(c: char) -> char {
    let mut lower = c.to_lowercase();
    match (lower.next(), lower.next()) {
        (Some(one), None) => one,
        _ => c,
    }
}

/// `text` with every occurrence of `needle` (Unicode simple case folding) replaced by
/// `<address redacted>`. With `local_part` the needle is the `local@` of an address: it only counts
/// at the start of a word (the character before it is not part of an address) and the domain run
/// after it (letters, digits, `.`, `-`, without a closing `.` or `-`) is replaced with it.
pub(crate) fn replace_address(text: &str, needle: &str, local_part: bool) -> String {
    let haystack: Vec<char> = text.chars().collect();
    let folded: Vec<char> = haystack.iter().map(|c| fold_char(*c)).collect();
    let needle: Vec<char> = needle.chars().map(fold_char).collect();
    if needle.is_empty() {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    while at < haystack.len() {
        let hit = folded[at..].starts_with(&needle)
            && (!local_part || at == 0 || !is_address_char(haystack[at - 1]));
        if hit {
            let start = at + needle.len();
            let mut end = start;
            if local_part {
                while end < haystack.len()
                    && (haystack[end].is_alphanumeric() || matches!(haystack[end], '.' | '-'))
                {
                    end += 1;
                }
                while end > start && matches!(haystack[end - 1], '.' | '-') {
                    end -= 1;
                }
            }
            out.push_str("<address redacted>");
            at = end;
        } else {
            out.push(haystack[at]);
            at += 1;
        }
    }
    out
}

/// `text` as it may be logged and returned: every occurrence of the recipient's address replaced by
/// `<address redacted>` and the log-unsafe characters replaced by a blank, for texts that come back
/// from an SMTP server (often a remote mail server's own words: "550 <address> unknown") or from
/// the mail library. The bare address is what sits between `<` and `>` of a `Name <address>`
/// recipient, or the whole trimmed string. Searched (case folded): the whole address; then
/// `local@domain` for the local part as written and without a `+tag`, since a server may quote
/// either or rewrite the domain. A local part with no `@` after it is NOT searched for: a short or
/// common one ("a", "info", "550") would mangle the very text that makes the error useful, and no
/// threshold makes the scrub complete. A recipient with no `@` has no address to find.
pub(crate) fn redact_mail_address(text: &str, to: &str) -> String {
    let to = to.trim();
    let address = match (to.rfind('<'), to.rfind('>')) {
        (Some(open), Some(close)) if open < close => &to[open + 1..close],
        _ => to,
    }
    .trim();
    let scrubbed = match address.rsplit_once('@') {
        None => text.to_string(),
        Some((local, _)) => {
            let mut out = replace_address(text, address, false);
            if !local.is_empty() {
                out = replace_address(&out, &format!("{local}@"), true);
                let base = local.split('+').next().unwrap_or("");
                if !base.is_empty() && base != local {
                    out = replace_address(&out, &format!("{base}@"), true);
                }
            }
            out
        }
    };
    scrubbed
        .chars()
        .map(|c| if is_log_unsafe(c) { ' ' } else { c })
        .collect()
}
