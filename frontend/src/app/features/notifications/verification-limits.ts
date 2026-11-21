/**
 * The four 429 answers the email-verification abuse caps give (backend
 * VEZHA-201, `rust-backend/.../main.rs`). The backend sends them as the body
 * `{ "error": "<english text>", "code": "0x000600NN" }` with status 429 and,
 * today, NO `Retry-After` header and no retry field in the body: a retry time
 * is shown only when the header is really there (see the component).
 */
export interface VerificationLimit {
  /** i18n key of the message for this code. */
  readonly messageKey: string;
  /** True when the channel itself is locked (25 failures): no code can be entered or sent. */
  readonly locksChannel: boolean;
}

/**
 * How long the backend's 25-failure lock runs (24 h from the failure that started it). The
 * backend sends no end time, so the page keeps a lock note for this long at most: a page left
 * open past it offers the send button again instead of a lock that has ended.
 *
 * MIRRORS the backend constant `EMAIL_VERIFY_LOCK_SECONDS` (24 h, `rust-backend/crates/vezha-backend/
 * src/main.rs`; the backend pins it with a test in `http_characterization_alerts_tests.rs`). The two
 * cannot share a source across Rust and TypeScript: if the backend lock length changes, change this.
 * Only an estimate: an unlock that comes early is simply re-locked by the backend's next 0x0006001B.
 */
export const VERIFICATION_LOCK_MS = 24 * 60 * 60 * 1000;

export const VERIFICATION_LIMITS: Readonly<Record<string, VerificationLimit>> = {
  // per destination address (3 mails an hour, 10 a day), sent on send-otp
  '0x00060019': { messageKey: 'notifications.limit.address', locksChannel: false },
  // per user, too many unverified email channels, sent on channel create
  '0x0006001A': { messageKey: 'notifications.limit.unverified', locksChannel: false },
  // per channel, 25 failed verifications then a lock: sent on verify-otp AND send-otp
  '0x0006001B': { messageKey: 'notifications.limit.locked', locksChannel: true },
  // per user, verification mails a day whatever the addresses, sent on send-otp
  '0x0006001C': { messageKey: 'notifications.limit.daily', locksChannel: false },
};
