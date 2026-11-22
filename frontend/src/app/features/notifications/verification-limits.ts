/**
 * The four 429 answers the email-verification abuse caps give (backend
 * VEZHA-201, `rust-backend/.../main.rs`). The backend sends them as the body
 * `{ "error": "<english text>", "code": "0x000600NN" }` with status 429. Since VEZHA-234
 * `0x00060019` (address) and `0x0006001C` (user, a day) carry a `Retry-After` header: whole
 * seconds until the oldest counted send leaves the window that tripped (the larger wait when
 * both windows are full). `0x0006001A` and `0x0006001B` carry none, and no answer has a retry
 * field in the body: a retry time is shown only when the header is really there (see the
 * component).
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

/**
 * Which verification lockouts a NEW code clears (VEZHA-202), read from the backend `send_channel_otp`
 * and `verify_channel_otp` (`rust-backend/crates/vezha-backend/src/main.rs`):
 *
 * - 429 `0x00060018` (verify-otp): the stored code's 5 attempts are used up. `send-otp` stores a
 *   fresh code and resets that count, so a new code CLEARS this lockout: the page offers a
 *   "send a new code" button.
 * - 429 `0x0006001B` (verify-otp AND send-otp): the 25-failure, 24 h lock of the channel. `send-otp`
 *   refuses a locked channel with the same 429 and a new code is not even stored, so a new code does
 *   NOT clear it: the page shows the locked note WITHOUT a button (see `VERIFICATION_LIMITS`).
 *
 * `0x00060018` is deliberately not in `VERIFICATION_LIMITS`: that table is the abuse caps, none of
 * which a resend clears except by waiting.
 */
export const CODE_USED_UP_CODE = '0x00060018';

/**
 * 400 `0x0006000F` on send-otp: a code was mailed less than 2 minutes ago (the stored code is
 * valid for 10 minutes and a resend is refused during its first 2). Not a limit and not a lock: the
 * same request succeeds a little later, so the button stays and the page says to wait.
 */
export const RESEND_GUARD_CODE = '0x0006000F';

/**
 * 400 `0x00060014` on verify-otp: "invalid or expired verification code". The backend answers a
 * wrong code, an expired one (over 10 minutes) and a missing one the same way on purpose, so the
 * page cannot tell them apart. A NEW code helps in the expired and missing cases and harms nobody
 * in the wrong one, so after this answer the code box gets a "send a new code" link (without it an
 * expired code left the box open and no way to a new code until the page was reloaded).
 */
export const WRONG_CODE_CODE = '0x00060014';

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
