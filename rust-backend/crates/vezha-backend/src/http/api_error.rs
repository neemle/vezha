use crate::*;

pub(crate) struct ApiError {
    pub(crate) status: StatusCode,
    pub(crate) code: u64,
    pub(crate) message: String,
    /// A wait (seconds) the answer itself computed, sent as `Retry-After` (VEZHA-234: the two
    /// verification-mail caps). `None` for every other answer, whose header (if any) is decided by
    /// `ApiError::retry_after_secs` from the status and the code.
    pub(crate) retry_after: Option<u64>,
}

// By hand so that the `Debug` text (logged by `grpc_modes` and pinned there) stays
// `ApiError { status, code, message }` unless a wait was attached.
impl std::fmt::Debug for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut shown = f.debug_struct("ApiError");
        shown
            .field("status", &self.status)
            .field("code", &self.code)
            .field("message", &self.message);
        if let Some(secs) = self.retry_after {
            shown.field("retry_after", &secs);
        }
        shown.finish()
    }
}

impl ApiError {
    pub(crate) fn bad_request(code: u64, message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            code,
            message: message.into(),
            retry_after: None,
        }
    }

    pub(crate) fn unauthorized(code: u64, message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            code,
            message: message.into(),
            retry_after: None,
        }
    }

    pub(crate) fn forbidden(code: u64, message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            code,
            message: message.into(),
            retry_after: None,
        }
    }

    /// A 501: the route exists but what it asks for is not implemented (VEZHA-198).
    /// A 502: the way to an agent broke, not the backend (VEZHA-151).
    pub(crate) fn bad_gateway(code: u64, message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_GATEWAY,
            code,
            message: message.into(),
            retry_after: None,
        }
    }

    /// A 504: an agent did not answer in time (VEZHA-151).
    pub(crate) fn gateway_timeout(code: u64, message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::GATEWAY_TIMEOUT,
            code,
            message: message.into(),
            retry_after: None,
        }
    }

    pub(crate) fn not_implemented(code: u64, message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_IMPLEMENTED,
            code,
            message: message.into(),
            retry_after: None,
        }
    }

    pub(crate) fn not_found(code: u64, message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            code,
            message: message.into(),
            retry_after: None,
        }
    }

    pub(crate) fn conflict(code: u64, message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::CONFLICT,
            code,
            message: message.into(),
            retry_after: None,
        }
    }

    pub(crate) fn too_many_requests(code: u64, message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::TOO_MANY_REQUESTS,
            code,
            message: message.into(),
            retry_after: None,
        }
    }

    pub(crate) fn internal(code: u64, message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            code,
            message: message.into(),
            retry_after: None,
        }
    }

    pub(crate) fn service_unavailable(code: u64, message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            code,
            message: message.into(),
            retry_after: None,
        }
    }

    /// The one answer of a database that cannot be reached (VEZHA-214): `PgPool::get` could not
    /// hand out a connection (the reconnect failed or is being held off). A 503 like the status
    /// check's `0x00010028`, so the same outage reads the same in whichever lookup meets it
    /// first; the code stays the pool's own (`0x00090001`), which is in no snapshot and in the
    /// logs and the alerts that already name it.
    pub(crate) fn pool_unavailable() -> Self {
        Self::service_unavailable(ERR_POOL_UNAVAILABLE, "database temporarily unavailable")
    }
}

/// Code of the 503 `PgPool::get` answers when it cannot hand out a connection.
pub(crate) const ERR_POOL_UNAVAILABLE: u64 = 0x00090001;

/// Code of the 503 the cluster audit READ answers when the place a page takes was not free within the wait a reader may make (VEZHA-29
/// S-RAW-13d, QC-F5 of the S-RAW-13c QA): the same status and the same `Retry-After` as the pool's refusal, a code and a message of its own,
/// so that a client and an alert that counts [`ERR_POOL_UNAVAILABLE`] (an outage of the database) do not count a reader that asked while
/// another page was still running. Carries nothing of the gate, the pool or the table.
pub(crate) const ERR_AUDIT_READ_BUSY: u64 = 0x00090002;

impl ApiError {
    /// The audit read is busy (see [`ERR_AUDIT_READ_BUSY`]): a 503 to retry, `Retry-After` the platform's (5 s).
    pub(crate) fn audit_read_busy() -> Self {
        Self::service_unavailable(ERR_AUDIT_READ_BUSY, "audit log busy, retry")
    }
}

/// The `Retry-After` of every 503 an [`ApiError`] answers (VEZHA-214), in seconds. Short on
/// purpose: the outages these answers describe are a restarting database or a dropped
/// connection, and a client that backs off by this long (the frontend's refresh policy reads
/// the header) neither hammers a recovering database nor waits long after it is back. A hint,
/// not a promise. The owner may change the number here (one place).
pub(crate) const SERVICE_UNAVAILABLE_RETRY_AFTER_SECS: u64 = 5;

/// The 503s that are NOT a passing condition: a retry changes nothing until an operator acts, so
/// they carry no `Retry-After` (a hint to retry in 5 s is a lie there, and a client that obeys
/// it only hammers a server that cannot help). Today: the agent upgrade refused because the
/// server has no `PUBLIC_BASE_URL` (VEZHA-225, a configuration error). Add the code of any new
/// 503 of that kind here; the default of a 503 is the hint. The agent upgrade whose binary is
/// not installed (VEZHA-74) is the second: it stays so until the binary is installed.
pub(crate) const NOT_TRANSIENT_503_CODES: &[u64] = &[
    ERR_UPGRADE_BASE_URL_UNSET,
    ERR_AGENT_BINARY_NOT_INSTALLED,
    // VEZHA-208 S7b-2: no secret keys are configured: an operator must configure them
    codes::ERR_CHANNEL_SECRETS_NOT_CONFIGURED,
];

impl ApiError {
    /// Attaches the wait to send as `Retry-After` (VEZHA-234), at least 1 second.
    pub(crate) fn with_retry_after(mut self, secs: u64) -> Self {
        self.retry_after = Some(secs.max(1));
        self
    }

    /// The `Retry-After` of this answer in seconds: the wait the answer carries (VEZHA-234: the
    /// per-address and the per-user verification-mail caps, computed from their send logs), a
    /// transient 503, and the three 429s of the platform-wide verification-mail limits
    /// (VEZHA-235, `verification_mail_guard`).
    pub(crate) fn retry_after_secs(&self) -> Option<u64> {
        if self.retry_after.is_some() {
            return self.retry_after;
        }
        if self.status == StatusCode::TOO_MANY_REQUESTS
            && verification_mail_guard::REFUSAL_CODES.contains(&self.code)
        {
            return Some(verification_mail_guard::RETRY_AFTER_SECS);
        }
        (self.status == StatusCode::SERVICE_UNAVAILABLE
            && !NOT_TRANSIENT_503_CODES.contains(&self.code))
        .then_some(SERVICE_UNAVAILABLE_RETRY_AFTER_SECS)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = serde_json::json!({
            "error": self.message,
            "code": format!("0x{:08X}", self.code),
        });
        let retry_after = self.retry_after_secs();
        let mut response = (self.status, Json(body)).into_response();
        if let Some(secs) = retry_after {
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from(secs));
        }
        response
    }
}

/// VEZHA-34 D4: the ONE mapping from the plain refusal of a simple input rule (`vezha_domain::validation`) to the answer the
/// handlers always sent: the same status (a 400 for every variant), JSON error code and message text the old
/// `validate_*` functions built. The table is in `rust-backend/TESTING.md`, "VEZHA-34 D4", and is pinned by
/// `d4_characterization_tests.rs` (written against the old functions) and the role-refusal and snapshot suites.
impl From<vezha_domain::validation::ValidationError> for ApiError {
    fn from(error: vezha_domain::validation::ValidationError) -> Self {
        use vezha_domain::validation::ValidationError as V;
        match error {
            V::GeoCode => ApiError::bad_request(0x00080094, "invalid geo block code"),
            // The text names nothing the caller sent.
            V::ContainerId => ApiError::bad_request(
                ERR_INVALID_CONTAINER_ID,
                "Invalid container id; use 1 to 128 letters, digits, '_', '.' or '-', starting with a letter or digit",
            ),
            V::ServiceName => ApiError::bad_request(
                ERR_INVALID_SERVICE_NAME,
                "Invalid service name; use 1 to 256 letters, digits, ':', '_', '.', '@', '\\' or '-', starting with a letter, digit or '_'",
            ),
            V::LogTail => ApiError::bad_request(
                ERR_INVALID_LOG_TAIL,
                "Invalid tail; use a whole number from 0 to 10000",
            ),
            V::WatchPathEmpty => ApiError::bad_request(0x000D0040, "path must not be empty"),
            V::WatchPathTooLong => ApiError::bad_request(0x000D0041, "path too long"),
            V::WatchPathIllegalByte => {
                ApiError::bad_request(0x000D0042, "path contains illegal byte")
            }
            V::WatchPathNotAbsolute => ApiError::bad_request(0x000D0043, "path must be absolute"),
            V::WatchPathIsFilesystemRoot => ApiError::bad_request(
                ERR_WATCH_ROOT_IS_FILESYSTEM_ROOT,
                "path must not be the filesystem root",
            ),
            V::SnapshotStampWrongLength => {
                ApiError::bad_request(0x000D0044, "invalid snapshot timestamp")
            }
            V::SnapshotStampNotCanonical => {
                ApiError::bad_request(0x000D0045, "invalid snapshot timestamp")
            }
            V::ReportIdLength => ApiError::bad_request(0x000D0035, "invalid report_id"),
            V::ReportIdCharset => ApiError::bad_request(0x000D0036, "invalid report_id"),
        }
    }
}
