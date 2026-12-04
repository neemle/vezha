//! The JSON texts of the policy tables (VEZHA-208 S9b): every stored value is an ENVELOPE `{"v": 1, "body": ...}`, so
//! a later change of the shape is a migration that can tell which shape a row has (the S9a QA handover 7.3).
//!
//! The rules the versions follow: a reader keeps serde's default of ignoring unknown fields (a reader of version N-1
//! reads the data of N), every field added after v1 carries `#[serde(default)]` in the domain, enum variants are only
//! appended, and a breaking change is a function `migrate(vN) -> vN+1` here with a golden JSON per version (the v1
//! golden is `the_stored_form_of_a_row_a_notice_and_a_decision_is_pinned` in `tests/policy_contract.rs`). A row of a
//! version this build does not know is an ERROR, never a guess: the row is not read, the call fails with the version
//! in its text, and a rolling upgrade finishes the readers first.
//!
//! The application crate and this one have no `serde` dependency (the closed lists of their guards), so the encoding
//! and decoding are macros that call `serde_json` with the concrete domain type at the use site.

use serde_json::Value;

use crate::error::RepoError;

/// The version of the envelope every row is written with.
pub(crate) const ENVELOPE_VERSION: i64 = 1;

/// The envelope of an already serialised body.
pub(crate) fn wrap(body: Value) -> Value {
    serde_json::json!({ "v": ENVELOPE_VERSION, "body": body })
}

/// The body of an envelope; an error for a version this build does not know or a value that is no envelope.
pub(crate) fn unwrap_envelope(envelope: Value) -> Result<Value, RepoError> {
    let Value::Object(mut map) = envelope else {
        return Err(RepoError::Internal(
            "a stored policy value is not an envelope".into(),
        ));
    };
    match map.get("v").and_then(Value::as_i64) {
        Some(ENVELOPE_VERSION) => map
            .remove("body")
            .ok_or_else(|| RepoError::Internal("a stored policy envelope has no body".into())),
        Some(other) => Err(RepoError::Internal(format!(
            "a stored policy value has version {other}, this build reads {ENVELOPE_VERSION}"
        ))),
        None => Err(RepoError::Internal(
            "a stored policy envelope has no version".into(),
        )),
    }
}

/// Serialises `$value` (a domain type) into its envelope.
macro_rules! encode {
    ($value:expr) => {
        $crate::policy_json::wrap(serde_json::to_value($value).map_err(|_| {
            $crate::error::RepoError::Internal("a policy value cannot be serialised".into())
        })?)
    };
}

/// Reads the envelope `$envelope` as the domain type `$ty`.
macro_rules! decode {
    ($ty:ty, $envelope:expr) => {
        serde_json::from_value::<$ty>($crate::policy_json::unwrap_envelope($envelope)?).map_err(
            |_| $crate::error::RepoError::Internal("a stored policy value does not load".into()),
        )?
    };
}

pub(crate) use {decode, encode};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_envelope_wraps_and_unwraps_a_body() {
        let body = serde_json::json!({"a": [1, 2], "b": null});
        let envelope = wrap(body.clone());
        assert_eq!(envelope["v"], 1);
        assert_eq!(unwrap_envelope(envelope).unwrap(), body);
    }

    #[test]
    fn a_version_this_build_does_not_know_is_an_error_that_names_it() {
        let error = unwrap_envelope(serde_json::json!({"v": 2, "body": {}})).unwrap_err();
        assert!(error.to_string().contains("version 2"), "{error}");
    }

    #[test]
    fn a_value_that_is_no_envelope_is_an_error() {
        for bad in [
            serde_json::json!([1]),
            serde_json::json!("x"),
            serde_json::json!({"body": {}}),
            serde_json::json!({"v": "1", "body": {}}),
            serde_json::json!({"v": 1}),
            serde_json::Value::Null,
        ] {
            assert!(unwrap_envelope(bad.clone()).is_err(), "{bad}");
        }
    }
}
