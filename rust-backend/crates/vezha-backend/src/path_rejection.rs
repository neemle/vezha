//! The one way a rejected `{...}` path parameter becomes an answer (VEZHA-189).
//!
//! The handlers that take a server id as `Path<(String, Uuid)>` used to let axum answer a bad id
//! itself: `400 text/plain`, `Invalid URL: Cannot parse `server_id` with value `<value>`: UUID
//! parsing failed: <parser text>`. That text names the parser, quotes the value back and CHANGES
//! with the `uuid` crate (1.29 counts the position of the offending character from 0, 1.23 from
//! 1, which is why `uuid` was held back at 1.23.1 until this item); it is a library detail on the
//! wire (the same class as VEZHA-176 and VEZHA-182) and not the answer of the sibling server
//! routes, which parse the id with `parse_uuid` and answer `400 0x00FF0006 invalid uuid` in the
//! JSON `{code, error}` envelope.
//!
//! [`ApiPath`] is `axum::extract::Path` with that rejection replaced: a path parameter that does
//! not parse is the answer of `parse_uuid`, byte for byte, and nothing of the parser or of the
//! value reaches the wire. A routing mistake of the server itself (the extractor asks for more or
//! other parameters than the route has) stays a 500, as in axum, with one fixed text.
//!
//! ONE mapper ([`path_rejection_error`]) serves every handler that extracts a uuid from the path.

use axum::extract::rejection::PathRejection;
use axum::extract::{FromRequestParts, Path};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use serde::de::DeserializeOwned;
use tracing::{debug, error};

use crate::ApiError;

/// The text of the 400 answer: the one of `parse_uuid`, so every server route says the same.
pub(crate) const INVALID_PATH_PARAMETER_TEXT: &str = "invalid uuid";

/// The text of the 500 answer of a route whose extractor does not fit it.
pub(crate) const PATH_EXTRACTOR_MISMATCH_TEXT: &str = "internal error";

/// Marks the response of a refused path extraction (a response extension). The layer of VEZHA-94
/// (`auth_first`) answers the 401 of the route to an anonymous caller whose request an EXTRACTOR
/// refused, so that a caller without a credential learns nothing of the shape of the API; it
/// recognised such a refusal by its `text/plain` body, which this item replaced by JSON, so the
/// marker is what tells it now (`auth_first::is_extractor_refusal`). A valid caller keeps the 400.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ExtractorRefusal;

/// The rejection of [`ApiPath`]: an [`ApiError`] whose 400 carries the [`ExtractorRefusal`] mark.
pub(crate) struct PathRefusal(pub(crate) ApiError);

impl IntoResponse for PathRefusal {
    fn into_response(self) -> Response {
        let refused_by_the_caller = self.0.status == StatusCode::BAD_REQUEST;
        let mut response = self.0.into_response();
        if refused_by_the_caller {
            response.extensions_mut().insert(ExtractorRefusal);
        }
        response
    }
}

/// `axum::extract::Path` whose rejection is an [`ApiError`] (see the module text).
pub(crate) struct ApiPath<T>(pub(crate) T);

impl<T, S> FromRequestParts<S> for ApiPath<T>
where
    T: DeserializeOwned + Send,
    S: Send + Sync,
{
    type Rejection = PathRefusal;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        match Path::<T>::from_request_parts(parts, state).await {
            Ok(Path(value)) => Ok(Self(value)),
            Err(rejection) => Err(PathRefusal(path_rejection_error(&rejection))),
        }
    }
}

/// The answer for a rejected path extraction: a parameter the caller got wrong (axum answers those
/// 400) is `400 0x00FF0006 invalid uuid`, exactly what `parse_uuid` answers; a mismatch between the
/// extractor and the route (axum answers those 500) is a fixed 500, with the rejection in the log
/// only. The text never contains the rejection, the parameter name or the value.
pub(crate) fn path_rejection_error(rejection: &PathRejection) -> ApiError {
    if rejection.status() == StatusCode::BAD_REQUEST {
        // the parser's wording is for the log only (VEZHA-189 TL), never for the response
        debug!(rejection = %rejection.body_text(), "a path parameter was refused");
        ApiError::bad_request(crate::codes::ERR_INVALID_UUID, INVALID_PATH_PARAMETER_TEXT)
    } else {
        error!(rejection = %rejection.body_text(), "the path extractor does not fit its route");
        ApiError::internal(
            crate::codes::ERR_PATH_EXTRACTOR_MISMATCH,
            PATH_EXTRACTOR_MISMATCH_TEXT,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::body::Body;
    use axum::http::{Request, header};
    use axum::routing::get;
    use tower::ServiceExt;
    use uuid::Uuid;

    async fn get_body(app: Router, uri: &str) -> (StatusCode, Option<String>, String) {
        let response = app
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let content_type = response
            .headers()
            .get(header::CONTENT_TYPE)
            .map(|v| v.to_str().unwrap().to_string());
        let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        (
            status,
            content_type,
            String::from_utf8(bytes.to_vec()).unwrap(),
        )
    }

    fn app() -> Router {
        Router::new()
            .route(
                "/c/{cluster}/s/{server}",
                get(|ApiPath((c, s)): ApiPath<(String, Uuid)>| async move { format!("{c} {s}") }),
            )
            // an extractor that asks for 2 parameters on a route with 1, and one on a route with none
            .route(
                "/wrong/{one}",
                get(|ApiPath(_): ApiPath<(String, Uuid)>| async { "unreachable" }),
            )
            .route(
                "/none",
                get(|ApiPath(_): ApiPath<Uuid>| async { "unreachable" }),
            )
    }

    /// The answer for a bad id is the JSON envelope of `parse_uuid`, with the fixed text.
    #[tokio::test]
    async fn a_bad_uuid_is_400_with_the_fixed_json_answer() {
        let (status, content_type, body) = get_body(app(), "/c/x/s/not-a-uuid").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(content_type.as_deref(), Some("application/json"));
        let json: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(json["code"], "0x00FF0006");
        assert_eq!(json["error"], "invalid uuid");
        assert_eq!(json.as_object().unwrap().len(), 2);
    }

    /// The answer does not change with the uuid crate: for every shape of bad id (the position of
    /// the offending character is what moved between 1.23 and 1.29) it is the same bytes, and
    /// they contain no parser wording, no parameter name and no part of the value.
    #[tokio::test]
    async fn the_answer_is_the_same_whatever_the_parser_says() {
        for bad in [
            "not-a-uuid",
            "n",
            "zzzzzzzz-zzzz-zzzz-zzzz-zzzzzzzzzzzz",
            "11111111-1111-1111-1111-11111111111",
            "11111111-1111-1111-1111-1111111111111",
            "1111111111111111111111111111111g",
            "%E2%82%AC-%C3%A9",
            "secret-looking-value",
        ] {
            let (status, _, body) = get_body(app(), &format!("/c/x/s/{bad}")).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
            let json: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(
                json,
                serde_json::json!({"code": "0x00FF0006", "error": "invalid uuid"}),
                "{bad}"
            );
            for word in [
                "UUID",
                "parsing",
                "invalid character",
                "found",
                "Cannot parse",
                "Invalid URL",
                "server",
                "value",
                "at 0",
                "at 1",
            ] {
                assert!(!body.contains(word), "{bad}: {word} in {body}");
            }
            if bad.len() > 4 {
                assert!(!body.contains(bad), "{bad} echoed in {body}");
            }
        }
    }

    /// A valid id passes through untouched (every spelling `Uuid::parse_str` takes).
    #[tokio::test]
    async fn a_valid_uuid_passes() {
        let (status, _, body) =
            get_body(app(), "/c/x/s/0b0c0d0e-0000-4000-8000-000000000001").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, "x 0b0c0d0e-0000-4000-8000-000000000001");
        let (status, _, body) = get_body(app(), "/c/x/s/0B0C0D0E000040008000000000000001").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, "x 0b0c0d0e-0000-4000-8000-000000000001");
    }

    /// A route the extractor does not fit is the server's own bug: 500, fixed text, JSON.
    #[tokio::test]
    async fn an_extractor_that_does_not_fit_its_route_is_a_fixed_500() {
        for uri in ["/wrong/abc", "/none"] {
            let (status, content_type, body) = get_body(app(), uri).await;
            assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{uri}");
            assert_eq!(content_type.as_deref(), Some("application/json"), "{uri}");
            let json: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(json["code"], "0x00FF000E", "{uri}");
            assert_eq!(json["error"], "internal error", "{uri}");
        }
    }

    /// The 400 carries the mark the layer of VEZHA-94 reads (so an anonymous caller still gets the
    /// 401 of the route), the 500 of a mismatch and a good answer do not.
    #[tokio::test]
    async fn only_the_400_is_marked_as_an_extractor_refusal() {
        for (uri, marked, refusal) in [
            ("/c/x/s/not-a-uuid", true, true),
            ("/wrong/abc", false, false),
            ("/c/x/s/0b0c0d0e-0000-4000-8000-000000000001", false, false),
        ] {
            let response = app()
                .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(
                response.extensions().get::<ExtractorRefusal>().is_some(),
                marked,
                "{uri}"
            );
            assert_eq!(
                crate::auth_first::is_extractor_refusal(&response),
                refusal,
                "{uri}"
            );
        }
    }

    /// The text is the text of `parse_uuid` (the sibling routes answer the same for a bad id).
    #[test]
    fn the_text_is_the_one_of_parse_uuid() {
        let from_parse = crate::parse_uuid("not-a-uuid").unwrap_err();
        let (status, code, message) = (from_parse.status, from_parse.code, from_parse.message);
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(code, 0x00FF0006);
        assert_eq!(message, INVALID_PATH_PARAMETER_TEXT);
    }

    /// The types written inside a `Path<...>` of axum in `source`, one per extractor, whatever the
    /// spelling: `AxumPath<..>` (the alias `main.rs` imports), `Path<..>`, `axum::extract::Path<..>`.
    /// `ApiPath<..>` (this module's extractor) is the one that is allowed, and is not counted.
    fn axum_path_types(source: &str) -> Vec<String> {
        let mut found = Vec::new();
        let mut rest = source;
        while let Some(at) = rest.find("Path<") {
            let before = &rest[..at];
            let ident_len = before
                .chars()
                .rev()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .count();
            let ident = &before[before.len() - ident_len..];
            let after = &rest[at + "Path<".len()..];
            if ident == "Api" {
                rest = after;
                continue;
            }
            let end = if after.starts_with('(') {
                after.find(")>").map(|i| i + 1)
            } else {
                after.find('>')
            };
            let end = end.unwrap_or(after.len());
            found.push(
                after[..end]
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" "),
            );
            rest = &after[end..];
        }
        found
    }

    /// No handler asks axum for a `Uuid` itself: a `Path<.. Uuid ..>` extractor would answer a bad
    /// id with axum's own `text/plain` text again (the parser's wording), so a `Uuid` in a path is
    /// extracted with `ApiPath`. Source pin of `main.rs`, with a self-test of the scan.
    #[test]
    fn no_handler_takes_a_uuid_from_the_path_with_the_axum_extractor() {
        let types = axum_path_types(crate::source_corpus::MAIN);
        assert!(
            types.len() > 20,
            "the scan found {} extractors",
            types.len()
        );
        let offenders: Vec<_> = types.iter().filter(|t| t.contains("Uuid")).collect();
        assert!(offenders.is_empty(), "AxumPath with a Uuid: {offenders:?}");
        // the uuid routes use `ApiPath`: the three streaming routes, at least
        let source = crate::source_corpus::MAIN;
        for handler in ["stream_live_telemetry", "list_services", "ws_terminal"] {
            let at = source
                .find(&format!("async fn {handler}("))
                .unwrap_or_else(|| panic!("{handler} not found"));
            let signature = &source[at..at + source[at..].find(") ->").unwrap()];
            assert!(
                signature.contains("ApiPath<(String, Uuid)>"),
                "{handler} does not use ApiPath"
            );
        }
    }

    #[test]
    fn the_scan_of_axum_path_types_sees_single_tuple_and_multi_line_forms() {
        let source = "a: AxumPath<String>, b: AxumPath<(String, Uuid)>, c: AxumPath<(\n    String,\n    Uuid,\n)>, d: ApiPath<(String, Uuid)>";
        assert_eq!(
            axum_path_types(source),
            ["String", "(String, Uuid)", "( String, Uuid, )"]
        );
        // (VEZHA-189 TL) the other spellings of the same extractor are seen as well, `ApiPath` is not
        let source = "a: Path<Uuid>, b: axum::extract::Path<(String, Uuid)>, c: extract::Path<Uuid>, d: ApiPath<Uuid>";
        assert_eq!(axum_path_types(source), ["Uuid", "(String, Uuid)", "Uuid"]);
    }
}
