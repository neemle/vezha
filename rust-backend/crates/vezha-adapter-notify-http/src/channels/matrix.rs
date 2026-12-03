//! Matrix (https://spec.matrix.org/latest/client-server-api/, "Sending events to a room"): `PUT
//! /_matrix/client/v3/rooms/{roomId}/send/m.room.message/{txnId}` with `Authorization: Bearer <access token>` and an `m.room.message`
//! content of `msgtype` `m.text`, `body`, and (`format` `org.matrix.custom.html`, `formatted_body`). The answer is 200 with the
//! `event_id`; an error is `{errcode, error}`; a rate limit is a 429 `M_LIMIT_EXCEEDED` with `Retry-After`.
//!
//! The transaction id is the notification id: the spec says a retransmission with the same path and transaction id gets the original
//! answer instead of a second event, so a retry after a lost answer does not post twice.
//!
//! Config: `homeserver` (required; the base URL, https; a sub-path is kept), `room_id` (required; `!opaque:server`: the send endpoint
//! takes a room id, not an alias), `access_token` (required secret). The text is at most 8000 characters; the HTML is the escaped text.

use vezha_application::{
    ChannelConfig, ChannelError, Delivery, FieldInput, FieldSpec, KindSpec, NotificationMessage,
};

use super::{Ctx, Spec, URL_MAX, join_path, json_str, kind_spec};
use crate::client::{Body, HttpRequest, HttpResponse, Method};
use crate::config::{plain_url, text, token};
use crate::ssrf::HttpPolicy;
use crate::text::{chat_text, html_escape};

pub(crate) struct Matrix;

const MAX_CHARS: usize = 8000;

/// `!opaque:server` with nothing in it a URL path or a header would read differently.
fn room_id(config: &ChannelConfig) -> Result<&str, ChannelError> {
    let room = text(config, "room_id", 255)?;
    let shaped = room.starts_with('!')
        && room.matches(':').count() >= 1
        && !room
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '\\'));
    if shaped {
        Ok(room)
    } else {
        Err(ChannelError::invalid_config(
            "room_id is not a room id (!opaque:server)",
        ))
    }
}

impl Spec for Matrix {
    fn kind(&self) -> &'static str {
        "matrix"
    }

    fn secret_fields(&self) -> &'static [&'static str] {
        &["access_token"]
    }

    fn plain_fields(&self) -> &'static [&'static str] {
        &["homeserver", "room_id"]
    }

    fn describe(&self) -> KindSpec {
        kind_spec(
            "matrix",
            "Matrix",
            Some("https://spec.matrix.org/latest/client-server-api/"),
            vec![
                FieldSpec::plain("homeserver")
                    .required()
                    .input(FieldInput::Url)
                    .https_address(URL_MAX)
                    .no_query_fragment()
                    .placeholder("https://matrix.example.org"),
                // `!opaque:server`: starts with `!`, holds a `:`, no white space and none of `/ ? # \` (see `room_id`)
                FieldSpec::plain("room_id")
                    .required()
                    .max_length(255)
                    .pattern(r"^![^\s/?#\\]*:[^\s/?#\\]*$")
                    .placeholder("!opaque:example.org"),
                FieldSpec::secret("access_token")
                    .required()
                    .length(8, 512)
                    .visible_ascii(),
            ],
        )
    }

    fn validate(&self, config: &ChannelConfig, policy: &HttpPolicy) -> Result<(), ChannelError> {
        plain_url(config, "homeserver", policy)?;
        room_id(config)?;
        token(config, "access_token", 8, 512)?;
        Ok(())
    }

    fn build(
        &self,
        config: &ChannelConfig,
        message: &NotificationMessage,
        ctx: &Ctx<'_>,
    ) -> Result<HttpRequest, ChannelError> {
        let base = plain_url(config, "homeserver", ctx.policy)?;
        let room = room_id(config)?;
        let access = token(config, "access_token", 8, 512)?;
        let txn = message.id.simple().to_string();
        let target = join_path(
            &base,
            &[
                "_matrix",
                "client",
                "v3",
                "rooms",
                room,
                "send",
                "m.room.message",
                &txn,
            ],
        )?;
        let plain = chat_text(message, MAX_CHARS);
        let html = html_escape(&plain).replace('\n', "<br/>");
        let body = serde_json::json!({
            "msgtype": "m.text",
            "body": plain,
            "format": "org.matrix.custom.html",
            "formatted_body": html,
        });
        Ok(HttpRequest {
            method: Method::Put,
            url: target,
            headers: vec![("Authorization", format!("Bearer {access}"))],
            basic_auth: None,
            body: Body::Json(serde_json::to_vec(&body).unwrap_or_default()),
        })
    }

    fn interpret(&self, response: &HttpResponse) -> Delivery {
        Delivery {
            remote_id: json_str(&response.body, "event_id"),
        }
    }
}
