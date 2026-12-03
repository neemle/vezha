//! The catalog of the notification channel kinds (VEZHA-208 S7d-1): what a form needs to offer every kind the registry has, generated
//! FROM the registry (each [`crate::NotificationChannel`] describes itself with [`crate::NotificationChannel::spec`]), so there is ONE
//! source of truth and no second table to keep in step. The HTTP route `GET /api/clusters/{cluster}/notification-channel-kinds` renders
//! [`ChannelCatalog`] as JSON (`http/notification_channel_kinds.rs`); the frontend drops its copied table for it.
//!
//! # What a [`FieldSpec`] says, and what it never does
//!
//! The NAME of a config field, whether it is a secret (sealed at rest, shown back as [`crate::REDACTED_SECRET`], never again in clear),
//! whether it is required, the input to offer, and the rules of its value WHERE THEY ARE DATA: a length range, visible ASCII only, an
//! https URL (on certain hosts, under a path prefix, without a query or a fragment), a closed list of options, a shape as a regular
//! expression (a plain ECMAScript-compatible one: `^...$`, character classes and counted repeats only). These are HINTS that spare a
//! round trip: the server stays the authority (it validates every value with `validate_config` of the kind and answers 400 naming the
//! field), and an adapter's tests prove each hint against that validation (a value of the declared length passes, one more fails; a field
//! declared required is refused when absent; every option passes and another word fails; the shape accepts what the validation accepts).
//! A rule that is code and not data (the Matrix room id's colon, the PagerDuty key's alphabet) is carried as the nearest data rule (a
//! pattern), never invented.
//!
//! A [`FieldSpec`] holds NO secret value and no default of a secret: `default_value` exists only on a plain field (a test over the real
//! registry pins it), and a placeholder of a secret field is a format example (`https://`), never a working value.
//!
//! # The version
//!
//! [`CHANNEL_CATALOG_VERSION`] is bumped by whoever changes the catalog (a field, a rule, a label, a link, a kind). The route's golden test
//! pins the whole answer, so a change of the registry that nobody wrote down (and did not version) fails it; the route also answers an
//! `ETag` over the body, so a client revalidates cheaply.

use crate::channel_repo::{MAX_CHANNELS_PER_CLUSTER, MAX_DISPLAY_NAME_CHARACTERS, RetryPolicy};
use crate::channels::{TEST_SEND_MAX_PER_CLUSTER_PER_WINDOW, TEST_SEND_MAX_PER_WINDOW};

/// The version of the catalog's contents (an integer the author of a change raises; see the module doc).
pub const CHANNEL_CATALOG_VERSION: u32 = 1;

/// The input a form offers for a field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldInput {
    /// A one-line text.
    Text,
    /// A URL.
    Url,
    /// A masked input: a secret (the form never shows it back).
    Password,
    /// A multi-line text.
    Textarea,
    /// One of [`FieldSpec::options`].
    Select,
}

impl FieldInput {
    /// The fixed word on the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            FieldInput::Text => "text",
            FieldInput::Url => "url",
            FieldInput::Password => "password",
            FieldInput::Textarea => "textarea",
            FieldInput::Select => "select",
        }
    }
}

/// One config field of a kind. Build it with [`FieldSpec::secret`] / [`FieldSpec::plain`] and the `const` builders.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FieldSpec {
    /// The key in the channel's `config`.
    pub name: &'static str,
    /// Whether the field is a secret (sealed at rest; `secret_fields()` of the kind).
    pub secret: bool,
    /// Whether the config must carry it.
    pub required: bool,
    /// The input to offer.
    pub input: FieldInput,
    /// Whether the value is an ADDRESS (a URL the channel calls): changing it while a stored secret is kept is refused by the server.
    pub address: bool,
    /// The shortest value, in characters.
    pub min_length: Option<u32>,
    /// The longest value, in characters.
    pub max_length: Option<u32>,
    /// Whether the value is visible ASCII only (`0x21..=0x7E`: a token has no space and no accent).
    pub visible_ascii: bool,
    /// Whether the value is an https URL.
    pub https: bool,
    /// The only hosts the URL may name (empty: any host the address rules allow).
    pub hosts: &'static [&'static str],
    /// The path the URL must start with (with `hosts`).
    pub path_prefix: Option<&'static str>,
    /// Whether the URL must hold no query and no fragment (a plain address field is stored unsealed and shown back).
    pub no_query_fragment: bool,
    /// The shape of the value as an ECMAScript-compatible regular expression, anchored.
    pub pattern: Option<&'static str>,
    /// The closed list of values (for a select).
    pub options: &'static [&'static str],
    /// What the server uses when the field is absent (a plain field only; never submitted by a form).
    pub default_value: Option<&'static str>,
    /// A format example for the input (never a value to submit; for a secret field a bare prefix at most).
    pub placeholder: Option<&'static str>,
}

impl FieldSpec {
    const fn base(name: &'static str, secret: bool, input: FieldInput) -> Self {
        FieldSpec {
            name,
            secret,
            required: false,
            input,
            address: false,
            min_length: None,
            max_length: None,
            visible_ascii: false,
            https: false,
            hosts: &[],
            path_prefix: None,
            no_query_fragment: false,
            pattern: None,
            options: &[],
            default_value: None,
            placeholder: None,
        }
    }

    /// A secret field (masked input), optional until [`FieldSpec::required`].
    pub const fn secret(name: &'static str) -> Self {
        Self::base(name, true, FieldInput::Password)
    }

    /// A plain (not secret) one-line text field, optional until [`FieldSpec::required`].
    pub const fn plain(name: &'static str) -> Self {
        Self::base(name, false, FieldInput::Text)
    }

    /// Required.
    pub const fn required(mut self) -> Self {
        self.required = true;
        self
    }

    /// With this input.
    pub const fn input(mut self, input: FieldInput) -> Self {
        self.input = input;
        self
    }

    /// A length range in characters.
    pub const fn length(mut self, min: u32, max: u32) -> Self {
        self.min_length = Some(min);
        self.max_length = Some(max);
        self
    }

    /// At most this many characters.
    pub const fn max_length(mut self, max: u32) -> Self {
        self.max_length = Some(max);
        self
    }

    /// Visible ASCII only.
    pub const fn visible_ascii(mut self) -> Self {
        self.visible_ascii = true;
        self
    }

    /// An https URL that is the destination (an address), at most `max` characters.
    pub const fn https_address(mut self, max: u32) -> Self {
        self.address = true;
        self.https = true;
        self.max_length = Some(max);
        self
    }

    /// The URL's host must be one of `hosts` and its path start with `path_prefix`.
    pub const fn on_hosts(
        mut self,
        hosts: &'static [&'static str],
        path_prefix: &'static str,
    ) -> Self {
        self.hosts = hosts;
        self.path_prefix = Some(path_prefix);
        self
    }

    /// No query and no fragment in the URL.
    pub const fn no_query_fragment(mut self) -> Self {
        self.no_query_fragment = true;
        self
    }

    /// The value matches this anchored pattern.
    pub const fn pattern(mut self, pattern: &'static str) -> Self {
        self.pattern = Some(pattern);
        self
    }

    /// One of these values (a select), the first being offered first.
    pub const fn options(mut self, options: &'static [&'static str]) -> Self {
        self.options = options;
        self.input = FieldInput::Select;
        self
    }

    /// What the server uses when the field is absent (plain fields only).
    pub const fn default_value(mut self, value: &'static str) -> Self {
        self.default_value = Some(value);
        self
    }

    /// A format example.
    pub const fn placeholder(mut self, text: &'static str) -> Self {
        self.placeholder = Some(text);
        self
    }
}

/// One kind of channel as the catalog shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KindSpec {
    /// The kind (the registry's word).
    pub kind: &'static str,
    /// The service's own name, as shown (brand names are not translated).
    pub label: &'static str,
    /// The public documentation page the adapter was written from (the first one its file cites); `None` for a kind that has none.
    pub docs_url: Option<&'static str>,
    /// Whether a test send raises a REAL incident at the destination (PagerDuty, Opsgenie): a form asks first.
    pub raises_incident: bool,
    /// The fields, secret and plain, in the order a form shows them.
    pub fields: Vec<FieldSpec>,
    /// At most one of these plain fields may be set (empty: no such rule).
    pub at_most_one_of: Vec<&'static str>,
}

impl KindSpec {
    /// What a channel that does not describe itself is shown as: the names of its fields (secret first, in the order of
    /// [`crate::NotificationChannel::secret_fields`] and [`crate::NotificationChannel::plain_fields`]) with no rule and nothing required,
    /// the kind as its label. A real adapter overrides [`crate::NotificationChannel::spec`] (the adapter's tests insist).
    pub fn derived(
        kind: &'static str,
        secret: &'static [&'static str],
        plain: &'static [&'static str],
    ) -> Self {
        KindSpec {
            kind,
            label: kind,
            docs_url: None,
            raises_incident: false,
            fields: secret
                .iter()
                .map(|name| FieldSpec::secret(name))
                .chain(plain.iter().map(|name| FieldSpec::plain(name)))
                .collect(),
            at_most_one_of: Vec::new(),
        }
    }

    /// The names of the secret fields, in order.
    pub fn secret_names(&self) -> Vec<&'static str> {
        self.fields
            .iter()
            .filter(|f| f.secret)
            .map(|f| f.name)
            .collect()
    }

    /// The names of the plain fields, in order.
    pub fn plain_names(&self) -> Vec<&'static str> {
        self.fields
            .iter()
            .filter(|f| !f.secret)
            .map(|f| f.name)
            .collect()
    }
}

/// An inclusive range with the value a field has when it is left out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bounds {
    /// The lowest value.
    pub min: u32,
    /// The highest value.
    pub max: u32,
    /// The value when nothing is said.
    pub default: u32,
}

/// The limits every kind shares (the values the use cases enforce, read from the constants they enforce with).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CatalogLimits {
    /// The most channels one cluster may have.
    pub max_channels_per_cluster: u32,
    /// The longest display name, in characters.
    pub display_name_max_length: u32,
    /// The attempts of a delivery (the first included).
    pub retry_attempts: Bounds,
    /// The back-off before the second attempt, in seconds.
    pub retry_backoff_seconds: Bounds,
    /// The test sends one channel takes in [`CatalogLimits::test_send_window_seconds`].
    pub test_send_per_channel: u32,
    /// The test sends all the channels of one cluster take in the window.
    pub test_send_per_cluster: u32,
    /// The window of the two test-send limits, in seconds.
    pub test_send_window_seconds: u64,
}

impl CatalogLimits {
    /// The limits as the use cases enforce them.
    pub fn current() -> Self {
        CatalogLimits {
            max_channels_per_cluster: u32::try_from(MAX_CHANNELS_PER_CLUSTER).unwrap_or(u32::MAX),
            display_name_max_length: u32::try_from(MAX_DISPLAY_NAME_CHARACTERS).unwrap_or(u32::MAX),
            retry_attempts: Bounds {
                min: RetryPolicy::ATTEMPTS.0,
                max: RetryPolicy::ATTEMPTS.1,
                default: RetryPolicy::DEFAULT.max_attempts,
            },
            retry_backoff_seconds: Bounds {
                min: RetryPolicy::BACKOFF_SECONDS.0,
                max: RetryPolicy::BACKOFF_SECONDS.1,
                default: RetryPolicy::DEFAULT.backoff_seconds,
            },
            test_send_per_channel: TEST_SEND_MAX_PER_WINDOW,
            test_send_per_cluster: TEST_SEND_MAX_PER_CLUSTER_PER_WINDOW,
            test_send_window_seconds: crate::channels::TEST_SEND_WINDOW.as_secs(),
        }
    }
}

/// The catalog: the kinds the registry has, whether a secret can be stored now, and the shared limits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelCatalog {
    /// [`CHANNEL_CATALOG_VERSION`].
    pub version: u32,
    /// The kinds, in registration order.
    pub kinds: Vec<KindSpec>,
    /// Whether this process can seal a secret now (the cipher is configured). `false`: a create or an update that carries a secret field
    /// answers 503 `0x00110017`; the page shows the administrator notice BEFORE the first save. A fact about the process: no key id, no
    /// path, nothing of the configuration.
    pub secret_storage: bool,
    /// The shared limits.
    pub limits: CatalogLimits,
}
