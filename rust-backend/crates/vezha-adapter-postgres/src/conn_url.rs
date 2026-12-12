//! The structure of a `postgres://` / `postgresql://` URL, parsed the way the DRIVER parses it (VEZHA-35 PG2c-7, F-1, F-2 and F-3 of the
//! PG2c-6 QA).
//!
//! The pool's connection string is the operator's; the pool adds settings to it (the kernel-level guard as query parameters, the
//! server-side bounds and dead-client detection as `options`) and has to know which settings the operator made itself. Up to PG2c-6
//! that was done by cutting the string at the first `?`, at `#` and at `&`: wrong whenever the userinfo holds a raw `?` (a password such
//! as `pa?ss`), a query value ends in `?`, or the string holds a `#` (which the driver does not treat as a fragment). The driver's own
//! parse is not a set of splits on characters but a sequence: the scheme, the userinfo (up to the FIRST `@` of everything that follows
//! the scheme), the host list (up to the first `/` or `?`), the path (up to the first `?`), the query (`key=value` pairs, the key up to
//! the first `=`, the value up to the first `&`). This module is that sequence, over byte offsets, and nothing else: no host, port or
//! value is interpreted, only the places the pool needs (where the query begins, which keys it has).
//!
//! It mirrors `tokio_postgres::config::UrlParser` of tokio-postgres 0.7 (the parse `connect` uses; the repository has no dependency on
//! the `url` crate, whose WHATWG parse differs from the driver's in exactly the places that matter here: it cuts a fragment at `#`
//! and reads a `?` of a password as the start of the query). `tests/` of the backend (`qa_pg2c6_tests`, the driver differential) holds
//! it to the driver over tens of thousands of strings. A string this parser refuses is a string the driver refuses.

/// Why a URL has no structure: every case is one the driver refuses too.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UrlError {
    /// Not a `postgres://` or `postgresql://` URL.
    Scheme,
    /// A host list with an unterminated or garbled `[ipv6]` literal.
    Host,
    /// A query parameter without `=`.
    UnterminatedParameter,
    /// A key that is not valid UTF-8 once percent-decoded.
    Encoding,
}

/// What the pool needs to know about a URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedUrl {
    /// The byte offset of the `?` that opens the query, if the URL has one (the FIRST `?` after the userinfo, the host and the path).
    question_mark: Option<usize>,
    /// The `(key, value)` pairs of the query, percent-decoded as the driver decodes them (the value lossily: only a TLS rule reads it), in
    /// order (a repeated key appears as often as it is written).
    pairs: Vec<(String, String)>,
    /// Does the string end where a new parameter may start right away: an empty query (`...db?`) or a trailing `&`?
    ends_in_separator: bool,
}

impl ParsedUrl {
    /// The keys of the query (decoded), in order.
    pub(crate) fn keys(&self) -> impl Iterator<Item = &str> {
        self.pairs.iter().map(|(key, _)| key.as_str())
    }

    /// The `(key, value)` pairs of the query (decoded), in order.
    pub(crate) fn pairs(&self) -> &[(String, String)] {
        &self.pairs
    }

    /// What must stand between this URL and one more `key=value` parameter appended to it: `?` when there is no query, `&` after a
    /// parameter, and NOTHING after an empty query or a trailing `&` (a separator after a separator is an empty parameter, which the
    /// driver refuses).
    pub(crate) fn separator(&self) -> &'static str {
        match (self.question_mark, self.ends_in_separator) {
            (None, _) => "?",
            (Some(_), true) => "",
            (Some(_), false) => "&",
        }
    }
}

/// Is it a URL the driver would read as one (the scheme of the driver: `postgres://` and `postgresql://`, case-sensitive)?
pub(crate) fn is_url(connection: &str) -> bool {
    scheme_length(connection).is_some()
}

fn scheme_length(connection: &str) -> Option<usize> {
    ["postgres://", "postgresql://"]
        .iter()
        .find(|prefix| connection.starts_with(**prefix))
        .map(|prefix| prefix.len())
}

/// The structure of `connection`, read like the driver reads it. See the module doc.
pub(crate) fn parse(connection: &str) -> Result<ParsedUrl, UrlError> {
    let base = scheme_length(connection).ok_or(UrlError::Scheme)?;
    let rest = &connection[base..];
    let mut at = 0;

    // the userinfo: up to the first `@` of EVERYTHING that follows the scheme (the driver does not stop at `/` or `?`: a `@` in the path
    // or in the query makes what precedes it the userinfo), so a raw `?`, `&`, `=` or `#` in a password is part of it
    if let Some(found) = rest.find('@') {
        at = found + 1;
    }

    // the host list: up to the first `/` or `?`
    let host_end = rest[at..].find(['/', '?']).map_or(rest.len(), |p| at + p);
    let hosts = &rest[at..host_end];
    if !hosts.is_empty() {
        for chunk in hosts.split(',') {
            if chunk.starts_with('[') {
                let Some(close) = chunk.find(']') else {
                    return Err(UrlError::Host);
                };
                let remaining = &chunk[close + 1..];
                if !remaining.is_empty() && !remaining.starts_with(':') {
                    return Err(UrlError::Host);
                }
            }
        }
    }
    at = host_end;

    // the path: `/` and everything up to the first `?`
    if rest[at..].starts_with('/') {
        at = rest[at + 1..].find('?').map_or(rest.len(), |p| at + 1 + p);
    }

    // the query
    if !rest[at..].starts_with('?') {
        return Ok(ParsedUrl {
            question_mark: None,
            pairs: Vec::new(),
            ends_in_separator: false,
        });
    }
    let question_mark = base + at;
    let mut remaining = &rest[at + 1..];
    let mut pairs = Vec::new();
    let mut ends_in_separator = remaining.is_empty();
    while !remaining.is_empty() {
        let Some(equals) = remaining.find('=') else {
            return Err(UrlError::UnterminatedParameter);
        };
        let key = decode(&remaining[..equals])?;
        remaining = &remaining[equals + 1..];
        let value = match remaining.find('&') {
            Some(amp) => {
                let value = &remaining[..amp];
                remaining = &remaining[amp + 1..];
                ends_in_separator = remaining.is_empty();
                value
            }
            None => {
                let value = remaining;
                remaining = "";
                ends_in_separator = false;
                value
            }
        };
        pairs.push((
            key,
            String::from_utf8_lossy(&percent_decode(value)).into_owned(),
        ));
    }
    Ok(ParsedUrl {
        question_mark: Some(question_mark),
        pairs,
        ends_in_separator,
    })
}

/// `%XX` decoding of a key as the driver does it (`percent_decode`, then UTF-8).
fn decode(text: &str) -> Result<String, UrlError> {
    String::from_utf8(percent_decode(text)).map_err(|_| UrlError::Encoding)
}

/// `percent_decode`: a `%` that does not start two hex digits stays as it is.
fn percent_decode(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(high), Some(low)) = (hex(bytes[i + 1]), hex(bytes[i + 2]))
        {
            out.push(high * 16 + low);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

fn hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(url: &str) -> Vec<String> {
        parse(url).unwrap().keys().map(String::from).collect()
    }

    #[test]
    fn the_scheme_is_the_drivers() {
        assert_eq!(parse("mysql://u@h/db"), Err(UrlError::Scheme));
        assert_eq!(parse("POSTGRES://u@h/db"), Err(UrlError::Scheme));
        assert_eq!(parse("host=h dbname=d"), Err(UrlError::Scheme));
        assert!(is_url("postgres://") && is_url("postgresql://u@h"));
        assert!(!is_url("postgres:/u@h"));
    }

    #[test]
    fn a_question_mark_in_the_userinfo_is_a_character_of_the_password() {
        // the userinfo ends at the first `@` of the rest of the string: nothing before it is a query
        assert_eq!(keys("postgres://u:pa?ss@h/db"), Vec::<String>::new());
        assert_eq!(parse("postgres://u:pa?ss@h/db").unwrap().separator(), "?");
        // the key of a query behind such a password is the string's, not the password's
        assert_eq!(
            keys("postgres://u:p?options=x@h/db?keepalives_idle=5"),
            vec!["keepalives_idle"]
        );
        assert_eq!(keys("postgres://u:p?options=x@h"), Vec::<String>::new());
        // `&`, `=` and `#` in a password are characters of it
        assert_eq!(keys("postgres://u:a&b=c#d@h/db"), Vec::<String>::new());
    }

    #[test]
    fn a_value_that_ends_in_a_question_mark_is_not_an_empty_query() {
        let url = parse("postgres://h/db?user=u&password=pa?").unwrap();
        assert_eq!(url.keys().collect::<Vec<_>>(), ["user", "password"]);
        assert_eq!(url.pairs()[1], ("password".to_string(), "pa?".to_string()));
        assert_eq!(url.separator(), "&");
        // the empty query and the trailing `&` take the next parameter at once
        for bare in ["postgres://h/db?", "postgres://h/db?x=1&", "postgres://h?"] {
            assert_eq!(parse(bare).unwrap().separator(), "", "{bare}");
        }
        assert_eq!(parse("postgres://h/db").unwrap().separator(), "?");
        assert_eq!(parse("postgres://h/db?x=1").unwrap().separator(), "&");
    }

    #[test]
    fn there_is_no_fragment() {
        // the driver reads `#` as a character of the value, so the key after it is a key
        assert_eq!(
            keys("postgres://u@h/db?application_name=a#b&keepalives_idle=5"),
            vec!["application_name", "keepalives_idle"]
        );
        assert_eq!(keys("postgres://u@h/db#frag"), Vec::<String>::new());
        assert_eq!(
            parse("postgres://u@h/db#frag").unwrap().separator(),
            "?",
            "the fragment text is part of the database name; a query follows it"
        );
    }

    #[test]
    fn a_key_is_decoded_like_the_driver_decodes_it() {
        assert_eq!(keys("postgres://h/db?%6Fptions=x"), vec!["options"]);
        assert_eq!(
            keys("postgres://h/db?keepalives%5Fidle=5"),
            vec!["keepalives_idle"]
        );
        assert_eq!(keys("postgres://h/db?a%2=1"), vec!["a%2"]);
        assert_eq!(keys("postgres://h/db?a%=1"), vec!["a%"]);
        assert_eq!(parse("postgres://h/db?%ff=1"), Err(UrlError::Encoding));
    }

    #[test]
    fn hosts_ports_ipv6_and_unix_sockets_do_not_start_a_query() {
        assert_eq!(keys("postgres://u@[::1]:5432/db?x=1"), vec!["x"]);
        assert_eq!(keys("postgres://u@h1:1,h2:2/db?x=1"), vec!["x"]);
        assert_eq!(
            keys("postgres://u@/db?host=%2Fvar%2Frun&x=1"),
            vec!["host", "x"]
        );
        assert_eq!(keys("postgres:///db?host=%2Ftmp"), vec!["host"]);
        assert_eq!(parse("postgres://[::1/db"), Err(UrlError::Host));
        assert_eq!(parse("postgres://[::1]x/db"), Err(UrlError::Host));
    }

    #[test]
    fn a_parameter_without_an_equals_sign_is_refused_like_the_driver_does() {
        assert_eq!(
            parse("postgres://h/db?novalue"),
            Err(UrlError::UnterminatedParameter)
        );
        assert_eq!(
            parse("postgres://h/db?a=1&b"),
            Err(UrlError::UnterminatedParameter)
        );
        assert_eq!(keys("postgres://h/db?a="), vec!["a"]);
        assert_eq!(keys("postgres://h/db?a=&b=2"), vec!["a", "b"]);
    }

    #[test]
    fn an_at_sign_after_the_path_makes_what_precedes_it_the_userinfo() {
        // the driver finds the first `@` of the whole rest: `h/db?password=a` is the userinfo and `b` the host
        assert_eq!(keys("postgres://h/db?password=a@b"), Vec::<String>::new());
        assert_eq!(keys("postgres://h/db?password=a@b?x=1"), vec!["x"]);
    }
}
