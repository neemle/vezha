//! A small reader of what the recording server stored: the header block (unfolded, RFC 2047 words decoded) and the body decoded
//! by its `Content-Transfer-Encoding`. Enough for the tests; not a general MIME parser.

pub struct Parsed {
    /// The raw header lines (name, value) in order, unfolded (a folded line is joined, the CRLF and one space dropped).
    pub headers: Vec<(String, String)>,
    /// The decoded body bytes.
    pub body: Vec<u8>,
    /// The raw header block (everything before the first empty line).
    pub head_raw: String,
}

impl Parsed {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn count(&self, name: &str) -> usize {
        self.headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .count()
    }

    pub fn names(&self) -> Vec<String> {
        self.headers
            .iter()
            .map(|(n, _)| n.to_ascii_lowercase())
            .collect()
    }

    pub fn subject(&self) -> String {
        decode_words(self.header("Subject").unwrap_or(""))
    }

    pub fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

pub fn parse(data: &[u8]) -> Parsed {
    let text = String::from_utf8_lossy(data).into_owned();
    let (head, body) = match text.find("\r\n\r\n") {
        Some(at) => (text[..at].to_string(), text[at + 4..].to_string()),
        None => (text.clone(), String::new()),
    };
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in head.split("\r\n") {
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some((_, value)) = headers.last_mut() {
                value.push_str(line);
            }
        } else if let Some((name, value)) = line.split_once(':') {
            headers.push((name.to_string(), value.trim_start().to_string()));
        }
    }
    let cte = headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("Content-Transfer-Encoding"))
        .map(|(_, v)| v.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let body = match cte.as_str() {
        "base64" => b64(&body),
        "quoted-printable" => qp(&body),
        _ => body.into_bytes(),
    };
    Parsed {
        headers,
        body,
        head_raw: head,
    }
}

fn b64(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut acc = 0u32;
    let mut bits = 0;
    for c in text.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => continue,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    out
}

fn qp(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'=' {
            if bytes.get(i + 1) == Some(&b'\r') && bytes.get(i + 2) == Some(&b'\n') {
                i += 3;
                continue;
            }
            if let (Some(h), Some(l)) = (bytes.get(i + 1), bytes.get(i + 2)) {
                if let Ok(v) = u8::from_str_radix(&format!("{}{}", *h as char, *l as char), 16) {
                    out.push(v);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

/// Decodes the RFC 2047 encoded words (`=?utf-8?b?..?=` and `=?utf-8?q?..?=`) of a header value; whitespace between two adjacent
/// encoded words is dropped.
pub fn decode_words(value: &str) -> String {
    let mut out: Vec<u8> = Vec::new();
    let mut last_was_word = false;
    let mut first = true;
    for token in value.split(' ') {
        if token.is_empty() {
            continue;
        }
        let decoded = token
            .strip_prefix("=?")
            .and_then(|t| t.strip_suffix("?="))
            .and_then(|t| {
                let mut parts = t.splitn(3, '?');
                let _charset = parts.next()?;
                let enc = parts.next()?;
                let payload = parts.next()?;
                match enc.to_ascii_lowercase().as_str() {
                    "b" => Some(b64(payload)),
                    "q" => Some(qp(&payload.replace('_', " "))),
                    _ => None,
                }
            });
        match decoded {
            Some(bytes) => {
                if !first && !last_was_word {
                    out.push(b' ');
                }
                out.extend_from_slice(&bytes);
                last_was_word = true;
            }
            None => {
                if !first {
                    out.push(b' ');
                }
                out.extend_from_slice(token.as_bytes());
                last_was_word = false;
            }
        }
        first = false;
    }
    String::from_utf8_lossy(&out).into_owned()
}
