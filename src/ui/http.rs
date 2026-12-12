//! Minimal HTTP/1.1 request parsing for the console (ADR 0005 fuzz target). Total and capped: malformed input is an
//! error, never a panic. Only what the console needs: one request per connection, `Content-Length` bodies (no chunked
//! encoding), header block ≤ 16 KiB, body ≤ 64 KiB.

use std::io::Read;

pub const MAX_HEAD: usize = 16 * 1024;
pub const MAX_BODY: usize = 64 * 1024;
const MAX_HEADERS: usize = 64;

#[derive(Debug, PartialEq, Eq)]
pub struct Request {
    pub method: String,
    pub path: String,
    /// Lower-cased names; values trimmed.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Request {
    /// A header that appears exactly once (a duplicate `Host` or `Origin` is refused, not guessed).
    pub fn header(&self, name: &str) -> Option<&str> {
        let mut it = self.headers.iter().filter(|(k, _)| k == name);
        match (it.next(), it.next()) {
            (Some((_, v)), None) => Some(v.as_str()),
            _ => None,
        }
    }
    pub fn has_duplicate(&self, name: &str) -> bool {
        self.headers.iter().filter(|(k, _)| k == name).count() > 1
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum HttpError {
    Io,
    TooLarge,
    Malformed,
}

/// Read and parse one request.
pub fn read_request(r: &mut impl Read) -> Result<Request, HttpError> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let head_end = loop {
        if let Some(i) = find(&buf, b"\r\n\r\n") {
            break i;
        }
        if buf.len() > MAX_HEAD {
            return Err(HttpError::TooLarge);
        }
        let n = r.read(&mut chunk).map_err(|_| HttpError::Io)?;
        if n == 0 {
            return Err(HttpError::Malformed);
        }
        buf.extend_from_slice(chunk.get(..n).ok_or(HttpError::Malformed)?);
    };
    if head_end > MAX_HEAD {
        return Err(HttpError::TooLarge);
    }
    let head = std::str::from_utf8(buf.get(..head_end).ok_or(HttpError::Malformed)?)
        .map_err(|_| HttpError::Malformed)?;
    let mut req = parse_head(head)?;
    let len = match req.header("content-length") {
        Some(v) => v.parse::<usize>().map_err(|_| HttpError::Malformed)?,
        None if req.has_duplicate("content-length") => return Err(HttpError::Malformed),
        None => 0,
    };
    if req.headers.iter().any(|(k, _)| k == "transfer-encoding") {
        return Err(HttpError::Malformed); // no chunked bodies: one length, no smuggling ambiguity
    }
    if len > MAX_BODY {
        return Err(HttpError::TooLarge);
    }
    let start = head_end.checked_add(4).ok_or(HttpError::Malformed)?;
    let mut body = buf.get(start..).ok_or(HttpError::Malformed)?.to_vec();
    if body.len() > len {
        return Err(HttpError::Malformed); // a second request pipelined after this one
    }
    while body.len() < len {
        let want = len.saturating_sub(body.len()).min(chunk.len());
        let n = r
            .read(chunk.get_mut(..want).ok_or(HttpError::Malformed)?)
            .map_err(|_| HttpError::Io)?;
        if n == 0 {
            return Err(HttpError::Malformed);
        }
        body.extend_from_slice(chunk.get(..n).ok_or(HttpError::Malformed)?);
    }
    req.body = body;
    Ok(req)
}

fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    h.windows(n.len()).position(|w| w == n)
}

fn parse_head(head: &str) -> Result<Request, HttpError> {
    let mut lines = head.split("\r\n");
    let first = lines.next().ok_or(HttpError::Malformed)?;
    let mut parts = first.split(' ');
    let (Some(method), Some(path), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(HttpError::Malformed);
    };
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(HttpError::Malformed);
    }
    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(HttpError::Malformed);
    }
    // origin-form only, printable ASCII; no absolute URLs (no proxying)
    if !path.starts_with('/')
        || path.len() > 2048
        || !path.bytes().all(|b| (0x21..0x7f).contains(&b))
    {
        return Err(HttpError::Malformed);
    }
    let mut headers = Vec::new();
    for line in lines {
        if headers.len() >= MAX_HEADERS {
            return Err(HttpError::TooLarge);
        }
        let (k, v) = line.split_once(':').ok_or(HttpError::Malformed)?;
        if k.is_empty() || !k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Err(HttpError::Malformed); // also refuses obsolete folded lines (leading space)
        }
        if v.bytes().any(|b| b < 0x20 && b != b'\t') {
            return Err(HttpError::Malformed);
        }
        headers.push((k.to_ascii_lowercase(), v.trim().to_owned()));
    }
    Ok(Request {
        method: method.to_owned(),
        path: path.to_owned(),
        headers,
        body: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing, reason = "test code")]
    use super::*;

    fn parse(s: &[u8]) -> Result<Request, HttpError> {
        read_request(&mut &s[..])
    }

    #[test]
    fn parses_a_post_with_body() {
        let r = parse(
            b"POST /api/state HTTP/1.1\r\nHost: localhost:1234\r\nContent-Length: 2\r\n\r\n{}",
        )
        .unwrap();
        assert_eq!(
            (r.method.as_str(), r.path.as_str(), r.body.as_slice()),
            ("POST", "/api/state", &b"{}"[..])
        );
        assert_eq!(r.header("host"), Some("localhost:1234"));
    }

    #[test]
    fn refuses_smuggling_and_oddities() {
        let bad: [&[u8]; 9] = [
            b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", // parsed, but header() refuses the duplicate below
            b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            b"POST / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab",
            b"POST / HTTP/1.1\r\nContent-Length: 2\r\n\r\n{}GET / HTTP/1.1\r\n\r\n",
            b"GET http://evil/ HTTP/1.1\r\n\r\n",
            b"GET / HTTP/2\r\n\r\n",
            b"get / HTTP/1.1\r\n\r\n",
            b"GET / HTTP/1.1\r\n folded\r\n\r\n",
            b"GET / HTTP/1.1\r\nX: a\x01b\r\n\r\n",
        ];
        let first = parse(bad[0]).unwrap();
        assert_eq!(first.header("host"), None);
        for b in &bad[1..] {
            assert!(parse(b).is_err(), "{}", String::from_utf8_lossy(b));
        }
    }

    #[test]
    fn caps_are_enforced() {
        let mut big = b"GET / HTTP/1.1\r\nX: ".to_vec();
        big.extend(std::iter::repeat_n(b'a', MAX_HEAD + 10));
        big.extend_from_slice(b"\r\n\r\n");
        assert_eq!(parse(&big), Err(HttpError::TooLarge));
        let body = format!(
            "POST / HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
            MAX_BODY + 1
        );
        assert_eq!(parse(body.as_bytes()), Err(HttpError::TooLarge));
        assert_eq!(
            parse(b"POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\nab"),
            Err(HttpError::Malformed)
        );
    }

    /// Property: random and truncated inputs never panic.
    #[test]
    fn random_inputs_never_panic() {
        let seed = b"POST /api/action/begin HTTP/1.1\r\nHost: localhost:9\r\nOrigin: http://localhost:9\r\nContent-Length: 3\r\n\r\n{a}";
        for i in 0..seed.len() {
            let _ = parse(&seed[..i]);
            let mut m = seed.to_vec();
            m[i] ^= 0x5a;
            let _ = parse(&m);
        }
        for _ in 0..500 {
            let r: [u8; 32] = crate::crypto::random().unwrap();
            let _ = parse(&r);
        }
    }
}
