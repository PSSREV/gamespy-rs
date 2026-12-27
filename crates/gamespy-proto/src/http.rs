//! HTTP/1.1 request parsing and response building for the SOAP services.
//!
//! Deliberately stricter than a general HTTP implementation. The only client is
//! a fixed SDK whose request shapes are known, so anything it never sends is
//! refused instead of interpreted: a `Transfer-Encoding` of any kind, a
//! repeated `Content-Length`, a declared length that is not plain digits, a
//! header name that is not a token, a bare LF inside a CRLF-framed block, and a
//! request line that is not exactly three valid fields.
//!
//! Every one of those is a shape this reader and another HTTP implementation
//! could resolve differently, and a body boundary two readers disagree about is
//! how one request becomes two. Refusing costs no function here and removes the
//! disagreement, which is why these endpoints also expect to be reached
//! directly; see the runtime's `http` module on intermediaries.

/// Largest request this reader will accept, headers and body together.
pub const MAX_REQUEST_BYTES: usize = 256 * 1024;
/// Largest body this reader will accept.
pub const MAX_BODY_BYTES: usize = 192 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpError {
    TooLarge,
    MalformedRequestLine,
    MalformedHeader,
    BadContentLength,
    NotUtf8,
    /// A `Transfer-Encoding` header was present. Chunked bodies are refused
    /// rather than decoded; see [`content_length`].
    UnsupportedTransferEncoding,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub method: String,
    pub target: String,
    pub host: Option<String>,
    pub soap_action: Option<String>,
    pub keep_alive: bool,
    pub body: String,
}

/// HTTP envelope with a binary body. Competition SubmitReport uses DIME,
/// which must not pass through the SOAP services' UTF-8 body conversion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawRequest<'a> {
    pub method: &'a str,
    pub target: &'a str,
    pub host: Option<&'a str>,
    pub soap_action: Option<&'a str>,
    pub keep_alive: bool,
    pub content_type: Option<&'a str>,
    pub body: &'a [u8],
}

pub fn parse_raw_request(data: &[u8]) -> Result<RawRequest<'_>, HttpError> {
    parse_raw_request_with_limit(data, MAX_REQUEST_BYTES, MAX_BODY_BYTES)
}

/// Parse a raw HTTP request with explicit total and body size limits.
pub fn parse_raw_request_with_limit(
    data: &[u8],
    max_request_bytes: usize,
    max_body_bytes: usize,
) -> Result<RawRequest<'_>, HttpError> {
    if data.len() > max_request_bytes {
        return Err(HttpError::TooLarge);
    }
    let end = header_end(data).ok_or(HttpError::MalformedRequestLine)?;
    let headers = std::str::from_utf8(&data[..end]).map_err(|_| HttpError::NotUtf8)?;
    let (stripped, sep) = strip_header_terminator(headers)?;
    let length = content_length_from_stripped(stripped, sep, max_body_bytes)?.unwrap_or(0);
    if data.len() - end != length {
        return Err(HttpError::BadContentLength);
    }
    let head = parse_head_from_stripped(stripped, sep)?;
    Ok(RawRequest {
        method: head.method,
        target: head.target,
        host: head.host,
        soap_action: head.soap_action,
        keep_alive: head.keep_alive,
        content_type: head.content_type,
        body: &data[end..],
    })
}

/// Offset one past the end of the header block, if the buffer holds a complete
/// one. Both CRLF and bare-LF separators are accepted.
///
/// Whichever terminator appears **first** ends the block. Searching the whole
/// buffer for `\r\n\r\n` before looking for `\n\n` moved the boundary past an
/// earlier bare-LF one whenever a body happened to contain the CRLF form, which
/// put the header/body split in a different place than any other reader of the
/// same bytes would choose.
pub fn header_end(data: &[u8]) -> Option<usize> {
    let mut index = 0;
    loop {
        // Only an LF can end either form, so anchor the scan on it. An `index`
        // at the end of the buffer slices to empty and reports no terminator.
        let at = index + data[index..].iter().position(|byte| *byte == b'\n')?;
        match data.get(at + 1) {
            Some(b'\n') => return Some(at + 2),
            Some(b'\r') if at > 0 && data[at - 1] == b'\r' && data.get(at + 2) == Some(&b'\n') => {
                return Some(at + 3);
            }
            _ => index = at + 1,
        }
    }
}

/// An RFC 9110 token, which is the only shape a header name or method may take.
fn is_token(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
}

fn strip_header_terminator(headers: &str) -> Result<(&str, &str), HttpError> {
    if let Some(stripped) = headers.strip_suffix("\r\n\r\n") {
        if stripped
            .split("\r\n")
            .any(|line| line.bytes().any(|byte| matches!(byte, b'\r' | b'\n')))
        {
            return Err(HttpError::MalformedHeader);
        }
        Ok((stripped, "\r\n"))
    } else if let Some(stripped) = headers.strip_suffix("\n\n") {
        if stripped.as_bytes().contains(&b'\r') {
            return Err(HttpError::MalformedHeader);
        }
        Ok((stripped, "\n"))
    } else {
        Err(HttpError::MalformedHeader)
    }
}

/// Extract the request target from the first line of a raw HTTP/1.0 or HTTP/1.1
/// request when its method matches `expected_method` (accepting CRLF or bare LF).
pub(crate) fn request_line_target<'a>(raw: &'a [u8], expected_method: &str) -> Option<&'a str> {
    let line = raw.split(|&byte| byte == b'\n').next()?;
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let line = std::str::from_utf8(line).ok()?;
    let mut fields = line.split(' ');
    match (fields.next(), fields.next(), fields.next(), fields.next()) {
        (Some(method), Some(target), Some("HTTP/1.0" | "HTTP/1.1"), None)
            if method == expected_method =>
        {
            Some(target)
        }
        _ => None,
    }
}

/// Header lines of a complete block, as name and trimmed value.
///
/// The request line is skipped and the terminating empty line is stripped by
/// `strip_header_terminator`, so any interior empty line, non-token header
/// name, or control byte inside a value fails cleanly with `MalformedHeader`.
fn header_lines<'a>(
    stripped: &'a str,
    sep: &'a str,
) -> impl Iterator<Item = Result<(&'a str, &'a str), HttpError>> {
    stripped.split(sep).skip(1).map(|line| {
        let (name, value) = line.split_once(':').ok_or(HttpError::MalformedHeader)?;
        if !is_token(name)
            || value
                .bytes()
                .any(|byte| (byte < 0x20 && byte != b'\t') || byte == 0x7f)
        {
            return Err(HttpError::MalformedHeader);
        }
        Ok((name, value.trim_matches([' ', '\t'])))
    })
}

/// Length of the body a complete header block declares, or `None` for none.
///
/// This is the one function the framing layer calls, so it is where every rule
/// about *where a request ends* belongs; a reader that frames messages inherits
/// all of them without having to remember any.
///
/// RFC 9112 takes a body's length from `Transfer-Encoding` first and
/// `Content-Length` only after, so answering "how long is the body" means
/// considering both. Any `Transfer-Encoding` is refused outright. The only
/// client is a fixed SDK that never sends one, so accepting it would buy
/// nothing and cost both a chunked decoder and the chance that this reader and
/// an intermediary disagree about where one request ends and the next begins.
///
/// A repeated `Content-Length` is refused rather than resolved to its first
/// value, for the same reason: two different declared lengths are precisely the
/// disagreement an intermediary could be made to settle the other way.
pub fn content_length(headers: &str) -> Result<Option<usize>, HttpError> {
    content_length_with_limit(headers, MAX_BODY_BYTES)
}

/// Apply the same strict framing rules with an explicit body bound, for private
/// transports whose envelopes are larger than the public GameSpy requests.
/// This does not change the limits used by the public request parsers.
pub fn content_length_with_limit(
    headers: &str,
    max_body_bytes: usize,
) -> Result<Option<usize>, HttpError> {
    let (stripped, sep) = strip_header_terminator(headers)?;
    content_length_from_stripped(stripped, sep, max_body_bytes)
}

fn content_length_from_stripped(
    stripped: &str,
    sep: &str,
    max_body_bytes: usize,
) -> Result<Option<usize>, HttpError> {
    let mut length = None;
    for pair in header_lines(stripped, sep) {
        let (name, value) = pair?;
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(HttpError::UnsupportedTransferEncoding);
        }
        if !name.eq_ignore_ascii_case("content-length") {
            continue;
        }
        // Digits only, checked before parsing: `usize::from_str` accepts a
        // leading `+`, which an intermediary need not read the same way.
        if length.is_some() {
            return Err(HttpError::BadContentLength);
        }
        let parsed: usize =
            crate::wire::parse_ascii_digits(value).ok_or(HttpError::BadContentLength)?;
        if parsed > max_body_bytes {
            return Err(HttpError::TooLarge);
        }
        length = Some(parsed);
    }
    Ok(length)
}

/// Everything both request types read out of a header block.
struct Head<'a> {
    method: &'a str,
    target: &'a str,
    host: Option<&'a str>,
    soap_action: Option<&'a str>,
    keep_alive: bool,
    content_type: Option<&'a str>,
}

/// Parse a complete header block. The body is the caller's business, because
/// the two public entry points disagree about what a body may contain: one
/// requires UTF-8, the other carries DIME bytes.
fn parse_head_from_stripped<'a>(stripped: &'a str, sep: &'a str) -> Result<Head<'a>, HttpError> {
    let first = stripped
        .split(sep)
        .next()
        .ok_or(HttpError::MalformedRequestLine)?;
    let (method, target, keep_alive) = parse_request_line(first)?;
    let mut head = Head {
        method,
        target,
        host: None,
        soap_action: None,
        keep_alive,
        content_type: None,
    };
    let set_once = |slot: &mut Option<&'a str>, value: &'a str| -> Result<(), HttpError> {
        if slot.replace(value).is_some() {
            Err(HttpError::MalformedHeader)
        } else {
            Ok(())
        }
    };
    let mut saw_close = false;
    let mut saw_keep_alive = false;
    for pair in header_lines(stripped, sep) {
        let (name, value) = pair?;
        if name.eq_ignore_ascii_case("host") {
            set_once(&mut head.host, value)?;
        } else if name.eq_ignore_ascii_case("soapaction") {
            set_once(&mut head.soap_action, value.trim_matches('"'))?;
        } else if name.eq_ignore_ascii_case("connection") {
            for raw_token in value.split(',') {
                let token = raw_token.trim_matches([' ', '\t']);
                if token.is_empty() {
                    continue;
                }
                if !is_token(token) {
                    return Err(HttpError::MalformedHeader);
                }
                if token.eq_ignore_ascii_case("close") {
                    saw_close = true;
                } else if token.eq_ignore_ascii_case("keep-alive") {
                    saw_keep_alive = true;
                }
            }
        } else if name.eq_ignore_ascii_case("content-type") {
            set_once(&mut head.content_type, value)?;
        }
    }
    if saw_close {
        head.keep_alive = false;
    } else if saw_keep_alive {
        head.keep_alive = true;
    }
    Ok(head)
}

/// Method, target, and the keep-alive default the version implies.
///
/// Exactly three space-separated fields, per RFC 9112. GameSpy's client sends
/// HTTP/1.1 with an explicit `Connection` header, so 1.1 keep-alive is the
/// right default when that header is absent. The version is read from the third
/// field rather than searched for anywhere in the line, so a target such as
/// `/x?v=HTTP/1.1` on an HTTP/1.0 request can no longer turn keep-alive on.
fn parse_request_line(line: &str) -> Result<(&str, &str, bool), HttpError> {
    let mut fields = line.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return Err(HttpError::MalformedRequestLine);
    };
    if !is_token(method)
        || !method.bytes().all(|byte| byte.is_ascii_uppercase())
        || target.is_empty()
        || target.bytes().any(|byte| byte <= b' ' || byte == 0x7f)
    {
        return Err(HttpError::MalformedRequestLine);
    }
    let keep_alive = match version {
        "HTTP/1.1" => true,
        "HTTP/1.0" => false,
        _ => return Err(HttpError::MalformedRequestLine),
    };
    Ok((method, target, keep_alive))
}

/// Parse a complete request: header block plus exactly `Content-Length` bytes.
pub fn parse_request(data: &[u8]) -> Result<Request, HttpError> {
    let raw = parse_raw_request(data)?;
    let body = std::str::from_utf8(raw.body).map_err(|_| HttpError::NotUtf8)?;
    Ok(Request {
        method: raw.method.to_owned(),
        target: raw.target.to_owned(),
        host: raw.host.map(str::to_owned),
        soap_action: raw.soap_action.map(str::to_owned),
        keep_alive: raw.keep_alive,
        body: body.to_owned(),
    })
}

/// Build a response. `Content-Length` is always set, because the client's
/// reader uses it rather than chunked transfer.
pub fn response(
    status: u16,
    reason: &str,
    content_type: &str,
    body: &str,
    keep_alive: bool,
) -> Vec<u8> {
    let connection = if keep_alive { "Keep-Alive" } else { "close" };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Connection: {connection}\r\n\r\n",
        body.len()
    );
    let mut out = head.into_bytes();
    out.extend_from_slice(body.as_bytes());
    out
}

/// SOAP 1.1 success response.
pub fn soap_response(body: &str, keep_alive: bool) -> Vec<u8> {
    response(200, "OK", "text/xml; charset=utf-8", body, keep_alive)
}

pub fn escape_xml(value: &str) -> String {
    escape_xml_cow(value).into_owned()
}

pub(crate) fn escape_xml_cow(value: &str) -> std::borrow::Cow<'_, str> {
    if !value
        .bytes()
        .any(|b| matches!(b, b'&' | b'<' | b'>' | b'"' | b'\''))
    {
        return std::borrow::Cow::Borrowed(value);
    }
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&apos;"),
            other => escaped.push(other),
        }
    }
    std::borrow::Cow::Owned(escaped)
}

/// Scan from the `<` at `start` to the byte offset immediately after the
/// closing delimiter of a comment, CDATA section, PI, declaration, or tag.
/// Returns `None` on unterminated constructs.
fn scan_markup(xml: &str, start: usize) -> Option<usize> {
    let rest = &xml[start..];
    for (open, close_delim) in [("<!--", "-->"), ("<![CDATA[", "]]>"), ("<?", "?>")] {
        if let Some(after_open) = rest.strip_prefix(open) {
            let close = after_open.find(close_delim)?;
            return Some(start + open.len() + close + close_delim.len());
        }
    }
    let mut quote: Option<u8> = None;
    for (offset, byte) in rest.as_bytes().iter().enumerate().skip(1) {
        match quote {
            Some(q) if *byte == q => quote = None,
            Some(_) => {}
            None if *byte == b'"' || *byte == b'\'' => quote = Some(*byte),
            None if *byte == b'>' => return Some(start + offset + 1),
            None => {}
        }
    }
    None
}

fn tag_local_name(tag: &str) -> &str {
    let trimmed = tag.trim_end_matches('/').trim();
    let name_end = trimmed
        .find(|character: char| character.is_whitespace())
        .unwrap_or(trimmed.len());
    local_name(&trimmed[..name_end])
}

enum XmlTag<'a> {
    Open(&'a str),
    SelfClosing(&'a str),
    Close(&'a str),
}

fn next_tag<'a>(xml: &'a str, cursor: &mut usize) -> Option<(usize, XmlTag<'a>)> {
    loop {
        let start = *cursor + xml[*cursor..].find('<')?;
        let after = scan_markup(xml, start)?;
        let raw = &xml[start..after];
        *cursor = after;
        if matches!(raw.as_bytes().get(1), Some(b'!' | b'?')) {
            continue;
        }
        let tag = if let Some(close_name) = raw.strip_prefix("</").and_then(|s| s.strip_suffix('>'))
        {
            XmlTag::Close(local_name(close_name.trim()))
        } else {
            let inner = &xml[start + 1..after - 1];
            let name = tag_local_name(inner);
            if inner.ends_with('/') {
                XmlTag::SelfClosing(name)
            } else {
                XmlTag::Open(name)
            }
        };
        return Some((start, tag));
    }
}

/// Elements with this local name, in document order, as inner text.
///
/// Prefixes are ignored, so `ns1:gameid` matches `gameid`, and a self-closing
/// element yields an empty string. Comments, CDATA, processing instructions,
/// and `>` inside quoted attribute values are skipped properly. Iteration stops
/// at the first unterminated construct or unclosed match.
fn elements<'a>(xml: &'a str, local: &str) -> impl Iterator<Item = &'a str> {
    let mut cursor = 0;
    std::iter::from_fn(move || {
        while let Some((_, tag)) = next_tag(xml, &mut cursor) {
            match tag {
                XmlTag::SelfClosing(name) if name == local => return Some(""),
                XmlTag::Open(name) if name == local => {
                    let (close, after_close) = find_close(xml, cursor, local)?;
                    let inner = &xml[cursor..close];
                    cursor = after_close;
                    return Some(inner);
                }
                _ => {}
            }
        }
        None
    })
}

/// Find the first element with this local name and return its inner text.
/// Prefixes are ignored, so `ns1:gameid` matches `gameid`. This covers the
/// flat, non-repeating field shapes the GameSpy services use and nothing more.
pub fn find_element<'a>(xml: &'a str, local: &str) -> Option<&'a str> {
    elements(xml, local).next()
}

/// Every element with this local name, in document order, as inner text.
///
/// `find_element` answers the flat, non-repeating shapes; a SAKE request
/// repeats `<int>` inside `ownerids` and `<string>` inside `fields`, and the
/// *order* of those is a contract, so they need all of them rather than the
/// first.
pub fn find_all_elements<'a>(xml: &'a str, local: &str) -> Vec<&'a str> {
    elements(xml, local).collect()
}

fn find_close(xml: &str, from: usize, local: &str) -> Option<(usize, usize)> {
    let mut cursor = from;
    let mut depth = 1usize;
    while let Some((start, tag)) = next_tag(xml, &mut cursor) {
        match tag {
            XmlTag::Close(name) if name == local => {
                depth -= 1;
                if depth == 0 {
                    return Some((start, cursor));
                }
            }
            XmlTag::Open(name) if name == local => depth += 1,
            _ => {}
        }
    }
    None
}

fn local_name(name: &str) -> &str {
    name.rsplit(':').next().unwrap_or(name)
}

#[cfg(test)]
mod tests;
