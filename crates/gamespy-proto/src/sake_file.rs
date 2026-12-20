//! SAKE file download routing and binary response framing.
pub const DOWNLOAD_PATH: &str = "/SakeFileServer/download.aspx";
fn request_target(raw: &[u8]) -> Option<&str> {
    let line = raw.split(|&byte| byte == b'\n').next()?;
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let line = std::str::from_utf8(line).ok()?;
    let mut fields = line.split(' ');
    if fields.next()? != "GET" {
        return None;
    }
    let target = fields.next()?;
    let version = fields.next()?;
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") || fields.next().is_some() {
        return None;
    }
    Some(target)
}

pub fn is_endpoint(raw: &[u8]) -> bool {
    request_target(raw).is_some_and(|target| target.split('?').next() == Some(DOWNLOAD_PATH))
}

pub fn query(target: &str) -> Option<(u32, u32, u32)> {
    let (path, query) = target.split_once('?')?;
    if path != DOWNLOAD_PATH {
        return None;
    }
    let mut file = None;
    let mut game = None;
    let mut profile = None;
    for pair in query.split('&') {
        let (name, value) = pair.split_once('=')?;
        if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        let id = value.parse::<u32>().ok()?;
        if id == 0 || id > i32::MAX as u32 {
            return None;
        }
        let slot = match name {
            "fileid" => &mut file,
            "gameid" => &mut game,
            "pid" => &mut profile,
            _ => return None,
        };
        if slot.replace(id).is_some() {
            return None;
        }
    }
    Some((file?, game?, profile?))
}

/// Binary response body; no conversion through the UTF-8 SOAP helper.
pub fn response(status: u16, reason: &str, bytes: &[u8], filename: Option<&str>) -> Vec<u8> {
    let filename = filename
        .filter(|name| {
            name.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        })
        .map(|name| format!("Content-Disposition: attachment; filename=\"{name}\"\r\n"))
        .unwrap_or_default();
    let mut reply = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n{filename}Connection: close\r\n\r\n",
        bytes.len()
    )
    .into_bytes();
    reply.extend_from_slice(bytes);
    reply
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_detection_requires_get_and_http_version() {
        assert!(is_endpoint(
            b"GET /SakeFileServer/download.aspx?fileid=1&gameid=2&pid=3 HTTP/1.1\r\nHost: x\r\n\r\n"
        ));
        assert!(is_endpoint(
            b"GET /SakeFileServer/download.aspx HTTP/1.0\n\n"
        ));
        assert!(!is_endpoint(
            b"POST /SakeFileServer/download.aspx HTTP/1.1\r\n\r\n"
        ));
        assert!(!is_endpoint(b"GET /SakeFileServer/download.aspx\r\n\r\n"));
        assert!(!is_endpoint(
            b"GET /SakeFileServer/download.aspx HTTP/2\r\n\r\n"
        ));
    }

    #[test]
    fn query_parses_strict_positive_ids_and_rejects_duplicates_or_extra() {
        assert_eq!(
            query("/SakeFileServer/download.aspx?fileid=1&gameid=2569&pid=42"),
            Some((1, 2569, 42))
        );
        for bad in [
            "/other?fileid=1&gameid=2&pid=3",
            "/SakeFileServer/download.aspx?fileid=0&gameid=2&pid=3",
            "/SakeFileServer/download.aspx?fileid=1&gameid=2&pid=3&fileid=1",
            "/SakeFileServer/download.aspx?fileid=1&gameid=2&pid=3&extra=4",
            "/SakeFileServer/download.aspx?fileid=+1&gameid=2&pid=3",
            "/SakeFileServer/download.aspx?fileid=2147483648&gameid=2&pid=3",
        ] {
            assert_eq!(query(bad), None, "{bad}");
        }
    }

    #[test]
    fn binary_response_preserves_bytes_and_sanitizes_filename() {
        let ok = response(200, "OK", &[0x00, 0xff], Some("news_1.bin"));
        assert!(ok.ends_with(&[0x00, 0xff]));
        assert!(
            String::from_utf8_lossy(&ok)
                .contains("Content-Disposition: attachment; filename=\"news_1.bin\"\r\n")
        );
        let injected = response(200, "OK", b"x", Some("bad\"\r\nX-Injected: 1"));
        assert!(!String::from_utf8_lossy(&injected).contains("Content-Disposition"));
    }
}
