//! SAKE file upload/download routing and binary response framing.

use serde::{Deserialize, Deserializer, Serialize};

pub const DOWNLOAD_PATH: &str = "/SakeFileServer/download.aspx";
pub const UPLOAD_PATH: &str = "/SakeFileServer/upload.aspx";

pub fn is_endpoint(raw: &[u8]) -> bool {
    crate::http::request_line_target(raw, "GET")
        .is_some_and(|target| target.split_once('?').map_or(target, |(p, _)| p) == DOWNLOAD_PATH)
}

pub fn is_upload_endpoint(raw: &[u8]) -> bool {
    crate::http::request_line_target(raw, "POST")
        .is_some_and(|target| target.split_once('?').map_or(target, |(p, _)| p) == UPLOAD_PATH)
}

fn deserialize_positive_sdk_id<'de, D>(deserializer: D) -> Result<u32, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = std::borrow::Cow::<'de, str>::deserialize(deserializer)?;
    crate::wire::parse_ascii_digits::<i32>(&raw)
        .filter(|&id| id > 0)
        .map(|id| id as u32)
        .ok_or_else(|| serde::de::Error::custom("expected positive 32-bit SDK integer"))
}

/// Typed query parameters for `GET /SakeFileServer/download.aspx`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DownloadQuery {
    #[serde(rename = "fileid", deserialize_with = "deserialize_positive_sdk_id")]
    pub file_id: u32,
    #[serde(rename = "gameid", deserialize_with = "deserialize_positive_sdk_id")]
    pub game_id: u32,
    #[serde(rename = "pid", deserialize_with = "deserialize_positive_sdk_id")]
    pub profile_id: u32,
}

/// Typed query parameters for `POST /SakeFileServer/upload.aspx`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UploadQuery {
    #[serde(rename = "gameid", deserialize_with = "deserialize_positive_sdk_id")]
    pub game_id: u32,
    #[serde(rename = "pid", deserialize_with = "deserialize_positive_sdk_id")]
    pub profile_id: u32,
}

fn parse_query_for<T: serde::de::DeserializeOwned>(target: &str, expected_path: &str) -> Option<T> {
    let (path, query) = target.split_once('?')?;
    if path != expected_path
        || query.is_empty()
        || query.contains('%')
        || query.split('&').any(|pair| !pair.contains('='))
    {
        return None;
    }
    serde_urlencoded::from_str(query).ok()
}

impl DownloadQuery {
    pub fn parse_target(target: &str) -> Option<Self> {
        parse_query_for(target, DOWNLOAD_PATH)
    }
}

impl UploadQuery {
    pub fn parse_target(target: &str) -> Option<Self> {
        parse_query_for(target, UPLOAD_PATH)
    }
}

pub fn query(target: &str) -> Option<(u32, u32, u32)> {
    let parsed = DownloadQuery::parse_target(target)?;
    Some((parsed.file_id, parsed.game_id, parsed.profile_id))
}

/// Parse `POST /SakeFileServer/upload.aspx?gameid=<id>&pid=<pid>`.
pub fn upload_query(target: &str) -> Option<(u32, u32)> {
    let parsed = UploadQuery::parse_target(target)?;
    Some((parsed.game_id, parsed.profile_id))
}

/// Binary response body; no conversion through the UTF-8 SOAP helper.
pub fn response(status: u16, reason: &str, bytes: &[u8], filename: Option<&str>) -> Vec<u8> {
    let filename = sanitize_disposition(filename);
    let mut reply = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n{filename}Connection: close\r\n\r\n",
        bytes.len()
    )
    .into_bytes();
    reply.extend_from_slice(bytes);
    reply
}

/// Successful SAKE binary download response carrying `Sake-File-Result: 0`.
///
/// The GameSpy SAKE client checks `Sake-File-Result:` on download completion
/// and treats its absence as an error.
pub fn download_response(bytes: &[u8], filename: Option<&str>) -> Vec<u8> {
    let filename = sanitize_disposition(filename);
    let mut reply = format!(
        "HTTP/1.1 200 OK\r\nSake-File-Result: 0\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n{filename}Connection: close\r\n\r\n",
        bytes.len()
    )
    .into_bytes();
    reply.extend_from_slice(bytes);
    reply
}

/// Successful SAKE upload response carrying `Sake-File-Result: 0` and
/// `Sake-File-Id: <file_id>`. Returns `None` if `file_id` is 0 or > `i32::MAX`.
pub fn upload_response(file_id: u32) -> Option<Vec<u8>> {
    if file_id == 0 || file_id > i32::MAX as u32 {
        return None;
    }
    Some(
        format!(
            "HTTP/1.1 200 OK\r\nSake-File-Result: 0\r\nSake-File-Id: {file_id}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
        .into_bytes(),
    )
}

/// Explicit SAKE file error response carrying `Sake-File-Result: <code<0>>`.
pub fn error_response(status: u16, reason: &str, sake_result: i32, msg: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status} {reason}\r\nSake-File-Result: {sake_result}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{msg}",
        msg.len()
    )
    .into_bytes()
}

fn sanitize_disposition(filename: Option<&str>) -> String {
    filename
        .filter(|name| {
            !name.is_empty()
                && name.len() <= 128
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
                && !name.starts_with('.')
                && !name.contains("..")
        })
        .map(|name| format!("Content-Disposition: attachment; filename=\"{name}\"\r\n"))
        .unwrap_or_default()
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
            "/SakeFileServer/download.aspx?fileid=1&&gameid=2&pid=3",
            "/SakeFileServer/download.aspx?fileid=1&gameid=2&pid=3&",
            "/SakeFileServer/download.aspx?fileid=%31&gameid=2&pid=3",
            "/SakeFileServer/download.aspx?fileid=1&gameid=2&pid=3&bare",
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
        let traversal = response(200, "OK", b"x", Some("../secret.bin"));
        assert!(!String::from_utf8_lossy(&traversal).contains("Content-Disposition"));
    }

    #[test]
    fn upload_query_and_sake_file_headers_round_trip() {
        assert!(is_upload_endpoint(
            b"POST /SakeFileServer/upload.aspx?gameid=1722&pid=7 HTTP/1.1\r\nHost: x\r\n\r\n"
        ));
        assert!(!is_upload_endpoint(
            b"GET /SakeFileServer/upload.aspx?gameid=1722&pid=7 HTTP/1.1\r\n\r\n"
        ));
        assert_eq!(
            upload_query("/SakeFileServer/upload.aspx?gameid=1722&pid=7"),
            Some((1722, 7))
        );
        for bad in [
            "/SakeFileServer/upload.aspx?gameid=0&pid=7",
            "/SakeFileServer/upload.aspx?gameid=1722&pid=0",
            "/SakeFileServer/upload.aspx?gameid=1722&pid=7&extra=1",
            "/SakeFileServer/download.aspx?gameid=1722&pid=7",
        ] {
            assert_eq!(upload_query(bad), None, "{bad}");
        }

        let up = String::from_utf8(upload_response(42).unwrap()).unwrap();
        assert!(up.contains("Sake-File-Result: 0\r\n"));
        assert!(up.contains("Sake-File-Id: 42\r\n"));
        assert!(upload_response(0).is_none());
        assert!(upload_response(i32::MAX as u32 + 1).is_none());

        let dl = download_response(&[0xde, 0xad], Some("clip.bin"));
        assert!(dl.ends_with(&[0xde, 0xad]));
        let dl_head = String::from_utf8_lossy(&dl[..dl.len() - 2]);
        assert!(dl_head.contains("Sake-File-Result: 0\r\n"));
        assert!(dl_head.contains("Content-Disposition: attachment; filename=\"clip.bin\"\r\n"));

        let err = String::from_utf8(error_response(404, "Not Found", -4, "missing")).unwrap();
        assert!(err.contains("Sake-File-Result: -4\r\n"));
    }

    #[test]
    fn typed_query_structs_round_trip_through_serde_urlencoded() {
        let dl = DownloadQuery {
            file_id: 9,
            game_id: 2569,
            profile_id: 42,
        };
        let encoded = serde_urlencoded::to_string(dl).unwrap();
        assert_eq!(
            DownloadQuery::parse_target(&format!("{DOWNLOAD_PATH}?{encoded}")),
            Some(dl)
        );
        let ul = UploadQuery {
            game_id: 1722,
            profile_id: 7,
        };
        let encoded = serde_urlencoded::to_string(ul).unwrap();
        assert_eq!(
            UploadQuery::parse_target(&format!("{UPLOAD_PATH}?{encoded}")),
            Some(ul)
        );
    }
}
