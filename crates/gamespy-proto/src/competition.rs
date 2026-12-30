//! Competition.

use crate::wire::{ByteReader, parse_ascii_digits};
use crate::xml::{
    RawXmlElement, XmlDeError, decode_hex_fixed, deserialize_node, parse_scalar, scalar_text,
    serialize_with_root, single_child_ns, soap_envelope_op,
};
use serde::{Deserialize, Deserializer, Serialize};

pub const PATH: &str = "/CompetitionService/CompetitionService.asmx";
pub const ATLAS_PATH: &str = "/AtlasDataServices/GameConfig.asmx";
pub const NAMESPACE: &str = "http://gamespy.net/competition/";
pub const MAX_REPORT_BYTES: usize = 65_536;
pub const MAX_REQUEST_BYTES: usize = 192 * 1024;
pub const REPORT_HEADER_BYTES: usize = 68;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    CreateSession,
    CreateMatchlessSession,
    SetReportIntention,
    CheckProfileOnBanList,
    SubmitReport,
}

impl Operation {
    pub fn name(self) -> &'static str {
        match self {
            Self::CreateSession => "CreateSession",
            Self::CreateMatchlessSession => "CreateMatchlessSession",
            Self::SetReportIntention => "SetReportIntention",
            Self::CheckProfileOnBanList => "CheckProfileOnBanList",
            Self::SubmitReport => "SubmitReport",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("competition request too large")]
    TooLarge,
    #[error("unsupported competition content type")]
    UnsupportedContentType,
    #[error("malformed competition XML")]
    MalformedXml,
    #[error("unsupported competition operation")]
    UnsupportedOperation,
    #[error("malformed DIME envelope")]
    MalformedDime,
    #[error("chunked DIME records are not supported")]
    UnsupportedDimeChunk,
    #[error("missing competition report attachment")]
    MissingReport,
    #[error("invalid competition report header")]
    InvalidReportHeader,
    #[error("invalid competition report checksum")]
    InvalidChecksum,
    #[error("truncated competition binary payload")]
    Truncated,
    #[error("invalid competition report section")]
    InvalidSection,
    #[error("unknown competition report value type {0}")]
    UnknownValueType(u16),
    #[error("invalid string in competition report")]
    InvalidString,
    #[error("invalid competition GUID")]
    InvalidGuid,
    #[error("invalid competition proof")]
    InvalidProof,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Request<'a> {
    pub operation: Operation,
    pub game_id: Option<i64>,
    /// Optional title-specific platform identifier; not required by all clients.
    pub platform_id: Option<u32>,
    /// Atlas HostProfileId / HostPlatformId claims; not platform identifiers.
    pub target_profile_id: Option<u64>,
    pub target_platform_id: Option<u64>,
    pub session_id: Option<String>,
    pub connection_id: Option<String>,
    pub authoritative: Option<bool>,
    /// A claim in the certificate, not a verified account identifier.
    pub certificate_profile_id: Option<u32>,
    /// Sender-supplied private-data hash; parsing does not verify ownership.
    pub proof: Option<[u8; 16]>,
    /// Original certificate element, retained for a separate trust verifier.
    pub certificate_xml: Option<&'a str>,
    pub report: Option<&'a [u8]>,
}

impl std::fmt::Debug for Request<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Request")
            .field("operation", &self.operation)
            .field("game_id", &self.game_id)
            .field("platform_id", &self.platform_id)
            .field("target_profile_id", &self.target_profile_id)
            .field("target_platform_id", &self.target_platform_id)
            .field("session_id", &self.session_id)
            .field("connection_id", &self.connection_id)
            .field("authoritative", &self.authoritative)
            .field("certificate_profile_id", &self.certificate_profile_id)
            .field("proof", &self.proof.as_ref().map(|_| "[redacted]"))
            .field(
                "certificate_xml",
                &self.certificate_xml.map(|_| "[redacted]"),
            )
            .field("report_bytes", &self.report.map(<[u8]>::len))
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DimeRecord<'a> {
    pub type_format: u8,
    pub id: &'a [u8],
    pub content_type: &'a [u8],
    pub data: &'a [u8],
}

/// Complete, unchunked records only. The shipped sender emits a SOAP URI
/// record and an application/bin attachment; unknown/chunked shapes remain
/// explicit errors so a caller can archive rather than partially accept them.
pub fn parse_dime(body: &[u8]) -> Result<Vec<DimeRecord<'_>>, Error> {
    parse_dime_with_limit(body, MAX_REQUEST_BYTES)
}

/// Like [`parse_dime`] with an explicit body size cap (for proxies/daemons
/// enforcing per-title request limits larger than [`MAX_REQUEST_BYTES`]).
pub fn parse_dime_with_limit(body: &[u8], max_bytes: usize) -> Result<Vec<DimeRecord<'_>>, Error> {
    if body.len() > max_bytes {
        return Err(Error::TooLarge);
    }
    let mut cursor = Cursor::new(body);
    let mut records = Vec::new();
    loop {
        let mut header = Cursor::new(cursor.take(12)?);
        let flags = header.byte()?;
        let type_meta = header.byte()?;
        if flags >> 3 != 1 || type_meta & 0x0f != 0 || (flags & 4 != 0) != records.is_empty() {
            return Err(Error::MalformedDime);
        }
        if flags & 1 != 0 {
            return Err(Error::UnsupportedDimeChunk);
        }
        let options_len = header.u16()? as usize;
        let id_len = header.u16()? as usize;
        let type_len = header.u16()? as usize;
        let data_len = header.u32()? as usize;
        let _options = cursor.padded(options_len)?;
        let id = cursor.padded(id_len)?;
        let content_type = cursor.padded(type_len)?;
        let data = cursor.padded(data_len)?;
        records.push(DimeRecord {
            type_format: type_meta >> 4,
            id,
            content_type,
            data,
        });
        if records.len() > 16 {
            return Err(Error::MalformedDime);
        }
        if flags & 2 != 0 {
            if !cursor.done() {
                return Err(Error::MalformedDime);
            }
            return Ok(records);
        }
    }
}

pub fn parse_request<'a>(content_type: Option<&str>, body: &'a [u8]) -> Result<Request<'a>, Error> {
    parse_request_with_envelope(content_type, body).map(|(request, _)| request)
}

fn de_bounded_trimmed<'de, D, T, F>(deserializer: D, parse: F) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    F: FnOnce(&str) -> Result<T, &'static str>,
{
    parse_scalar(deserializer, |raw| {
        if raw.len() > 4096 {
            return Err("@string_too_long");
        }
        parse(raw.trim()).map(Some)
    })
}

fn de_opt_string<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    de_bounded_trimmed(d, |s| Ok(s.to_owned()))
}

fn de_opt_parsed<'de, D: Deserializer<'de>, T: std::str::FromStr>(
    d: D,
) -> Result<Option<T>, D::Error> {
    de_bounded_trimmed(d, |s| s.parse().map_err(|_| "@malformed"))
}

fn de_opt_proof<'de, D: Deserializer<'de>>(d: D) -> Result<Option<[u8; 16]>, D::Error> {
    de_bounded_trimmed(d, |s| decode_hex_fixed::<16>(s).ok_or("@invalid_proof"))
}

fn de_opt_authoritative<'de, D: Deserializer<'de>>(d: D) -> Result<Option<bool>, D::Error> {
    de_bounded_trimmed(d, |s| match s {
        "0" => Ok(false),
        "1" => Ok(true),
        _ => Err("@malformed"),
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireCompetitionRequest<'a> {
    #[serde(
        default,
        rename = "proof",
        alias = "Proof",
        deserialize_with = "de_opt_proof"
    )]
    proof: Option<[u8; 16]>,
    #[serde(
        default,
        rename = "gameid",
        alias = "GameId",
        deserialize_with = "de_opt_parsed"
    )]
    game_id: Option<i64>,
    #[serde(default, rename = "platformid", deserialize_with = "de_opt_parsed")]
    platform_id: Option<u32>,
    #[serde(default, rename = "csid", deserialize_with = "de_opt_string")]
    session_id: Option<String>,
    #[serde(default, rename = "ccid", deserialize_with = "de_opt_string")]
    connection_id: Option<String>,
    #[serde(default, deserialize_with = "de_opt_authoritative")]
    authoritative: Option<bool>,
    #[serde(default, rename = "HostProfileId", deserialize_with = "de_opt_parsed")]
    target_profile_id: Option<u64>,
    #[serde(default, rename = "HostPlatformId", deserialize_with = "de_opt_parsed")]
    target_platform_id: Option<u64>,
    #[serde(default, borrow)]
    certificate: Option<RawXmlElement<'a>>,
}

/// Like [`parse_request`], also returning the decoded SOAP envelope XML slice
/// (already unwrapped from DIME when `Content-Type` is `application/dime`) so
/// downstream certificate verifiers do not need to parse DIME a second time.
pub fn parse_request_with_envelope<'a>(
    content_type: Option<&str>,
    body: &'a [u8],
) -> Result<(Request<'a>, &'a str), Error> {
    if body.len() > MAX_REQUEST_BYTES {
        return Err(Error::TooLarge);
    }
    let (xml, report) = extract_soap_and_report(content_type, body)?;
    let document = roxmltree::Document::parse(xml).map_err(|_| Error::MalformedXml)?;
    let op = soap_envelope_op(document.root_element()).ok_or(Error::MalformedXml)?;
    let operation = match op.tag_name().name() {
        "CreateSession" => Operation::CreateSession,
        "CreateMatchlessSession" => Operation::CreateMatchlessSession,
        "SetReportIntention" => Operation::SetReportIntention,
        "CheckProfileOnBanList" => Operation::CheckProfileOnBanList,
        "SubmitReport" => Operation::SubmitReport,
        _ => return Err(Error::UnsupportedOperation),
    };
    // Retain unqualified legacy fixtures, but never interpret a foreign
    // namespace or duplicate/aliased field as an absent optional value.
    let op_ns = op.tag_name().namespace();
    if op_ns.is_some_and(|ns| ns != NAMESPACE) {
        return Err(Error::MalformedXml);
    }
    let wire: WireCompetitionRequest<'a> =
        deserialize_node(xml, op, op_ns).map_err(|err| match err {
            XmlDeError::InvalidProof => Error::InvalidProof,
            _ => Error::MalformedXml,
        })?;
    if operation == Operation::SubmitReport && report.is_none() {
        return Err(Error::MissingReport);
    }
    if operation != Operation::SubmitReport && report.is_some() {
        return Err(Error::MalformedDime);
    }
    let certificate_profile_id = single_child_ns(op, op_ns, "certificate")
        .and_then(|cert| single_child_ns(cert, cert.tag_name().namespace(), "profileid"))
        .and_then(scalar_text)
        .map(str::trim)
        .and_then(parse_ascii_digits);
    let request = Request {
        operation,
        game_id: wire.game_id,
        platform_id: wire.platform_id,
        target_profile_id: wire.target_profile_id,
        target_platform_id: wire.target_platform_id,
        session_id: wire.session_id,
        connection_id: wire.connection_id,
        authoritative: wire.authoritative,
        certificate_profile_id,
        proof: wire.proof,
        certificate_xml: wire.certificate.map(|raw| raw.0),
        report,
    };
    Ok((request, xml))
}

fn extract_soap_and_report<'a>(
    content_type: Option<&str>,
    body: &'a [u8],
) -> Result<(&'a str, Option<&'a [u8]>), Error> {
    let media = content_type.unwrap_or("text/xml");
    let media = media.split_once(';').map_or(media, |(m, _)| m).trim();
    let (xml, report) = if media.eq_ignore_ascii_case("application/dime") {
        let records = parse_dime(body)?;
        let first = records.first().ok_or(Error::MalformedDime)?;
        if first.type_format != 2
            || first.content_type != b"http://schemas.xmlsoap.org/soap/envelope/"
        {
            return Err(Error::MalformedDime);
        }
        let mut report = None;
        for attachment in &records[1..] {
            if attachment.id != b"report"
                || attachment.type_format != 1
                || attachment.content_type != b"application/bin"
                || report.is_some()
            {
                return Err(Error::MalformedDime);
            }
            report = Some(attachment.data);
        }
        (first.data, report)
    } else if media.eq_ignore_ascii_case("text/xml") {
        (body, None)
    } else {
        return Err(Error::UnsupportedContentType);
    };
    let xml = std::str::from_utf8(xml).map_err(|_| Error::MalformedXml)?;
    Ok((xml, report))
}

/// Native 0xaeeae8..0xaeecd8 writes textual hex groups in byte order.
/// In particular, its first three groups are not Windows GUID byte-swapped.
pub fn parse_guid(value: &str) -> Result<[u8; 16], Error> {
    let bytes = value.as_bytes();
    if bytes.len() != 36 || [8, 13, 18, 23].into_iter().any(|at| bytes[at] != b'-') {
        return Err(Error::InvalidGuid);
    }
    uuid::Uuid::parse_str(value)
        .map(uuid::Uuid::into_bytes)
        .map_err(|_| Error::InvalidGuid)
}

pub fn format_guid(value: &[u8; 16]) -> String {
    uuid::Uuid::from_bytes(*value).hyphenated().to_string()
}

#[derive(Serialize)]
struct CreateResultXml<'a> {
    result: u32,
    csid: &'a str,
    ccid: &'a str,
}

#[derive(Serialize)]
struct IntentionResultXml<'a> {
    result: u32,
    ccid: &'a str,
}

#[derive(Serialize)]
struct SubmitResultXml {
    result: u32,
}

#[derive(Serialize)]
struct UserConfigXml {
    #[serde(rename = "ProfileID")]
    profile_id: u64,
    #[serde(rename = "PlatformID")]
    platform_id: u64,
    #[serde(rename = "IsBanned")]
    is_banned: bool,
}

#[derive(Serialize)]
struct BanResultXml {
    result: u32,
    #[serde(rename = "UserConfig")]
    user_config: UserConfigXml,
}

fn response(operation: Operation, payload: &impl Serialize) -> String {
    let name = operation.name();
    let result_xml = serialize_with_root(&format!("{name}Result"), payload);
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?><soap:Envelope xmlns:soap=\"http://schemas.xmlsoap.org/soap/envelope/\"><soap:Body><{name}Response xmlns=\"{NAMESPACE}\">{result_xml}</{name}Response></soap:Body></soap:Envelope>"
    )
}

/// Only a backend that has established its own session/account binding should
/// return result=0. These builders neither verify nor issue login certificates.
/// Native create callback: 0xaef4ac..0xaef5c0, result=0 then csid and ccid.
pub fn build_create_response(
    operation: Operation,
    result: u32,
    csid: &str,
    ccid: &str,
) -> Result<String, Error> {
    if !matches!(
        operation,
        Operation::CreateSession | Operation::CreateMatchlessSession
    ) {
        return Err(Error::UnsupportedOperation);
    }
    Ok(response(operation, &CreateResultXml { result, csid, ccid }))
}

/// 0xaef998..0xaef9e8 reads ccid even for a nonzero result.
pub fn build_intention_response(result: u32, ccid: &str) -> String {
    response(
        Operation::SetReportIntention,
        &IntentionResultXml { result, ccid },
    )
}

/// Result interpretation is title-specific. One inspected client accepts
/// 0..=6; F.E.A.R. 2 BLUS30251/01.03 callback 0x169518 accepts only 0,
/// maps 1 to SDK result 11, 2 to 12, and all others to 8.
/// Result 7 is a refusal in both inspected callbacks.
/// Return 0 only after the backend has durably accepted the report transaction.
pub fn build_submit_response(result: u32) -> String {
    response(Operation::SubmitReport, &SubmitResultXml { result })
}

/// Atlas callback 0xaef0c4..0xaef154 reads UserConfig after result=0.
pub fn build_ban_response(result: u32, profile_id: u64, platform_id: u64, banned: bool) -> String {
    response(
        Operation::CheckProfileOnBanList,
        &BanResultXml {
            result,
            user_config: UserConfigXml {
                profile_id,
                platform_id,
                is_banned: banned,
            },
        },
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReportValue {
    Int(i32),
    Short(i16),
    Byte(u8),
    Int64(i64),
    /// Preserve the exact IEEE-754 payload without rounding or accepting it
    /// as an integer stat. A field's game schema decides whether it is usable.
    FloatBits(u32),
    String(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyValue {
    pub key: u16,
    pub value: ReportValue,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlayerReport {
    /// Opaque serialized GUID. Attribution needs the prior SC session and
    /// SetReportIntention binding; it is not a profile ID.
    pub connection_id: [u8; 16],
    pub team_id: u32,
    pub result: u32,
    pub auth_hash: [u8; 16],
    pub values: Vec<KeyValue>,
}

/// One team's decoded result and key/value data from an SC v2 report.
///
/// Team entries do not carry a separate wire `team_id` field; team index `i`
/// corresponds to the `i`-th distinct [`PlayerReport::team_id`] registered
/// in the report's player roster.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TeamReport {
    pub result: u32,
    pub values: Vec<KeyValue>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub protocol_version: u32,
    pub developer_version: u32,
    pub checksum: [u8; 16],
    pub game_status: u32,
    pub flags: u32,
    pub global_values: Vec<KeyValue>,
    pub players: Vec<PlayerReport>,
    pub teams: Vec<TeamReport>,
}

/// Decode an SC v2 binary report, including optional team results and team
/// key/value sections. Refuse inconsistent section sizes/counts, bad MD5,
/// unsupported scalar types and trailing bytes. This is decoding, not report
/// authentication.
pub fn parse_report(bytes: &[u8]) -> Result<Report, Error> {
    if bytes.len() > MAX_REPORT_BYTES {
        return Err(Error::TooLarge);
    }
    if bytes.len() < REPORT_HEADER_BYTES {
        return Err(Error::Truncated);
    }
    let mut header = Cursor::new(&bytes[..REPORT_HEADER_BYTES]);
    let protocol_version = header.u32()?;
    let developer_version = header.u32()?;
    let checksum = header.array::<16>()?;
    let game_status = header.u32()?;
    let flags = header.u32()?;
    let player_count = header.u16()? as usize;
    let team_count = header.u16()? as usize;
    let game_keys = header.u16()? as usize;
    let player_keys = header.u16()? as usize;
    let team_keys = header.u16()? as usize;
    let _reserved = header.u16()?;
    let lengths = [
        header.u32()?,
        header.u32()?,
        header.u32()?,
        header.u32()?,
        header.u32()?,
        header.u32()?,
    ]
    .map(|n| n as usize);
    if protocol_version != 2 || player_count > 64 || team_count > 64 {
        return Err(Error::InvalidReportHeader);
    }
    if team_count == 0 && (team_keys != 0 || lengths[5] != 0) {
        return Err(Error::InvalidSection);
    }
    // The declared lengths are six attacker-chosen u32 values and only three
    // of them are pinned by `player_count`/`team_count`, so a plain sum can
    // exceed usize on a 32-bit target. `overflow-checks` is on in release, so
    // that would be a panic reached before the checksum is even computed. Fail
    // the section instead: an unrepresentable total cannot match a real body.
    let declared_total = lengths
        .iter()
        .try_fold(0usize, |total, length| total.checked_add(*length));
    if lengths[0] != player_count * 20
        || lengths[1] != player_count * 16
        || lengths[2] != (player_count + team_count) * 4
        || declared_total != Some(bytes.len() - REPORT_HEADER_BYTES)
    {
        return Err(Error::InvalidSection);
    }
    // The checksum field is zeroed for the digest. Feeding the three spans
    // around it keeps a 64 KiB report from being copied once per submission.
    let mut digest = md5::Context::new();
    digest.consume(&bytes[..8]);
    digest.consume([0u8; 16]);
    digest.consume(&bytes[24..]);
    if digest.finalize().0 != checksum {
        return Err(Error::InvalidChecksum);
    }
    let mut all = Cursor::new(&bytes[REPORT_HEADER_BYTES..]);
    let mut roster = Cursor::new(all.take(lengths[0])?);
    let mut auth = Cursor::new(all.take(lengths[1])?);
    let mut results = Cursor::new(all.take(lengths[2])?);
    let mut globals = Cursor::new(all.take(lengths[3])?);
    let mut player_data = Cursor::new(all.take(lengths[4])?);
    let team_data_bytes = all.take(lengths[5])?;
    let global_values = fields(&mut globals, game_keys)?;
    if !globals.done() {
        return Err(Error::InvalidSection);
    }
    let mut players = Vec::with_capacity(player_count);
    let mut total_keys = 0usize;
    for _ in 0..player_count {
        let connection_id = roster.array::<16>()?;
        let team_id = roster.u32()?;
        let auth_hash = auth.array::<16>()?;
        let result = results.u32()?;
        let values = counted_fields(&mut player_data, &mut total_keys)?;
        players.push(PlayerReport {
            connection_id,
            team_id,
            result,
            auth_hash,
            values,
        });
    }
    if total_keys != player_keys || !player_data.done() {
        return Err(Error::InvalidSection);
    }
    let mut teams = Vec::with_capacity(team_count);
    if team_count > 0 {
        if team_keys == 0 {
            // Some SDK callers omit scReportBeginNewTeam when teams carry no
            // key/value pairs (lengths[5] == 0), while others call it once per
            // player instead of once per team (producing N zero u16 counts).
            if !team_data_bytes.len().is_multiple_of(2)
                || team_data_bytes.len() > 64 * 2
                || team_data_bytes.iter().any(|&byte| byte != 0)
            {
                return Err(Error::InvalidSection);
            }
            for _ in 0..team_count {
                teams.push(TeamReport {
                    result: results.u32()?,
                    values: Vec::new(),
                });
            }
        } else {
            let mut team_data = Cursor::new(team_data_bytes);
            let mut total_team_keys = 0usize;
            for _ in 0..team_count {
                let result = results.u32()?;
                let values = counted_fields(&mut team_data, &mut total_team_keys)?;
                teams.push(TeamReport { result, values });
            }
            if total_team_keys != team_keys || !team_data.done() {
                return Err(Error::InvalidSection);
            }
        }
    }
    Ok(Report {
        protocol_version,
        developer_version,
        checksum,
        game_status,
        flags,
        global_values,
        players,
        teams,
    })
}

fn counted_fields(cursor: &mut Cursor<'_>, total: &mut usize) -> Result<Vec<KeyValue>, Error> {
    let count = cursor.u16()? as usize;
    *total = total.checked_add(count).ok_or(Error::InvalidSection)?;
    fields(cursor, count)
}

fn fields(cursor: &mut Cursor<'_>, count: usize) -> Result<Vec<KeyValue>, Error> {
    // Each field consumes at least five bytes (u16 key + u16 kind + >=1-byte
    // payload for Byte or empty String); cap allocation by the report's own
    // bounded bytes.
    if count > MAX_REPORT_BYTES / 4 {
        return Err(Error::InvalidSection);
    }
    let mut values = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for _ in 0..count {
        let key = cursor.u16()?;
        if !seen.insert(key) {
            return Err(Error::InvalidSection);
        }
        let kind = cursor.u16()?;
        let value = match kind {
            0 => ReportValue::Int(cursor.u32()? as i32),
            1 => ReportValue::Short(cursor.u16()? as i16),
            2 => ReportValue::Byte(cursor.byte()?),
            3 => {
                let length = cursor.varint()? as usize;
                let text =
                    std::str::from_utf8(cursor.take(length)?).map_err(|_| Error::InvalidString)?;
                ReportValue::String(text.to_owned())
            }
            4 => ReportValue::FloatBits(cursor.u32()?),
            5 => ReportValue::Int64(i64::from_be_bytes(cursor.array::<8>()?)),
            other => return Err(Error::UnknownValueType(other)),
        };
        values.push(KeyValue { key, value });
    }
    Ok(values)
}

struct Cursor<'a>(ByteReader<'a>);
impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self(ByteReader::new(bytes))
    }
    fn done(&self) -> bool {
        self.0.is_empty()
    }
    fn take(&mut self, length: usize) -> Result<&'a [u8], Error> {
        self.0.take(length).ok_or(Error::Truncated)
    }
    fn byte(&mut self) -> Result<u8, Error> {
        self.0.byte().ok_or(Error::Truncated)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        self.0.array::<N>().ok_or(Error::Truncated)
    }
    fn u16(&mut self) -> Result<u16, Error> {
        self.0.be_u16().ok_or(Error::Truncated)
    }
    fn u32(&mut self) -> Result<u32, Error> {
        self.0.be_u32().ok_or(Error::Truncated)
    }
    fn padded(&mut self, length: usize) -> Result<&'a [u8], Error> {
        let value = self.take(length)?;
        let padding = self.take((4 - length % 4) % 4)?;
        if padding.iter().any(|byte| *byte != 0) {
            return Err(Error::MalformedDime);
        }
        Ok(value)
    }
    fn varint(&mut self) -> Result<u32, Error> {
        let mut result = 0u32;
        for shift in [0, 7, 14, 21, 28] {
            let byte = self.byte()?;
            if (shift == 28 && byte & 0xf0 != 0) || (shift > 0 && byte == 0) {
                return Err(Error::InvalidString);
            }
            result |= u32::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Ok(result);
            }
        }
        Err(Error::InvalidString)
    }
}

#[cfg(test)]
fn child<'a, 'b>(node: roxmltree::Node<'a, 'b>, name: &str) -> Option<roxmltree::Node<'a, 'b>> {
    let mut matching = node
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == name);
    let found = matching.next()?;
    matching.next().is_none().then_some(found)
}

#[cfg(test)]
mod tests;
