//! Sake.

use crate::http;
use crate::xml::{
    SOAP_ENVELOPE_NS, is_container, only_element, scalar_text, serialize_with_root, single_child_ns,
};
use serde::Serialize;

mod filter;
mod query;
pub use filter::*;
pub use query::*;

/// Status strings the client maps to its own result codes (`0x00accaf4`).
pub const RESULT_SUCCESS: &str = "Success";
/// No record for a mutation target. Searches use Success plus zero rows for
/// missing accounts: the game treats this non-success status as a UI error.
pub const RESULT_RECORD_NOT_FOUND: &str = "RecordNotFound";
/// The table name is not one this service serves.
pub const RESULT_TABLE_NOT_FOUND: &str = "TableNotFound";
/// The request's secret key is not this title's.
pub const RESULT_SECRET_KEY_INVALID: &str = "SecretKeyInvalid";
pub const RESULT_LOGIN_TICKET_INVALID: &str = "LoginTicketInvalid";
pub const RESULT_NO_PERMISSION: &str = "NoPermission";
pub const RESULT_RECORD_LIMIT_REACHED: &str = "RecordLimitReached";
pub const RESULT_FIELD_NOT_FOUND: &str = "FieldNotFound";
pub const RESULT_FIELD_TYPE_INVALID: &str = "FieldTypeInvalid";
pub const RESULT_DATABASE_UNAVAILABLE: &str = "DatabaseUnavailable";
pub const RESULT_SERVICE_DISABLED: &str = "ServiceDisabled";
pub const RESULT_LOGIN_TICKET_EXPIRED: &str = "LoginTicketExpired";
pub const RESULT_ALREADY_RATED: &str = "AlreadyRated";
pub const RESULT_NOT_RATEABLE: &str = "NotRateable";
pub const RESULT_NOT_OWNED: &str = "NotOwned";
pub const RESULT_FILTER_INVALID: &str = "FilterInvalid";
pub const RESULT_SORT_INVALID: &str = "SortInvalid";
pub const RESULT_TARGET_FILTER_INVALID: &str = "TargetFilterInvalid";

/// The SOAP namespace every element in the answer carries.
pub const NAMESPACE: &str = "http://gamespy.net/sake";

/// A parsed `SearchForRecords` request.
///
/// Every field is optional in the sense that a request could omit it; the
/// caller decides which absences matter, so nothing is defaulted here.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct SearchRequest<'a> {
    pub game_id: Option<i64>,
    pub secret_key: Option<&'a str>,
    /// Legacy raw XML text. Ticket requirements are application policy.
    pub login_ticket: Option<&'a str>,
    pub table_id: Option<&'a str>,
    /// The profile ids restricting the search population.
    pub owner_ids: Vec<u32>,
    /// The requested field names, in request order. A record in the answer
    /// must carry one value per entry, in this order.
    pub fields: Vec<&'a str>,
    pub max: Option<u32>,
    pub offset: Option<u32>,
}

impl std::fmt::Debug for SearchRequest<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SearchRequest")
            .field("game_id", &self.game_id)
            .field("secret_key", &self.secret_key.map(|_| "[redacted]"))
            .field("login_ticket", &self.login_ticket.map(|_| "[redacted]"))
            .field("table_id", &self.table_id)
            .field("owner_ids", &self.owner_ids)
            .field("fields", &self.fields)
            .field("max", &self.max)
            .field("offset", &self.offset)
            .finish()
    }
}

/// Parse a `SearchForRecords` body.
///
/// Legacy compatibility helper: raw borrowed XML, incomplete query controls,
/// and permissive numeric parsing. New applications should use
/// [`parse_search_strict`], which returns owned decoded strings and errors.
/// This helper is retained unchanged for existing callers.
///
/// Returns `None` when the body is not that operation at all, so a caller can
/// tell "not for me" from "malformed".
pub fn parse_search(body: &str) -> Option<SearchRequest<'_>> {
    let inner = http::find_element(body, "SearchForRecords")?;
    Some(SearchRequest {
        game_id: http::find_element(inner, "gameid").and_then(|text| text.trim().parse().ok()),
        secret_key: http::find_element(inner, "secretKey"),
        login_ticket: http::find_element(inner, "loginTicket"),
        table_id: http::find_element(inner, "tableid").map(str::trim),
        owner_ids: http::find_element(inner, "ownerids")
            .map(|owners| {
                http::find_all_elements(owners, "int")
                    .into_iter()
                    .filter_map(|text| text.trim().parse().ok())
                    .collect()
            })
            .unwrap_or_default(),
        fields: http::find_element(inner, "fields")
            .map(|fields| http::find_all_elements(fields, "string"))
            .unwrap_or_default(),
        max: http::find_element(inner, "max").and_then(|text| text.trim().parse().ok()),
        offset: http::find_element(inner, "offset").and_then(|text| text.trim().parse().ok()),
    })
}

/// One field value, in the encodings whose readers have been read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// `intValue`: the encoding every `Ranked_*` counter uses.
    Int(i32),
    /// `int64Value`: preserves the game's split 64-bit date values exactly.
    Int64(i64),
    /// `floatValue`: IEEE-754 single-precision bit pattern (must be finite when serialized).
    FloatBits(u32),
    /// `asciiStringValue`.
    Ascii(String),
    Unicode(String),
    /// `booleanValue`, which the client compares against the literal `true`
    /// (`0x00acd920`).
    Boolean(bool),
    /// `binaryDataValue`, carrying base64-encoded binary payload text.
    Binary(String),
}

impl Value {
    pub fn float(value: f32) -> Option<Self> {
        value.is_finite().then(|| Self::FloatBits(value.to_bits()))
    }

    pub fn as_f32(&self) -> Option<f32> {
        match self {
            Self::FloatBits(bits) => {
                let value = f32::from_bits(*bits);
                value.is_finite().then_some(value)
            }
            _ => None,
        }
    }

    fn is_valid_wire_value(&self) -> bool {
        match self {
            Self::FloatBits(bits) => f32::from_bits(*bits).is_finite(),
            _ => true,
        }
    }

    fn to_xml(&self) -> TypedValueXml<'_> {
        match self {
            Self::Int(n) => TypedValueXml::Int(ValueField { value: *n }),
            Self::Int64(n) => TypedValueXml::Int64(ValueField { value: *n }),
            Self::FloatBits(bits) => TypedValueXml::Float(ValueField {
                value: f32::from_bits(*bits),
            }),
            Self::Ascii(t) => TypedValueXml::Ascii(ValueField { value: t.as_str() }),
            Self::Unicode(t) => TypedValueXml::Unicode(ValueField { value: t.as_str() }),
            Self::Boolean(b) => TypedValueXml::Boolean(ValueField { value: *b }),
            Self::Binary(b64) => TypedValueXml::Binary(ValueField {
                value: b64.as_str(),
            }),
        }
    }
}

#[derive(Serialize)]
struct ValueField<T: Serialize> {
    value: T,
}

#[derive(Serialize)]
enum TypedValueXml<'a> {
    #[serde(rename = "intValue")]
    Int(ValueField<i32>),
    #[serde(rename = "int64Value")]
    Int64(ValueField<i64>),
    #[serde(rename = "floatValue")]
    Float(ValueField<f32>),
    #[serde(rename = "asciiStringValue")]
    Ascii(ValueField<&'a str>),
    #[serde(rename = "unicodeStringValue")]
    Unicode(ValueField<&'a str>),
    #[serde(rename = "booleanValue")]
    Boolean(ValueField<bool>),
    #[serde(rename = "binaryDataValue")]
    Binary(ValueField<&'a str>),
}

#[derive(Serialize)]
struct RecordValueXml<'a> {
    #[serde(rename = "$value")]
    value: TypedValueXml<'a>,
}

#[derive(Serialize)]
struct ArrayOfRecordValueXml<'a> {
    #[serde(rename = "RecordValue")]
    fields: Vec<RecordValueXml<'a>>,
}

#[derive(Serialize)]
struct ValuesXml<'a> {
    #[serde(rename = "ArrayOfRecordValue")]
    records: Vec<ArrayOfRecordValueXml<'a>>,
}

fn build_records_response(
    operation: &str,
    field_count: usize,
    records: &[Vec<Value>],
) -> Option<String> {
    if records.iter().any(|record| {
        record.len() != field_count || record.iter().any(|value| !value.is_valid_wire_value())
    }) {
        return None;
    }

    let values = ValuesXml {
        records: records
            .iter()
            .map(|record| ArrayOfRecordValueXml {
                fields: record
                    .iter()
                    .map(|value| RecordValueXml {
                        value: value.to_xml(),
                    })
                    .collect(),
            })
            .collect(),
    };
    Some(result_envelope(
        operation,
        RESULT_SUCCESS,
        &serialize_with_root("values", &values),
    ))
}

/// Build a `Success` answer carrying records.
///
/// `records` is one entry per record, each one value per requested field **in
/// the request's field order**. Returns `None` when a record's value count
/// does not match `field_count`, because the client fails the whole parse on
/// exactly that mismatch (`0x00acd88c`) — better to refuse to build it here,
/// where the reason can be logged, than to send a reply that cannot be read.
pub fn build_search_response(field_count: usize, records: &[Vec<Value>]) -> Option<String> {
    build_records_response("SearchForRecords", field_count, records)
}

/// Build a `Success` answer to `GetMyRecords` carrying zero or more records.
pub fn build_my_records_response(field_count: usize, records: &[Vec<Value>]) -> Option<String> {
    build_records_response("GetMyRecords", field_count, records)
}

/// Build an answer to `GetMyRecords` carrying a status and no values.
pub fn build_my_records_status(status: &str) -> String {
    result_envelope("GetMyRecords", status, "")
}

/// Build a `Success` answer to `GetRandomRecords` carrying zero or more records.
pub fn build_random_records_response(field_count: usize, records: &[Vec<Value>]) -> Option<String> {
    build_records_response("GetRandomRecords", field_count, records)
}

/// Build an answer to `GetRandomRecords` carrying a status and no values.
pub fn build_random_records_status(status: &str) -> String {
    result_envelope("GetRandomRecords", status, "")
}

/// Build a `Success` answer to `DeleteRecord`.
pub fn build_delete_response() -> String {
    result_envelope("DeleteRecord", RESULT_SUCCESS, "")
}

/// Build a status answer to `DeleteRecord`.
pub fn build_delete_status(status: &str) -> String {
    result_envelope("DeleteRecord", status, "")
}

/// Build a `Success` answer to `RateRecord`.
///
/// The GameSpy SAKE client parses both `numRatings` (int) and `averageRating`
/// (float) on `Success`, failing the whole parse if either is absent.
pub fn build_rate_response(num_ratings: u32, average_rating: f32) -> Result<String, QueryError> {
    if num_ratings > i32::MAX as u32 {
        return Err(QueryError::InvalidField("numRatings"));
    }
    if !average_rating.is_finite() {
        return Err(QueryError::InvalidField("averageRating"));
    }
    let extra = format!(
        "{}{}",
        serialize_with_root("numRatings", &num_ratings),
        serialize_with_root("averageRating", &average_rating),
    );
    Ok(result_envelope("RateRecord", RESULT_SUCCESS, &extra))
}

/// Build a non-success answer to `RateRecord`.
pub fn build_rate_status(status: &str) -> Result<String, QueryError> {
    if status == RESULT_SUCCESS || status.is_empty() {
        return Err(QueryError::InvalidField("status"));
    }
    Ok(result_envelope("RateRecord", status, ""))
}

/// Build an answer that carries a status other than `Success` and no values.
///
/// This is the whole reply for [`RESULT_RECORD_NOT_FOUND`], which is what
/// this service has to say about a player nothing has ever stored anything
/// for.
pub fn build_search_status(status: &str) -> String {
    result_envelope("SearchForRecords", status, "")
}

/// Build a SOAP response envelope carrying `<{operation}Result>{status}</{operation}Result>{extra}`.
pub(super) fn result_envelope(operation: &str, status: &str, extra: &str) -> String {
    let result = serialize_with_root(&format!("{operation}Result"), &status);
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
         <soap:Envelope xmlns:soap=\"http://schemas.xmlsoap.org/soap/envelope/\" \
         xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" \
         xmlns:xsd=\"http://www.w3.org/2001/XMLSchema\">\
         <soap:Body><{operation}Response xmlns=\"{NAMESPACE}\">\
         {result}{extra}\
         </{operation}Response></soap:Body></soap:Envelope>"
    )
}

/// Which write the client sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteOperation {
    /// First submission for a record: the answer must carry a `recordid`.
    Create,
    /// Later submission, naming the `recordid` the create returned.
    Update,
}

impl WriteOperation {
    fn element(self) -> &'static str {
        match self {
            Self::Create => "CreateRecord",
            Self::Update => "UpdateRecord",
        }
    }
}

/// One field of a write, as far as this module can read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteField {
    pub name: String,
    /// The typed element that carried it, e.g. `intValue`. Kept even when the
    /// value cannot be used, so a log can say what arrived.
    pub encoding: String,
    /// The text inside, untouched.
    pub text: String,
}

impl WriteField {
    /// Scalar encodings supported by the game's online-stats converter.
    /// A dateAndTimeValue is deliberately excluded: the SDK understands it,
    /// but the game's converter does not turn that type into a numeric stat.
    pub fn as_value(&self) -> Option<Value> {
        match self.encoding.as_str() {
            "byteValue" | "shortValue" | "intValue" => self.as_int().map(Value::Int),
            "int64Value" => self.text.trim().parse().ok().map(Value::Int64),
            "floatValue" => self.text.trim().parse::<f32>().ok().and_then(Value::float),
            "booleanValue" => match self.text.trim() {
                "true" => Some(Value::Boolean(true)),
                "false" => Some(Value::Boolean(false)),
                _ => None,
            },
            "asciiStringValue" if self.text.is_ascii() => Some(Value::Ascii(self.text.clone())),
            "unicodeStringValue" => Some(Value::Unicode(self.text.clone())),
            "binaryDataValue" => compact_valid_base64(&self.text).map(Value::Binary),
            _ => None,
        }
    }
    /// The value as an integer, when the encoding is one of the integral ones.
    pub fn as_int(&self) -> Option<i32> {
        match self.encoding.as_str() {
            "byteValue" => self.text.trim().parse::<u8>().ok().map(i32::from),
            "shortValue" => self.text.trim().parse::<i16>().ok().map(i32::from),
            "intValue" | "int64Value" => self.text.trim().parse().ok(),
            _ => None,
        }
    }
}

/// A parsed `CreateRecord` or `UpdateRecord`.
#[derive(Clone, PartialEq, Eq)]
pub struct WriteRequest {
    pub operation: WriteOperation,
    pub game_id: Option<i64>,
    pub secret_key: Option<String>,
    pub login_ticket: Option<String>,
    pub table_id: Option<String>,
    /// Present on an update; the client keeps the id a create returned.
    pub record_id: Option<u32>,
    pub fields: Vec<WriteField>,
    /// Field entries whose name or value could not be read. A write with any
    /// of these must not be reported as stored.
    pub unreadable: usize,
}

impl std::fmt::Debug for WriteRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WriteRequest")
            .field("operation", &self.operation)
            .field("game_id", &self.game_id)
            .field(
                "secret_key",
                &self.secret_key.as_ref().map(|_| "[redacted]"),
            )
            .field(
                "login_ticket",
                &self.login_ticket.as_ref().map(|_| "[redacted]"),
            )
            .field("table_id", &self.table_id)
            .field("record_id", &self.record_id)
            .field("fields", &self.fields)
            .field("unreadable", &self.unreadable)
            .finish()
    }
}

/// Every typed element name the client can emit, in the order its own writer
/// switches on them (`0x00acd054`-`0x00acd07c`).
pub const VALUE_ENCODINGS: [&str; 10] = [
    "byteValue",
    "shortValue",
    "intValue",
    "int64Value",
    "floatValue",
    "booleanValue",
    "asciiStringValue",
    "unicodeStringValue",
    "dateAndTimeValue",
    "binaryDataValue",
];

/// Parse a record write.
///
/// **This request has never been captured from a console**, so the parse is
/// deliberately tolerant about one thing it cannot pin down. The client's
/// write builder emits `RecordField`, `name`, `value` and a typed element
/// (`0x00acd004`-`0x00acd07c`), but whether the typed element sits inside
/// `value` or the other way round is not read — the read path nests
/// `<intValue><value>N</value></intValue>`, and the write path may or may not
/// match it. So the value is located by searching the field for any known
/// typed element and then taking the innermost text, which accepts either
/// nesting.
///
/// Returns `None` when the body is neither write. A field whose name or value
/// cannot be read increments [`WriteRequest::unreadable`] rather than being
/// dropped, so a caller can refuse to claim it stored a partial write.
pub fn parse_write(body: &str) -> Option<WriteRequest> {
    parse_write_impl(body, false)
}

/// Parse the same strict XML write envelope while retaining repeated field
/// names in their original order. Only protocols with an independently
/// validated duplicate-field contract should use this API. Malformed fields
/// still increment `unreadable`; no duplicate is silently discarded.
pub fn parse_write_with_duplicates(body: &str) -> Option<WriteRequest> {
    parse_write_impl(body, true)
}

fn parse_write_impl(body: &str, retain_duplicates: bool) -> Option<WriteRequest> {
    if body.len() > http::MAX_BODY_BYTES {
        return None;
    }
    // Writes change durable state: unlike the read-only element helpers, a
    // real XML parser rejects truncated fields, mismatched tags and DTDs.
    let document = roxmltree::Document::parse(body).ok()?;
    let root = document.root_element();
    let inner = if root.tag_name().name() == "Envelope" {
        if root
            .tag_name()
            .namespace()
            .is_some_and(|ns| ns != SOAP_ENVELOPE_NS)
        {
            return None;
        }
        let soap_body = only_element(root)?;
        if soap_body.tag_name().name() != "Body"
            || soap_body.tag_name().namespace() != root.tag_name().namespace()
        {
            return None;
        }
        only_element(soap_body)?
    } else {
        root
    };
    let ns = inner.tag_name().namespace();
    if ns.is_some_and(|ns| ns != NAMESPACE) {
        return None;
    }
    let operation = match inner.tag_name().name() {
        "CreateRecord" => WriteOperation::Create,
        "UpdateRecord" => WriteOperation::Update,
        _ => return None,
    };

    let mut fields = Vec::new();
    let mut unreadable = usize::from(!is_container(inner));
    let mut seen = std::collections::HashSet::new();
    for child in inner.children().filter(|n| n.is_element()) {
        if child.tag_name().namespace() != ns {
            unreadable += 1;
            continue;
        }
        let name = child.tag_name().name();
        if ![
            "gameid",
            "secretKey",
            "loginTicket",
            "tableid",
            "recordid",
            "values",
        ]
        .contains(&name)
            || !seen.insert(name)
        {
            unreadable += 1;
        }
    }
    if let Some(values) = single_child_ns(inner, ns, "values") {
        unreadable += usize::from(!is_container(values));
        let mut names = std::collections::HashSet::new();
        for entry in values.children().filter(|n| n.is_element()) {
            match parse_write_field(entry, ns) {
                Some(field) => {
                    let first = names.insert(field.name.clone());
                    if retain_duplicates || first {
                        fields.push(field);
                    } else {
                        unreadable += 1;
                    }
                }
                None => unreadable += 1,
            }
        }
    }
    fn read_scalar(
        inner: roxmltree::Node<'_, '_>,
        ns: Option<&str>,
        name: &str,
        unreadable: &mut usize,
    ) -> Option<String> {
        let node = single_child_ns(inner, ns, name)?;
        match scalar_text(node) {
            Some(value) => Some(value.to_owned()),
            None => {
                *unreadable += 1;
                None
            }
        }
    }
    fn read_parsed<T: std::str::FromStr>(
        inner: roxmltree::Node<'_, '_>,
        ns: Option<&str>,
        name: &str,
        unreadable: &mut usize,
    ) -> Option<T> {
        let text = read_scalar(inner, ns, name, unreadable)?;
        match text.trim().parse() {
            Ok(id) => Some(id),
            Err(_) => {
                *unreadable += 1;
                None
            }
        }
    }
    let game_id = read_parsed(inner, ns, "gameid", &mut unreadable);
    let secret_key = read_scalar(inner, ns, "secretKey", &mut unreadable);
    let login_ticket = read_scalar(inner, ns, "loginTicket", &mut unreadable);
    let table_id =
        read_scalar(inner, ns, "tableid", &mut unreadable).map(|text| text.trim().to_owned());
    let record_id = read_parsed(inner, ns, "recordid", &mut unreadable);

    Some(WriteRequest {
        operation,
        game_id,
        secret_key,
        login_ticket,
        table_id,
        record_id,
        fields,
        unreadable,
    })
}

fn parse_write_field(entry: roxmltree::Node<'_, '_>, ns: Option<&str>) -> Option<WriteField> {
    if entry.tag_name().name() != "RecordField"
        || entry.tag_name().namespace() != ns
        || !is_container(entry)
    {
        return None;
    }
    let mut children = entry.children().filter(|n| n.is_element());
    let (Some(first), Some(second), None) = (children.next(), children.next(), children.next())
    else {
        return None;
    };
    if first.tag_name().namespace() != ns || second.tag_name().namespace() != ns {
        return None;
    }
    let (name_node, value) = match (first.tag_name().name(), second.tag_name().name()) {
        ("name", other) if other != "name" => (first, second),
        (other, "name") if other != "name" => (second, first),
        _ => return None,
    };
    let name = scalar_text(name_node)?;
    if name.trim().is_empty() {
        return None;
    }
    let typed = if value.tag_name().name() == "value" {
        let typed = only_element(value)?;
        if typed.tag_name().namespace() != ns {
            return None;
        }
        typed
    } else {
        value
    };
    let encoding = typed.tag_name().name();
    if !VALUE_ENCODINGS.contains(&encoding) {
        return None;
    }
    let text = if typed.children().any(|n| n.is_element()) {
        let inner_val = only_element(typed)?;
        if inner_val.tag_name().name() != "value" || inner_val.tag_name().namespace() != ns {
            return None;
        }
        scalar_text(inner_val)?.to_owned()
    } else {
        scalar_text(typed)?.to_owned()
    };
    Some(WriteField {
        name: name.trim().to_owned(),
        encoding: encoding.to_owned(),
        text,
    })
}

/// Build the answer to a `CreateRecord`.
///
/// The client reads `recordid` from it and keeps the value for later updates;
/// a missing one is a parse error on its side (`0x00acd584`-`0x00acd5b8`), so
/// the id is not optional.
pub fn build_create_response(record_id: u32) -> String {
    result_envelope(
        WriteOperation::Create.element(),
        RESULT_SUCCESS,
        &serialize_with_root("recordid", &record_id),
    )
}

/// Build the answer to an `UpdateRecord`.
pub fn build_update_response() -> String {
    result_envelope(WriteOperation::Update.element(), RESULT_SUCCESS, "")
}

/// Build a non-success answer to a write.
pub fn build_write_status(operation: WriteOperation, status: &str) -> String {
    result_envelope(operation.element(), status, "")
}

fn compact_valid_base64(input: &str) -> Option<String> {
    use base64::Engine as _;
    if !input.is_ascii() {
        return None;
    }
    let compacted: String = input.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    base64::engine::general_purpose::STANDARD
        .decode(&compacted)
        .ok()?;
    Some(compacted)
}

#[cfg(test)]
mod tests;

pub fn is_storage_post(raw: &[u8]) -> bool {
    http::request_line_target(raw, "POST") == Some("/SakeStorageServer/StorageServer.asmx")
}
