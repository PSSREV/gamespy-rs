//! Strict read codecs. Query text is owned after XML entity decoding.

use super::{NAMESPACE, RESULT_SUCCESS, result_envelope};
use crate::wire::parse_ascii_digits;
use crate::xml::{
    XmlDeError, deserialize_node, parse_scalar, serialize_with_root, soap_or_bare_op,
    static_field_name,
};
use serde::Deserialize;
use serde::de::{self, Deserializer, SeqAccess, Visitor};

pub const MAX_QUERY_BYTES: usize = 64 * 1024;
pub const MAX_QUERY_STRING_BYTES: usize = 4096;
pub const MAX_QUERY_LIST_ITEMS: usize = 256;

/// Errors contain field names, never credentials or query contents.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum QueryError {
    #[error("SAKE query exceeds maximum size")]
    TooLarge,
    #[error("malformed SAKE query XML")]
    MalformedXml,
    #[error("invalid SAKE SOAP envelope")]
    InvalidEnvelope,
    #[error("invalid SAKE XML namespace")]
    InvalidNamespace,
    #[error("unsupported SAKE operation")]
    UnsupportedOperation,
    #[error("unexpected field in SAKE query")]
    UnexpectedField,
    #[error("duplicate field in SAKE query")]
    DuplicateField,
    #[error("missing required SAKE field `{0}`")]
    MissingField(&'static str),
    #[error("invalid SAKE field `{0}`")]
    InvalidField(&'static str),
    #[error("SAKE string field exceeds maximum length")]
    StringTooLong,
    #[error("SAKE list exceeds maximum item count")]
    TooManyItems,
    #[error("duplicate item in SAKE list")]
    DuplicateItem,
}

const KNOWN_FIELDS: &[&str] = &[
    "gameid",
    "secretKey",
    "loginTicket",
    "tableid",
    "filter",
    "cacheFlag",
    "sort",
    "targetfilter",
    "surrounding",
    "ownerids",
    "fields",
    "offset",
    "max",
    "recordid",
    "rating",
];

impl From<XmlDeError> for QueryError {
    fn from(err: XmlDeError) -> Self {
        match err {
            XmlDeError::InvalidContainer => Self::InvalidEnvelope,
            XmlDeError::InvalidNamespace => Self::InvalidNamespace,
            XmlDeError::UnexpectedField => Self::UnexpectedField,
            XmlDeError::DuplicateField(_) => Self::DuplicateField,
            XmlDeError::MissingField(name) => Self::MissingField(name),
            XmlDeError::InvalidField(name) | XmlDeError::InvalidInteger(name) => {
                Self::InvalidField(static_field_name(&name, KNOWN_FIELDS, "field"))
            }
            XmlDeError::StringTooLong | XmlDeError::FieldTooLong(_) => Self::StringTooLong,
            XmlDeError::TooManyItems => Self::TooManyItems,
            XmlDeError::DuplicateItem => Self::DuplicateItem,
            XmlDeError::InvalidProof | XmlDeError::Custom => Self::InvalidField("field"),
        }
    }
}

/// Required fields shared by read operations. Empty strings are preserved;
/// the application must validate title, ticket, table and authorization.
/// Deliberately no Debug implementation: this contains credentials.
#[derive(Clone, PartialEq, Eq)]
pub struct QueryCommon {
    pub game_id: u32,
    pub secret_key: String,
    pub login_ticket: String,
    pub table_id: String,
    pub filter: Option<String>,
    pub cache_flag: Option<bool>,
}

/// Lossless read intent, separate from the legacy borrowed SearchRequest.
/// Strings are decoded and owned; absent and present-empty controls differ.
/// Table catalog and authorization are supplied by the application; generic
/// filter/sort parsing is in the sibling `filter` module.
#[derive(Clone, PartialEq, Eq)]
pub struct SearchQuery {
    pub common: QueryCommon,
    pub sort: Option<String>,
    /// Selects a row within the sorted filtered population. It must not be
    /// substituted for owner_ids, which restricts the population itself.
    pub target_filter: Option<String>,
    pub surrounding: Option<u32>,
    pub owner_ids: Option<Vec<u32>>,
    pub fields: Option<Vec<String>>,
    pub offset: Option<u32>,
    pub max: Option<u32>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct CountRequest {
    pub common: QueryCommon,
}

/// Lossless `GetMyRecords` read intent.
/// Deliberately no `Debug` implementation: contains credentials.
#[derive(Clone, PartialEq, Eq)]
pub struct MyRecordsQuery {
    pub game_id: u32,
    pub secret_key: String,
    pub login_ticket: String,
    pub table_id: String,
    pub fields: Option<Vec<String>>,
    pub cache_flag: Option<bool>,
}

/// Lossless `GetRandomRecords` read intent.
/// Deliberately no `Debug` implementation: contains credentials.
#[derive(Clone, PartialEq, Eq)]
pub struct RandomRecordsQuery {
    pub common: QueryCommon,
    pub fields: Option<Vec<String>>,
    pub max: Option<u32>,
}

/// Lossless `DeleteRecord` mutation request.
/// Deliberately no `Debug` implementation: contains credentials.
#[derive(Clone, PartialEq, Eq)]
pub struct DeleteRecordRequest {
    pub game_id: u32,
    pub secret_key: String,
    pub login_ticket: String,
    pub table_id: String,
    pub record_id: u32,
}

/// Lossless `RateRecord` mutation request.
/// Deliberately no `Debug` implementation: contains credentials.
#[derive(Clone, PartialEq, Eq)]
pub struct RateRecordRequest {
    pub game_id: u32,
    pub secret_key: String,
    pub login_ticket: String,
    pub table_id: String,
    pub record_id: u32,
    pub rating: u8,
}

/// Typed dispatch for read methods on the existing storage endpoint.
#[derive(Clone, PartialEq, Eq)]
pub enum ReadRequest {
    Search(SearchQuery),
    Count(CountRequest),
}

fn bounded_str<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    parse_scalar(deserializer, |value| {
        if value.len() > MAX_QUERY_STRING_BYTES {
            return Err("@string_too_long");
        }
        Ok(value.to_owned())
    })
}

fn opt_bounded_str<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<String>, D::Error> {
    bounded_str(deserializer).map(Some)
}

fn parse_sdk_u32(raw: &str) -> Option<u32> {
    parse_ascii_digits::<i32>(raw.trim()).and_then(|n| u32::try_from(n).ok())
}

fn sdk_u32_field<'de, D: Deserializer<'de>>(
    deserializer: D,
    name: &'static str,
) -> Result<u32, D::Error> {
    let value = bounded_str(deserializer)?;
    parse_sdk_u32(&value).ok_or_else(|| XmlDeError::invalid_field(name))
}

fn de_game_id<'de, D: Deserializer<'de>>(d: D) -> Result<u32, D::Error> {
    sdk_u32_field(d, "gameid")
}
fn de_record_id<'de, D: Deserializer<'de>>(d: D) -> Result<u32, D::Error> {
    sdk_u32_field(d, "recordid")
}
fn de_opt_surrounding<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u32>, D::Error> {
    sdk_u32_field(d, "surrounding").map(Some)
}
fn de_opt_offset<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u32>, D::Error> {
    sdk_u32_field(d, "offset").map(Some)
}
fn de_opt_max<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u32>, D::Error> {
    sdk_u32_field(d, "max").map(Some)
}

fn de_rating<'de, D: Deserializer<'de>>(d: D) -> Result<u8, D::Error> {
    let value = bounded_str(d)?;
    parse_ascii_digits::<u8>(value.trim()).ok_or_else(|| XmlDeError::invalid_field("rating"))
}

fn de_opt_cache_flag<'de, D: Deserializer<'de>>(d: D) -> Result<Option<bool>, D::Error> {
    let value = bounded_str(d)?;
    match value.trim() {
        "0" => Ok(Some(false)),
        "1" => Ok(Some(true)),
        _ => Err(XmlDeError::invalid_field("cacheFlag")),
    }
}

fn deserialize_unique_list<'de, D, T, F>(deserializer: D, parse_item: F) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Eq + std::hash::Hash + Clone,
    F: Fn(&str) -> Result<T, &'static str>,
{
    struct ListVisitor<T, F>(std::marker::PhantomData<T>, F);
    impl<'de, T, F> Visitor<'de> for ListVisitor<T, F>
    where
        T: Eq + std::hash::Hash + Clone,
        F: Fn(&str) -> Result<T, &'static str>,
    {
        type Value = Vec<T>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("bounded list of unique XML elements")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut values = Vec::new();
            let mut seen = std::collections::HashSet::new();
            while let Some(raw) = seq.next_element::<String>()? {
                if values.len() == MAX_QUERY_LIST_ITEMS {
                    return Err(XmlDeError::custom_code("@too_many_items"));
                }
                if raw.len() > MAX_QUERY_STRING_BYTES {
                    return Err(XmlDeError::custom_code("@string_too_long"));
                }
                let item = (self.1)(&raw).map_err(XmlDeError::invalid_field)?;
                if !seen.insert(item.clone()) {
                    return Err(XmlDeError::custom_code("@duplicate_item"));
                }
                values.push(item);
            }
            Ok(values)
        }
    }
    deserializer.deserialize_seq(ListVisitor(std::marker::PhantomData, parse_item))
}

fn de_string_items<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    deserialize_unique_list(d, |raw| Ok(raw.to_owned()))
}

fn de_owner_id_items<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u32>, D::Error> {
    deserialize_unique_list(d, |raw| parse_sdk_u32(raw).ok_or("ownerids"))
}

#[derive(Deserialize)]
#[serde(rename = "string")]
struct StringItems(#[serde(deserialize_with = "de_string_items")] Vec<String>);

#[derive(Deserialize)]
#[serde(rename = "int")]
struct OwnerIdItems(#[serde(deserialize_with = "de_owner_id_items")] Vec<u32>);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireMyRecords {
    #[serde(rename = "gameid", deserialize_with = "de_game_id")]
    game_id: u32,
    #[serde(rename = "secretKey", deserialize_with = "bounded_str")]
    secret_key: String,
    #[serde(rename = "loginTicket", deserialize_with = "bounded_str")]
    login_ticket: String,
    #[serde(rename = "tableid", deserialize_with = "bounded_str")]
    table_id: String,
    #[serde(default)]
    fields: Option<StringItems>,
    #[serde(default, rename = "cacheFlag", deserialize_with = "de_opt_cache_flag")]
    cache_flag: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireRandomRecords {
    #[serde(rename = "gameid", deserialize_with = "de_game_id")]
    game_id: u32,
    #[serde(rename = "secretKey", deserialize_with = "bounded_str")]
    secret_key: String,
    #[serde(rename = "loginTicket", deserialize_with = "bounded_str")]
    login_ticket: String,
    #[serde(rename = "tableid", deserialize_with = "bounded_str")]
    table_id: String,
    #[serde(default, deserialize_with = "opt_bounded_str")]
    filter: Option<String>,
    #[serde(default, rename = "cacheFlag", deserialize_with = "de_opt_cache_flag")]
    cache_flag: Option<bool>,
    #[serde(default)]
    fields: Option<StringItems>,
    #[serde(default, deserialize_with = "de_opt_max")]
    max: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireDeleteRecord {
    #[serde(rename = "gameid", deserialize_with = "de_game_id")]
    game_id: u32,
    #[serde(rename = "secretKey", deserialize_with = "bounded_str")]
    secret_key: String,
    #[serde(rename = "loginTicket", deserialize_with = "bounded_str")]
    login_ticket: String,
    #[serde(rename = "tableid", deserialize_with = "bounded_str")]
    table_id: String,
    #[serde(rename = "recordid", deserialize_with = "de_record_id")]
    record_id: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireRateRecord {
    #[serde(rename = "gameid", deserialize_with = "de_game_id")]
    game_id: u32,
    #[serde(rename = "secretKey", deserialize_with = "bounded_str")]
    secret_key: String,
    #[serde(rename = "loginTicket", deserialize_with = "bounded_str")]
    login_ticket: String,
    #[serde(rename = "tableid", deserialize_with = "bounded_str")]
    table_id: String,
    #[serde(rename = "recordid", deserialize_with = "de_record_id")]
    record_id: u32,
    #[serde(deserialize_with = "de_rating")]
    rating: u8,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireCount {
    #[serde(rename = "gameid", deserialize_with = "de_game_id")]
    game_id: u32,
    #[serde(rename = "secretKey", deserialize_with = "bounded_str")]
    secret_key: String,
    #[serde(rename = "loginTicket", deserialize_with = "bounded_str")]
    login_ticket: String,
    #[serde(rename = "tableid", deserialize_with = "bounded_str")]
    table_id: String,
    #[serde(default, deserialize_with = "opt_bounded_str")]
    filter: Option<String>,
    #[serde(default, rename = "cacheFlag", deserialize_with = "de_opt_cache_flag")]
    cache_flag: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireSearch {
    #[serde(rename = "gameid", deserialize_with = "de_game_id")]
    game_id: u32,
    #[serde(rename = "secretKey", deserialize_with = "bounded_str")]
    secret_key: String,
    #[serde(rename = "loginTicket", deserialize_with = "bounded_str")]
    login_ticket: String,
    #[serde(rename = "tableid", deserialize_with = "bounded_str")]
    table_id: String,
    #[serde(default, deserialize_with = "opt_bounded_str")]
    filter: Option<String>,
    #[serde(default, rename = "cacheFlag", deserialize_with = "de_opt_cache_flag")]
    cache_flag: Option<bool>,
    #[serde(default, deserialize_with = "opt_bounded_str")]
    sort: Option<String>,
    #[serde(default, rename = "targetfilter", deserialize_with = "opt_bounded_str")]
    target_filter: Option<String>,
    #[serde(default, deserialize_with = "de_opt_surrounding")]
    surrounding: Option<u32>,
    #[serde(default, rename = "ownerids")]
    owner_ids: Option<OwnerIdItems>,
    #[serde(default)]
    fields: Option<StringItems>,
    #[serde(default, deserialize_with = "de_opt_offset")]
    offset: Option<u32>,
    #[serde(default, deserialize_with = "de_opt_max")]
    max: Option<u32>,
}

fn parse_sake_op<'a, T>(
    body: &'a str,
    parse: impl FnOnce(&str, roxmltree::Node<'_, 'a>) -> Result<T, QueryError>,
) -> Result<T, QueryError> {
    if body.len() > MAX_QUERY_BYTES {
        return Err(QueryError::TooLarge);
    }
    let document = roxmltree::Document::parse(body).map_err(|_| QueryError::MalformedXml)?;
    let op = soap_or_bare_op(document.root_element()).ok_or(QueryError::InvalidEnvelope)?;
    if op.tag_name().namespace() != Some(NAMESPACE) {
        return Err(QueryError::InvalidNamespace);
    }
    parse(op.tag_name().name(), op)
}

fn parse_named_op<T: de::DeserializeOwned>(body: &str, expected: &str) -> Result<T, QueryError> {
    parse_sake_op(body, |name, op| {
        if name != expected {
            return Err(QueryError::UnsupportedOperation);
        }
        deserialize_node(body, op, Some(NAMESPACE)).map_err(QueryError::from)
    })
}

pub fn parse_my_records(body: &str) -> Result<MyRecordsQuery, QueryError> {
    let wire: WireMyRecords = parse_named_op(body, "GetMyRecords")?;
    Ok(MyRecordsQuery {
        game_id: wire.game_id,
        secret_key: wire.secret_key,
        login_ticket: wire.login_ticket,
        table_id: wire.table_id,
        fields: wire.fields.map(|items| items.0),
        cache_flag: wire.cache_flag,
    })
}

pub fn parse_search_strict(body: &str) -> Result<SearchQuery, QueryError> {
    match parse_read(body)? {
        ReadRequest::Search(request) => Ok(request),
        _ => Err(QueryError::UnsupportedOperation),
    }
}

pub fn parse_count(body: &str) -> Result<CountRequest, QueryError> {
    match parse_read(body)? {
        ReadRequest::Count(request) => Ok(request),
        _ => Err(QueryError::UnsupportedOperation),
    }
}

pub fn parse_random_records(body: &str) -> Result<RandomRecordsQuery, QueryError> {
    let wire: WireRandomRecords = parse_named_op(body, "GetRandomRecords")?;
    Ok(RandomRecordsQuery {
        common: QueryCommon {
            game_id: wire.game_id,
            secret_key: wire.secret_key,
            login_ticket: wire.login_ticket,
            table_id: wire.table_id,
            filter: wire.filter,
            cache_flag: wire.cache_flag,
        },
        fields: wire.fields.map(|items| items.0),
        max: wire.max,
    })
}

pub fn parse_delete_record(body: &str) -> Result<DeleteRecordRequest, QueryError> {
    let wire: WireDeleteRecord = parse_named_op(body, "DeleteRecord")?;
    Ok(DeleteRecordRequest {
        game_id: wire.game_id,
        secret_key: wire.secret_key,
        login_ticket: wire.login_ticket,
        table_id: wire.table_id,
        record_id: wire.record_id,
    })
}

pub fn parse_rate_record(body: &str) -> Result<RateRecordRequest, QueryError> {
    let wire: WireRateRecord = parse_named_op(body, "RateRecord")?;
    Ok(RateRecordRequest {
        game_id: wire.game_id,
        secret_key: wire.secret_key,
        login_ticket: wire.login_ticket,
        table_id: wire.table_id,
        record_id: wire.record_id,
        rating: wire.rating,
    })
}

/// Accept a SOAP 1.1 envelope or a namespaced operation element. DTDs,
/// ambiguous operations, foreign fields, mixed content and nil are rejected.
/// Nonnegative SDK integers are limited to i32::MAX; cacheFlag is 0 or 1.
pub fn parse_read(body: &str) -> Result<ReadRequest, QueryError> {
    parse_sake_op(body, |name, op| match name {
        "SearchForRecords" => {
            let wire: WireSearch = deserialize_node(body, op, Some(NAMESPACE))?;
            Ok(ReadRequest::Search(SearchQuery {
                common: QueryCommon {
                    game_id: wire.game_id,
                    secret_key: wire.secret_key,
                    login_ticket: wire.login_ticket,
                    table_id: wire.table_id,
                    filter: wire.filter,
                    cache_flag: wire.cache_flag,
                },
                sort: wire.sort,
                target_filter: wire.target_filter,
                surrounding: wire.surrounding,
                owner_ids: wire.owner_ids.map(|items| items.0),
                fields: wire.fields.map(|items| items.0),
                offset: wire.offset,
                max: wire.max,
            }))
        }
        "GetRecordCount" => {
            let wire: WireCount = deserialize_node(body, op, Some(NAMESPACE))?;
            Ok(ReadRequest::Count(CountRequest {
                common: QueryCommon {
                    game_id: wire.game_id,
                    secret_key: wire.secret_key,
                    login_ticket: wire.login_ticket,
                    table_id: wire.table_id,
                    filter: wire.filter,
                    cache_flag: wire.cache_flag,
                },
            }))
        }
        _ => Err(QueryError::UnsupportedOperation),
    })
}

/// Count is a nonnegative SDK signed 32-bit integer. Zero is successful.
pub fn build_count_response(count: u32) -> Result<String, QueryError> {
    if count > i32::MAX as u32 {
        return Err(QueryError::InvalidField("count"));
    }
    Ok(result_envelope(
        "GetRecordCount",
        RESULT_SUCCESS,
        &serialize_with_root("count", &count),
    ))
}

/// Refuse a count without inventing a value. Success requires a count.
pub fn build_count_status(status: &str) -> Result<String, QueryError> {
    if status == RESULT_SUCCESS || status.is_empty() {
        return Err(QueryError::InvalidField("status"));
    }
    Ok(result_envelope("GetRecordCount", status, ""))
}
