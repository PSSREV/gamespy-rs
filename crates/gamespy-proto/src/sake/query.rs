//! Strict read codecs. Query text is owned after XML entity decoding.
use super::{NAMESPACE, RESULT_SUCCESS, result_envelope};
use crate::wire::parse_ascii_digits;
use crate::xml::{ChildError, collect_children, is_container, scalar_text, soap_or_bare_op};
use roxmltree::Node;

pub const MAX_QUERY_BYTES: usize = 64 * 1024;
pub const MAX_QUERY_STRING_BYTES: usize = 4096;
pub const MAX_QUERY_LIST_ITEMS: usize = 256;

/// Errors contain field names, never credentials or query contents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueryError {
    TooLarge,
    MalformedXml,
    InvalidEnvelope,
    InvalidNamespace,
    UnsupportedOperation,
    UnexpectedField,
    DuplicateField,
    MissingField(&'static str),
    InvalidField(&'static str),
    StringTooLong,
    TooManyItems,
    DuplicateItem,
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
/// No filter grammar, sorting or table catalog is implemented by the codec.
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

/// Typed dispatch for read methods on the existing storage endpoint.
#[derive(Clone, PartialEq, Eq)]
pub enum ReadRequest {
    Search(SearchQuery),
    Count(CountRequest),
}

pub fn parse_my_records(body: &str) -> Result<MyRecordsQuery, QueryError> {
    if body.len() > MAX_QUERY_BYTES {
        return Err(QueryError::TooLarge);
    }
    let document = roxmltree::Document::parse(body).map_err(|_| QueryError::MalformedXml)?;
    let op = soap_or_bare_op(document.root_element()).ok_or(QueryError::InvalidEnvelope)?;
    if op.tag_name().namespace() != Some(NAMESPACE) {
        return Err(QueryError::InvalidNamespace);
    }
    if op.tag_name().name() != "GetMyRecords" {
        return Err(QueryError::UnsupportedOperation);
    }
    if !is_container(op) {
        return Err(QueryError::InvalidEnvelope);
    }
    const FIELDS: [&str; 6] = [
        "gameid",
        "secretKey",
        "loginTicket",
        "tableid",
        "fields",
        "cacheFlag",
    ];
    let slots = collect_children::<6>(op, Some(NAMESPACE), &FIELDS).map_err(|err| match err {
        ChildError::InvalidNamespace => QueryError::InvalidNamespace,
        ChildError::UnexpectedField => QueryError::UnexpectedField,
        ChildError::DuplicateField => QueryError::DuplicateField,
    })?;
    let opt = |index: usize| slots[index].map(|n| text(n, FIELDS[index])).transpose();
    let req = |index: usize| opt(index)?.ok_or(QueryError::MissingField(FIELDS[index]));
    let cache_flag = opt(5)?
        .map(|s| match s.trim() {
            "0" => Ok(false),
            "1" => Ok(true),
            _ => Err(QueryError::InvalidField("cacheFlag")),
        })
        .transpose()?;
    Ok(MyRecordsQuery {
        game_id: number(&req(0)?, "gameid")?,
        secret_key: req(1)?,
        login_ticket: req(2)?,
        table_id: req(3)?,
        fields: list(slots[4], "fields", "string")?,
        cache_flag,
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

/// Accept a SOAP 1.1 envelope or a namespaced operation element. DTDs,
/// ambiguous operations, foreign fields, mixed content and nil are rejected.
/// Nonnegative SDK integers are limited to i32::MAX; cacheFlag is 0 or 1.
pub fn parse_read(body: &str) -> Result<ReadRequest, QueryError> {
    if body.len() > MAX_QUERY_BYTES {
        return Err(QueryError::TooLarge);
    }
    let document = roxmltree::Document::parse(body).map_err(|_| QueryError::MalformedXml)?;
    let op = soap_or_bare_op(document.root_element()).ok_or(QueryError::InvalidEnvelope)?;
    if op.tag_name().namespace() != Some(NAMESPACE) {
        return Err(QueryError::InvalidNamespace);
    }
    let search = match op.tag_name().name() {
        "SearchForRecords" => true,
        "GetRecordCount" => false,
        _ => return Err(QueryError::UnsupportedOperation),
    };
    if !is_container(op) {
        return Err(QueryError::InvalidEnvelope);
    }
    const FIELDS: [&str; 13] = [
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
    ];
    let allowed = if search { &FIELDS[..] } else { &FIELDS[..6] };
    let slots = collect_children::<13>(op, Some(NAMESPACE), allowed).map_err(|err| match err {
        ChildError::InvalidNamespace => QueryError::InvalidNamespace,
        ChildError::UnexpectedField => QueryError::UnexpectedField,
        ChildError::DuplicateField => QueryError::DuplicateField,
    })?;
    let opt = |index: usize| slots[index].map(|n| text(n, FIELDS[index])).transpose();
    let req = |index: usize| opt(index)?.ok_or(QueryError::MissingField(FIELDS[index]));
    let common = QueryCommon {
        game_id: number(&req(0)?, "gameid")?,
        secret_key: req(1)?,
        login_ticket: req(2)?,
        table_id: req(3)?,
        filter: opt(4)?,
        cache_flag: opt(5)?
            .map(|s| match s.trim() {
                "0" => Ok(false),
                "1" => Ok(true),
                _ => Err(QueryError::InvalidField("cacheFlag")),
            })
            .transpose()?,
    };
    if !search {
        return Ok(ReadRequest::Count(CountRequest { common }));
    }
    let integer = |index: usize| opt(index)?.map(|s| number(&s, FIELDS[index])).transpose();
    let owner_ids = list(slots[9], "ownerids", "int")?
        .map(|items| {
            let mut seen = std::collections::HashSet::with_capacity(items.len());
            let mut ids = Vec::with_capacity(items.len());
            for item in &items {
                let id = number(item, "ownerids")?;
                if !seen.insert(id) {
                    return Err(QueryError::DuplicateItem);
                }
                ids.push(id);
            }
            Ok(ids)
        })
        .transpose()?;
    Ok(ReadRequest::Search(SearchQuery {
        common,
        sort: opt(6)?,
        target_filter: opt(7)?,
        surrounding: integer(8)?,
        owner_ids,
        fields: list(slots[10], "fields", "string")?,
        offset: integer(11)?,
        max: integer(12)?,
    }))
}

fn text(node: Node<'_, '_>, name: &'static str) -> Result<String, QueryError> {
    let value = scalar_text(node).ok_or(QueryError::InvalidField(name))?;
    if value.len() > MAX_QUERY_STRING_BYTES {
        return Err(QueryError::StringTooLong);
    }
    Ok(value.to_owned())
}

fn number(value: &str, name: &'static str) -> Result<u32, QueryError> {
    parse_ascii_digits::<i32>(value.trim())
        .and_then(|n| u32::try_from(n).ok())
        .ok_or(QueryError::InvalidField(name))
}

fn list(
    container: Option<Node<'_, '_>>,
    name: &'static str,
    item: &str,
) -> Result<Option<Vec<String>>, QueryError> {
    let Some(container) = container else {
        return Ok(None);
    };
    if !is_container(container) {
        return Err(QueryError::InvalidField(name));
    }
    let mut values = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for child in container.children().filter(Node::is_element) {
        if values.len() == MAX_QUERY_LIST_ITEMS {
            return Err(QueryError::TooManyItems);
        }
        if !child.has_tag_name((NAMESPACE, item)) {
            return Err(QueryError::InvalidField(name));
        }
        let value = text(child, name)?;
        if !seen.insert(value.clone()) {
            return Err(QueryError::DuplicateItem);
        }
        values.push(value);
    }
    Ok(Some(values))
}

/// Count is a nonnegative SDK signed 32-bit integer. Zero is successful.
pub fn build_count_response(count: u32) -> Result<String, QueryError> {
    if count > i32::MAX as u32 {
        return Err(QueryError::InvalidField("count"));
    }
    Ok(result_envelope(
        "GetRecordCount",
        RESULT_SUCCESS,
        &format!("<count>{count}</count>"),
    ))
}

/// Refuse a count without inventing a value. Success requires a count.
pub fn build_count_status(status: &str) -> Result<String, QueryError> {
    if status == RESULT_SUCCESS || status.is_empty() {
        return Err(QueryError::InvalidField("status"));
    }
    Ok(result_envelope("GetRecordCount", status, ""))
}
