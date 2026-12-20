//! Strict read codecs. Query text is owned after XML entity decoding.
use super::{NAMESPACE, envelope, http};
use crate::xml::{SOAP_ENVELOPE_NS, is_container, only_element as xml_only_element, scalar_text, single_child_ns};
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

/// Typed dispatch for read methods on the existing storage endpoint.
#[derive(Clone, PartialEq, Eq)]
pub enum ReadRequest {
    Search(SearchQuery),
    Count(CountRequest),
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
    let root = document.root_element();
    let op = if root.has_tag_name((SOAP_ENVELOPE_NS, "Envelope")) {
        let soap_body = only_element(root)?;
        if !soap_body.has_tag_name((SOAP_ENVELOPE_NS, "Body")) {
            return Err(QueryError::InvalidEnvelope);
        }
        only_element(soap_body)?
    } else {
        root
    };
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
    let mut seen = std::collections::HashSet::new();
    for field in op.children().filter(Node::is_element) {
        if field.tag_name().namespace() != Some(NAMESPACE) {
            return Err(QueryError::InvalidNamespace);
        }
        let name = field.tag_name().name();
        if !seen.insert(name) {
            return Err(QueryError::DuplicateField);
        }
        if ![
            "gameid",
            "secretKey",
            "loginTicket",
            "tableid",
            "filter",
            "cacheFlag",
        ]
        .contains(&name)
            && !(search
                && [
                    "sort",
                    "targetfilter",
                    "surrounding",
                    "ownerids",
                    "fields",
                    "offset",
                    "max",
                ]
                .contains(&name))
        {
            return Err(QueryError::UnexpectedField);
        }
    }
    let common = QueryCommon {
        game_id: number(&required(op, "gameid")?, "gameid")?,
        secret_key: required(op, "secretKey")?,
        login_ticket: required(op, "loginTicket")?,
        table_id: required(op, "tableid")?,
        filter: optional(op, "filter")?,
        cache_flag: optional(op, "cacheFlag")?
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
    let integer = |name| optional(op, name)?.map(|s| number(&s, name)).transpose();
    let owner_ids = list(op, "ownerids", "int")?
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
        sort: optional(op, "sort")?,
        target_filter: optional(op, "targetfilter")?,
        surrounding: integer("surrounding")?,
        owner_ids,
        fields: list(op, "fields", "string")?,
        offset: integer("offset")?,
        max: integer("max")?,
    }))
}

fn only_element<'a, 'input>(node: Node<'a, 'input>) -> Result<Node<'a, 'input>, QueryError> {
    xml_only_element(node).ok_or(QueryError::InvalidEnvelope)
}

fn optional(node: Node<'_, '_>, name: &'static str) -> Result<Option<String>, QueryError> {
    single_child_ns(node, Some(NAMESPACE), name)
        .map(|n| text(n, name))
        .transpose()
}

fn required(node: Node<'_, '_>, name: &'static str) -> Result<String, QueryError> {
    optional(node, name)?.ok_or(QueryError::MissingField(name))
}

fn text(node: Node<'_, '_>, name: &'static str) -> Result<String, QueryError> {
    let value = scalar_text(node).ok_or(QueryError::InvalidField(name))?;
    if value.len() > MAX_QUERY_STRING_BYTES {
        return Err(QueryError::StringTooLong);
    }
    Ok(value.to_owned())
}

fn number(value: &str, name: &'static str) -> Result<u32, QueryError> {
    let trimmed = value.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(QueryError::InvalidField(name));
    }
    trimmed
        .parse::<i32>()
        .ok()
        .and_then(|n| u32::try_from(n).ok())
        .ok_or(QueryError::InvalidField(name))
}

fn list(
    node: Node<'_, '_>,
    name: &'static str,
    item: &str,
) -> Result<Option<Vec<String>>, QueryError> {
    let Some(container) = single_child_ns(node, Some(NAMESPACE), name) else {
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
    Ok(envelope(
        "GetRecordCount",
        &format!("<GetRecordCountResult>Success</GetRecordCountResult><count>{count}</count>"),
    ))
}

/// Refuse a count without inventing a value. Success requires a count.
pub fn build_count_status(status: &str) -> Result<String, QueryError> {
    if status == super::RESULT_SUCCESS || status.is_empty() {
        return Err(QueryError::InvalidField("status"));
    }
    Ok(envelope(
        "GetRecordCount",
        &format!(
            "<GetRecordCountResult>{}</GetRecordCountResult>",
            http::escape_xml(status)
        ),
    ))
}
