//! Shared strict XML Serde deserializer, quick-xml serializer, and hex helpers
//! for SOAP protocol codecs.

use quick_xml::se::{QuoteLevel, Serializer};
use roxmltree::Node;
use serde::Serialize;
use serde::de::{self, Deserialize, DeserializeSeed, MapAccess, SeqAccess, Visitor};

pub(crate) const SOAP_ENVELOPE_NS: &str = "http://schemas.xmlsoap.org/soap/envelope/";

/// Newtype struct name recognized by [`StrictNodeDeserializer`] to hand back
/// the raw XML source slice (`&'de str`) of the element verbatim.
pub(crate) const RAW_ELEMENT_MARKER: &str = "$gamespy_raw_xml_element";

/// Containers carry child elements and formatting whitespace only. Refuse
/// attributes such as `xsi:nil` and mixed text rather than dropping their meaning.
pub(crate) fn is_container(node: Node<'_, '_>) -> bool {
    node.attributes().len() == 0
        && !node
            .children()
            .any(|n| n.is_text() && !n.text().unwrap_or("").trim().is_empty())
}

/// Require a container node with exactly one child element.
pub(crate) fn only_element<'a, 'input>(node: Node<'a, 'input>) -> Option<Node<'a, 'input>> {
    if !is_container(node) {
        return None;
    }
    let mut children = node.children().filter(Node::is_element);
    let child = children.next()?;
    children.next().is_none().then_some(child)
}

/// Unwrap a strict SOAP 1.1 `<Envelope><Body><op>` into `<op>`.
pub(crate) fn soap_envelope_op<'a, 'input>(root: Node<'a, 'input>) -> Option<Node<'a, 'input>> {
    if !root.has_tag_name((SOAP_ENVELOPE_NS, "Envelope")) {
        return None;
    }
    let body = only_element(root)?;
    if !body.has_tag_name((SOAP_ENVELOPE_NS, "Body")) {
        return None;
    }
    only_element(body)
}

/// Unwrap a SOAP 1.1 `<Envelope><Body><op>` if `root` is a SOAP envelope, or
/// return `root` directly when it is already a bare operation element.
pub(crate) fn soap_or_bare_op<'a, 'input>(root: Node<'a, 'input>) -> Option<Node<'a, 'input>> {
    if root.has_tag_name((SOAP_ENVELOPE_NS, "Envelope")) {
        soap_envelope_op(root)
    } else {
        Some(root)
    }
}

/// Return the sole child element with local `name` and exact `namespace`.
pub(crate) fn single_child_ns<'a, 'input>(
    node: Node<'a, 'input>,
    namespace: Option<&str>,
    name: &str,
) -> Option<Node<'a, 'input>> {
    let mut found = node.children().filter(|n| {
        n.is_element() && n.tag_name().namespace() == namespace && n.tag_name().name() == name
    });
    let child = found.next()?;
    found.next().is_none().then_some(child)
}

/// Extract strict scalar text: no attributes, no child elements, no comments or
/// processing instructions, and at most one text node.
pub(crate) fn scalar_text<'a>(node: Node<'a, '_>) -> Option<&'a str> {
    if node.attributes().len() != 0
        || node.children().any(|n| !n.is_text())
        || node.children().filter(|n| n.is_text()).count() > 1
    {
        return None;
    }
    Some(node.text().unwrap_or(""))
}

/// Typed, redacted error returned by [`deserialize_node`].
/// Never embeds untrusted XML values or credentials.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum XmlDeError {
    #[error("invalid XML container")]
    InvalidContainer,
    #[error("invalid XML namespace")]
    InvalidNamespace,
    #[error("unexpected XML field")]
    UnexpectedField,
    #[error("duplicate XML field `{0}`")]
    DuplicateField(&'static str),
    #[error("missing XML field `{0}`")]
    MissingField(&'static str),
    #[error("invalid XML field `{0}`")]
    InvalidField(String),
    #[error("invalid integer field `{0}`")]
    InvalidInteger(String),
    #[error("field `{0}` exceeds maximum length")]
    FieldTooLong(String),
    #[error("string exceeds maximum length")]
    StringTooLong,
    #[error("list exceeds maximum item count")]
    TooManyItems,
    #[error("duplicate list item")]
    DuplicateItem,
    #[error("invalid proof")]
    InvalidProof,
    #[error("invalid XML value")]
    Custom,
}

impl XmlDeError {
    /// Encode a structured error signal through `serde::de::Error::custom`
    /// without leaking untrusted values.
    pub(crate) fn custom_code<E: de::Error>(code: &str) -> E {
        E::custom(code)
    }

    pub(crate) fn invalid_field<E: de::Error>(name: &'static str) -> E {
        E::custom(format_args!("@invalid_field:{name}"))
    }
}

/// Resolve a dynamic field name against a compile-time allowlist so error types
/// carrying `&'static str` never leak untrusted XML tag names.
pub(crate) fn static_field_name(
    name: &str,
    known: &[&'static str],
    fallback: &'static str,
) -> &'static str {
    known
        .iter()
        .copied()
        .find(|&k| k == name)
        .unwrap_or(fallback)
}

impl de::Error for XmlDeError {
    fn custom<T: std::fmt::Display>(msg: T) -> Self {
        let text = msg.to_string();
        if let Some(field) = text.strip_prefix("@invalid_field:") {
            Self::InvalidField(field.to_owned())
        } else if let Some(field) = text.strip_prefix("@invalid_int:") {
            Self::InvalidInteger(field.to_owned())
        } else if let Some(field) = text.strip_prefix("@field_too_long:") {
            Self::FieldTooLong(field.to_owned())
        } else {
            match text.as_str() {
                "@string_too_long" => Self::StringTooLong,
                "@too_many_items" => Self::TooManyItems,
                "@duplicate_item" => Self::DuplicateItem,
                "@invalid_proof" => Self::InvalidProof,
                _ => Self::Custom,
            }
        }
    }

    fn missing_field(field: &'static str) -> Self {
        Self::MissingField(field)
    }

    fn duplicate_field(field: &'static str) -> Self {
        Self::DuplicateField(field)
    }

    fn unknown_field(_field: &str, _expected: &'static [&'static str]) -> Self {
        Self::UnexpectedField
    }
}

/// Parse a strict XML scalar without allocating a `String` for decoded text.
pub(crate) fn parse_scalar<'de, D, T, E, F>(deserializer: D, parse: F) -> Result<T, D::Error>
where
    D: de::Deserializer<'de>,
    E: std::fmt::Display,
    F: FnOnce(&str) -> Result<T, E>,
{
    struct ScalarVisitor<T, E, F>(std::marker::PhantomData<(T, E)>, F);
    impl<'de, T, E, F> Visitor<'de> for ScalarVisitor<T, E, F>
    where
        E: std::fmt::Display,
        F: FnOnce(&str) -> Result<T, E>,
    {
        type Value = T;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("XML scalar text")
        }
        fn visit_str<DE: de::Error>(self, v: &str) -> Result<Self::Value, DE> {
            (self.1)(v).map_err(DE::custom)
        }
    }
    deserializer.deserialize_str(ScalarVisitor(std::marker::PhantomData, parse))
}

/// Deserialize a strict SOAP XML container element using `serde::Deserialize`.
///
/// Enforces:
/// - `is_container` on container nodes (no attributes, no mixed non-whitespace text)
/// - exact `expected_ns` on every direct child element
/// - `scalar_text` on leaf scalar nodes (no attributes, child elements, comments, or PIs)
/// - `#[serde(deny_unknown_fields)]` and duplicate-field rejection via Serde
pub(crate) fn deserialize_node<'doc, 'de: 'doc, T: Deserialize<'de>>(
    source: &'de str,
    node: Node<'doc, 'de>,
    expected_ns: Option<&'doc str>,
) -> Result<T, XmlDeError> {
    T::deserialize(StrictNodeDeserializer {
        source,
        node,
        expected_ns,
        field_name: None,
    })
}

/// Zero-copy raw XML source slice of an element (used for retaining unverified
/// `<certificate>...</certificate>` fragments verbatim).
pub(crate) struct RawXmlElement<'a>(pub(crate) &'a str);

impl<'de: 'a, 'a> Deserialize<'de> for RawXmlElement<'a> {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct RawVisitor;
        impl<'de> Visitor<'de> for RawVisitor {
            type Value = RawXmlElement<'de>;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("raw XML element slice")
            }

            fn visit_newtype_struct<D: de::Deserializer<'de>>(
                self,
                deserializer: D,
            ) -> Result<Self::Value, D::Error> {
                let raw = <&'de str>::deserialize(deserializer)?;
                Ok(RawXmlElement(raw))
            }
        }
        deserializer.deserialize_newtype_struct(RAW_ELEMENT_MARKER, RawVisitor)
    }
}

/// Strict `serde::Deserializer` backed by a `roxmltree::Node`.
#[derive(Clone, Copy)]
struct StrictNodeDeserializer<'doc, 'de> {
    source: &'de str,
    node: Node<'doc, 'de>,
    expected_ns: Option<&'doc str>,
    field_name: Option<&'doc str>,
}

impl<'doc, 'de: 'doc> StrictNodeDeserializer<'doc, 'de> {
    fn scalar(&self) -> Result<&'doc str, XmlDeError> {
        scalar_text(self.node).ok_or_else(|| {
            XmlDeError::InvalidField(self.field_name.unwrap_or("element").to_owned())
        })
    }

    fn require_container(&self) -> Result<(), XmlDeError> {
        if is_container(self.node) {
            Ok(())
        } else if let Some(field) = self.field_name {
            Err(XmlDeError::InvalidField(field.to_owned()))
        } else {
            Err(XmlDeError::InvalidContainer)
        }
    }
}

impl<'doc, 'de: 'doc> de::Deserializer<'de> for StrictNodeDeserializer<'doc, 'de> {
    type Error = XmlDeError;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_str(self.scalar()?)
    }

    fn deserialize_str<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_str(self.scalar()?)
    }

    fn deserialize_string<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_str(self.scalar()?)
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        // Presence of an XML element (even self-closing `<x/>`) always maps to
        // `Some(...)`; absent fields use `#[serde(default)]` to become `None`.
        visitor.visit_some(self)
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        if name == RAW_ELEMENT_MARKER {
            let raw = &self.source[self.node.range()];
            return visitor
                .visit_newtype_struct(de::value::BorrowedStrDeserializer::<XmlDeError>::new(raw));
        }
        // Any other newtype struct name identifies an expected repeated child
        // element tag inside a container (e.g., `"int"` inside `<ownerids>` or
        // `"string"` inside `<fields>`).
        self.require_container()?;
        visitor.visit_newtype_struct(XmlListDeserializer {
            source: self.source,
            node: self.node,
            expected_ns: self.expected_ns,
            item_tag: name,
            field_name: self.field_name,
        })
    }

    fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.require_container()?;
        let children = self.node.children().filter(Node::is_element);
        let result = visitor.visit_map(ChildMapAccess {
            source: self.source,
            children,
            expected_ns: self.expected_ns,
            pending: None,
        });
        match (self.field_name, result) {
            (
                Some(parent),
                Err(
                    XmlDeError::InvalidNamespace
                    | XmlDeError::UnexpectedField
                    | XmlDeError::DuplicateField(_),
                ),
            ) => Err(XmlDeError::InvalidField(parent.to_owned())),
            (_, other) => other,
        }
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.deserialize_map(visitor)
    }

    fn deserialize_ignored_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_unit()
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char
        bytes byte_buf unit unit_struct seq tuple tuple_struct enum identifier
    }
}

struct ChildMapAccess<'doc, 'de, I> {
    source: &'de str,
    children: I,
    expected_ns: Option<&'doc str>,
    pending: Option<Node<'doc, 'de>>,
}

impl<'doc, 'de: 'doc, I: Iterator<Item = Node<'doc, 'de>>> MapAccess<'de>
    for ChildMapAccess<'doc, 'de, I>
{
    type Error = XmlDeError;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, Self::Error> {
        let Some(child) = self.children.next() else {
            return Ok(None);
        };
        if child.tag_name().namespace() != self.expected_ns {
            return Err(XmlDeError::InvalidNamespace);
        }
        let name = child.tag_name().name();
        self.pending = Some(child);
        seed.deserialize(de::value::StrDeserializer::<XmlDeError>::new(name))
            .map(Some)
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> Result<V::Value, Self::Error> {
        let child = self.pending.take().ok_or(XmlDeError::InvalidContainer)?;
        seed.deserialize(StrictNodeDeserializer {
            source: self.source,
            node: child,
            expected_ns: self.expected_ns,
            field_name: Some(child.tag_name().name()),
        })
    }
}

struct XmlListDeserializer<'doc, 'de> {
    source: &'de str,
    node: Node<'doc, 'de>,
    expected_ns: Option<&'doc str>,
    item_tag: &'static str,
    field_name: Option<&'doc str>,
}

impl<'doc, 'de: 'doc> de::Deserializer<'de> for XmlListDeserializer<'doc, 'de> {
    type Error = XmlDeError;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.deserialize_seq(visitor)
    }

    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        let children = self.node.children().filter(Node::is_element);
        visitor.visit_seq(ChildSeqAccess {
            source: self.source,
            children,
            expected_ns: self.expected_ns,
            item_tag: self.item_tag,
            field_name: self.field_name,
        })
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf option unit unit_struct newtype_struct tuple
        tuple_struct map struct enum identifier ignored_any
    }
}

struct ChildSeqAccess<'doc, 'de, I> {
    source: &'de str,
    children: I,
    expected_ns: Option<&'doc str>,
    item_tag: &'static str,
    field_name: Option<&'doc str>,
}

impl<'doc, 'de: 'doc, I: Iterator<Item = Node<'doc, 'de>>> SeqAccess<'de>
    for ChildSeqAccess<'doc, 'de, I>
{
    type Error = XmlDeError;

    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, Self::Error> {
        let Some(child) = self.children.next() else {
            return Ok(None);
        };
        if child.tag_name().namespace() != self.expected_ns
            || child.tag_name().name() != self.item_tag
        {
            return Err(XmlDeError::InvalidField(
                self.field_name.unwrap_or(self.item_tag).to_owned(),
            ));
        }
        seed.deserialize(StrictNodeDeserializer {
            source: self.source,
            node: child,
            expected_ns: self.expected_ns,
            field_name: self.field_name,
        })
        .map(Some)
    }
}

/// Serialize a `serde::Serialize` value as XML with an explicit root tag name,
/// full SGML/XML escaping (`<`, `>`, `&`, `"`, `'`), and expanded empty elements
/// (`<tag></tag>` rather than `<tag/>`).
pub(crate) fn serialize_with_root<T: Serialize>(root: &str, value: &T) -> String {
    let mut out = String::new();
    let mut ser = Serializer::with_root(&mut out, Some(root)).expect("valid static XML root tag");
    ser.expand_empty_elements(true);
    ser.set_quote_level(QuoteLevel::Full);
    value
        .serialize(ser)
        .expect("in-memory XML serialization cannot fail");
    out
}

pub(crate) fn decode_hex_vec(value: &str, max_bytes: usize) -> Option<Vec<u8>> {
    if value.is_empty() || value.len() > max_bytes * 2 {
        return None;
    }
    base16ct::mixed::decode_vec(value).ok()
}

pub(crate) fn decode_hex_fixed<const N: usize>(value: &str) -> Option<[u8; N]> {
    if value.len() != N * 2 {
        return None;
    }
    let mut bytes = [0u8; N];
    base16ct::mixed::decode(value, &mut bytes).ok()?;
    Some(bytes)
}
