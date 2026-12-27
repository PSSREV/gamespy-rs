//! Shared strict XML and hex helpers for SOAP protocol codecs.

use roxmltree::Node;

pub(crate) const SOAP_ENVELOPE_NS: &str = "http://schemas.xmlsoap.org/soap/envelope/";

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ChildError {
    InvalidNamespace,
    UnexpectedField,
    DuplicateField,
}

/// Validate every direct child element of `parent` against `expected_ns` and
/// `allowed` (rejecting foreign namespaces, unexpected names, and duplicates)
/// in a single pass with zero heap allocations, returning matched nodes at the
/// index of their name in `allowed`.
pub(crate) fn collect_children<'a, 'input, const N: usize>(
    parent: Node<'a, 'input>,
    expected_ns: Option<&str>,
    allowed: &[&str],
) -> Result<[Option<Node<'a, 'input>>; N], ChildError> {
    debug_assert!(allowed.len() <= N);
    let mut slots = [None; N];
    for child in parent.children().filter(Node::is_element) {
        if child.tag_name().namespace() != expected_ns {
            return Err(ChildError::InvalidNamespace);
        }
        let Some(index) = allowed
            .iter()
            .position(|&name| name == child.tag_name().name())
        else {
            return Err(ChildError::UnexpectedField);
        };
        if slots[index].replace(child).is_some() {
            return Err(ChildError::DuplicateField);
        }
    }
    Ok(slots)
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

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn hex_byte(pair: &[u8; 2]) -> Option<u8> {
    Some(hex_nibble(pair[0])? * 16 + hex_nibble(pair[1])?)
}

pub(crate) fn decode_hex_vec(value: &str, max_bytes: usize) -> Option<Vec<u8>> {
    if value.is_empty() || value.len() > max_bytes * 2 || !value.len().is_multiple_of(2) {
        return None;
    }
    value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(hex_byte)
        .collect()
}

pub(crate) fn decode_hex_fixed<const N: usize>(value: &str) -> Option<[u8; N]> {
    if value.len() != N * 2 {
        return None;
    }
    let mut bytes = [0u8; N];
    for (out, pair) in bytes.iter_mut().zip(value.as_bytes().as_chunks::<2>().0) {
        *out = hex_byte(pair)?;
    }
    Some(bytes)
}
