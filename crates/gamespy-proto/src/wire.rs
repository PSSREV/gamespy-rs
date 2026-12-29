//! Internal binary cursor and strict ASCII integer parsing helpers.

use bytes::Buf;

/// Slice-advancing big/little-endian binary reader backed by [`bytes::Buf`].
pub(crate) struct ByteReader<'a> {
    remaining: &'a [u8],
}

impl<'a> ByteReader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self { remaining: bytes }
    }

    #[cfg(feature = "soap")]
    pub(crate) fn is_empty(&self) -> bool {
        !self.remaining.has_remaining()
    }

    pub(crate) fn rest(&self) -> &'a [u8] {
        self.remaining
    }

    pub(crate) fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.remaining.split_at_checked(len)?;
        self.remaining = tail;
        Some(head)
    }

    pub(crate) fn byte(&mut self) -> Option<u8> {
        self.remaining.try_get_u8().ok()
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        let mut out = [0u8; N];
        self.remaining.try_copy_to_slice(&mut out).ok()?;
        Some(out)
    }

    #[cfg(feature = "soap")]
    pub(crate) fn be_u16(&mut self) -> Option<u16> {
        self.remaining.try_get_u16().ok()
    }

    pub(crate) fn be_u32(&mut self) -> Option<u32> {
        self.remaining.try_get_u32().ok()
    }

    pub(crate) fn le_u32(&mut self) -> Option<u32> {
        self.remaining.try_get_u32_le().ok()
    }
}

/// Parse a non-empty string consisting strictly of ASCII digits (`0..=9`).
pub(crate) fn parse_ascii_digits<T: std::str::FromStr>(raw: &str) -> Option<T> {
    (!raw.is_empty() && raw.bytes().all(|b| b.is_ascii_digit()))
        .then(|| raw.parse().ok())
        .flatten()
}
