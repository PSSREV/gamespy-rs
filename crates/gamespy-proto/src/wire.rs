//! Internal binary cursor and strict ASCII integer parsing helpers.

/// Slice-advancing big/little-endian binary reader.
pub(crate) struct ByteReader<'a> {
    remaining: &'a [u8],
}

impl<'a> ByteReader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self { remaining: bytes }
    }

    #[cfg(feature = "soap")]
    pub(crate) fn is_empty(&self) -> bool {
        self.remaining.is_empty()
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
        let (&first, tail) = self.remaining.split_first()?;
        self.remaining = tail;
        Some(first)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (&chunk, tail) = self.remaining.split_first_chunk::<N>()?;
        self.remaining = tail;
        Some(chunk)
    }

    #[cfg(feature = "soap")]
    pub(crate) fn be_u16(&mut self) -> Option<u16> {
        self.array::<2>().map(u16::from_be_bytes)
    }

    pub(crate) fn be_u32(&mut self) -> Option<u32> {
        self.array::<4>().map(u32::from_be_bytes)
    }

    pub(crate) fn le_u32(&mut self) -> Option<u32> {
        self.array::<4>().map(u32::from_le_bytes)
    }
}

/// Parse a non-empty string consisting strictly of ASCII digits (`0..=9`).
pub(crate) fn parse_ascii_digits<T: std::str::FromStr>(raw: &str) -> Option<T> {
    (!raw.is_empty() && raw.bytes().all(|b| b.is_ascii_digit()))
        .then(|| raw.parse().ok())
        .flatten()
}
