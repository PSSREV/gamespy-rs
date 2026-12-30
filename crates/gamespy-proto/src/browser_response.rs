//! Browser response.

use crate::browser_crypt::{self, Cipher, KEY_LEN};
use crate::browser_filter::FieldLookup;
use crate::qr2::FieldValue;

/// Bytes of header block 1 between the two length bytes.
pub const BLOCK1_LEN: usize = 2;

/// What those two bytes **are**: the backend game flags.
///
/// Not padding and not the server's free choice. The client reads them out of
/// the crypt header and keeps them (`+0x9d4`), and the referenced SDK's
/// `sb_internal.h` defines their bits there — `QR2_USE_QUERY_CHALLENGE 128`,
/// commented *"backend query flags (set in hbmaster, don't change)"* — which
/// change how the client queries **game hosts**, not this service.
///
/// Sending random bytes here therefore sets flags at random: a client would
/// take roughly half of all replies as an instruction to use query challenges
/// against hosts. Zero is the value that asks for nothing, and the only one
/// this project has evidence for.
pub const NO_BACKEND_GAME_FLAGS: [u8; BLOCK1_LEN] = [0, 0];

/// `QR2_USE_QUERY_CHALLENGE`, the one backend game flag the SDK names.
///
/// Set it in `block1`'s first byte only if the deployment means it; this
/// crate never sets it.
pub const QR2_USE_QUERY_CHALLENGE: u8 = 128;

/// The port value that diverts the client to a message string instead of a
/// server list (`0x00aebfc4`).
pub const MESSAGE_STRING_PORT: u16 = 0xFFFF;

/// The five bytes that end a server list: a zero flags byte, so the entry
/// parser computes its minimum five-byte size, followed by an all-ones
/// address.
///
/// **This is the one byte-level assumption left in this module.** State 4's
/// handling of a `-1` parse result is read from the client, but the branch
/// inside `0x00aeb904` that produces `-1` (`0x00aebaf0`) is not. If a console
/// ignores an otherwise well-formed reply, re-check this constant first.
pub const LIST_TERMINATOR: [u8; 5] = [0x00, 0xFF, 0xFF, 0xFF, 0xFF];

/// A reply carrying no servers: the peer's address, no records, no key names,
/// and the terminator.
///
/// `peer_ip` is the client's public address as this service sees it, which is
/// what the client keeps to recognise its own NAT mapping. `query_port` must
/// not be [`MESSAGE_STRING_PORT`].
pub fn empty_list_payload(peer_ip: [u8; 4], query_port: u16) -> Vec<u8> {
    let mut payload = Vec::with_capacity(13);
    payload.extend_from_slice(&peer_ip);
    payload.extend_from_slice(&query_port.to_be_bytes());
    payload.push(0); // no 8-byte records
    payload.push(0); // no key names
    payload.extend_from_slice(&LIST_TERMINATOR);
    payload
}

/// Flags bit meaning "this host accepts unsolicited direct UDP connections"
/// (`UNSOLICITED_UDP_FLAG` in `sb_internal.h`, checked by
/// `SBServerDirectConnect`). Carries no extra bytes.
pub const ENTRY_UNSOLICITED_UDP: u8 = 0x01;

/// Flags bit meaning "a four-byte private IPv4 address follows the public
/// address/port" (`PRIVATE_IP_FLAG` in `sb_internal.h`, `0x00aeb544`).
pub const ENTRY_HAS_PRIVATE_IP: u8 = 0x02;

/// Flags bit meaning "this host supports GameSpy NAT negotiation"
/// (`CONNECT_NEGOTIATE_FLAG` in `sb_internal.h`). Carries no extra bytes.
pub const ENTRY_CONNECT_NEGOTIATE: u8 = 0x04;

/// Flags bit meaning "a two-byte private port follows the private address"
/// (`NONSTANDARD_PRIVATE_PORT_FLAG` in `sb_internal.h`, `0x00aeb544`).
pub const ENTRY_HAS_PRIVATE_PORT: u8 = 0x20;

/// Flags bit meaning "this entry carries one value per declared key"
/// (`0x00aeb9a8`).
pub const ENTRY_HAS_KEYS: u8 = 0x40;

/// Optional NAT-traversal and private-endpoint metadata for a listed server
/// entry (`sb_internal.h` / `sb_serverlist.c:ParseServer`).
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct EntryNat {
    /// Set [`ENTRY_UNSOLICITED_UDP`] (`0x01`) when the host accepts direct
    /// unsolicited UDP connections (e.g., explicitly announced `natneg=0`).
    pub unsolicited_udp: bool,
    /// Set [`ENTRY_CONNECT_NEGOTIATE`] (`0x04`) when the host advertised
    /// `natneg=1`.
    pub connect_negotiate: bool,
    /// When `Some`, sets [`ENTRY_HAS_PRIVATE_IP`] (`0x02`) and encodes the
    /// host's LAN IPv4 address after the public address/port so same-NAT
    /// clients see `SBServerHasPrivateAddress() == SBTrue`.
    pub private_ip: Option<[u8; 4]>,
    /// When `Some` alongside `private_ip`, sets [`ENTRY_HAS_PRIVATE_PORT`]
    /// (`0x20`) and encodes the host's private port in big-endian order.
    pub private_port: Option<u16>,
}

impl EntryNat {
    /// Additional flags bits implied by this metadata.
    pub const fn flags(self) -> u8 {
        let mut flags = 0u8;
        if self.unsolicited_udp {
            flags |= ENTRY_UNSOLICITED_UDP;
        }
        if self.connect_negotiate {
            flags |= ENTRY_CONNECT_NEGOTIATE;
        }
        if self.private_ip.is_some() {
            flags |= ENTRY_HAS_PRIVATE_IP;
            if self.private_port.is_some() {
                flags |= ENTRY_HAS_PRIVATE_PORT;
            }
        }
        flags
    }

    const fn wire_len(self) -> usize {
        if self.private_ip.is_some() {
            if self.private_port.is_some() { 6 } else { 4 }
        } else {
            0
        }
    }

    fn write_fields(self, out: &mut Vec<u8>) {
        if let Some(ip) = self.private_ip {
            out.extend_from_slice(&ip);
            if let Some(port) = self.private_port {
                out.extend_from_slice(&port.to_be_bytes());
            }
        }
    }
}

/// Marks a type-0 value as a literal NUL-terminated string rather than an
/// index into the state-3 value table (`0x00aeba68`).
pub const VALUE_LITERAL: u8 = 0xFF;

/// Key type meaning "string": the value is an index byte or a literal
/// (`0x00aeba50`-`0x00aebab8`).
pub const KEY_TYPE_STRING: u8 = 0;

/// One hosted session as a list reply presents it.
pub struct ListedServer<'a> {
    /// The address the client is told to reach this host at.
    pub address: [u8; 4],
    /// The port the client should use for this host.
    ///
    /// `None` makes the client fall back to the query port in the reply
    /// header (`0x00aec870`), which is **not** the host's game port — a real
    /// console consequently asked the master about `192.0.2.220:6500` instead
    /// of its actual `7777`. Set this whenever the host's port is known.
    pub port: Option<u16>,
    /// One value per key passed to [`list_payload`], in the same order.
    pub values: &'a [String],
}

/// A reply carrying real sessions.
///
/// `keys` are the key names to declare, which should be the names the
/// request asked for; every key is declared as [`KEY_TYPE_STRING`] and every
/// value is sent as a literal, so no state-3 value table is needed and
/// nothing has to agree with the client about numeric widths.
///
/// Entries use [`ENTRY_HAS_KEYS`] and, when a server's port is supplied,
/// [`ENTRY_HAS_PORT`]. No other optional address fields are emitted.
///
/// Returns `None` rather than truncating when the result cannot be
/// described: more than 255 keys or values, a value containing a NUL, or a
/// server whose value count does not match `keys`.
pub fn list_payload(
    peer_ip: [u8; 4],
    query_port: u16,
    keys: &[&str],
    servers: &[ListedServer<'_>],
) -> Option<Vec<u8>> {
    list_payload_iter(
        peer_ip,
        query_port,
        keys,
        servers.iter().map(|server| (server, EntryNat::default())),
    )
}

/// Like [`list_payload`], but also encodes each server's [`EntryNat`] flags
/// (`CONNECT_NEGOTIATE_FLAG`, `PRIVATE_IP_FLAG`, `NONSTANDARD_PRIVATE_PORT_FLAG`)
/// and optional private IP/port fields in the order `ParseServer` reads them.
pub fn list_payload_with_nat(
    peer_ip: [u8; 4],
    query_port: u16,
    keys: &[&str],
    servers: &[(ListedServer<'_>, EntryNat)],
) -> Option<Vec<u8>> {
    list_payload_iter(
        peer_ip,
        query_port,
        keys,
        servers.iter().map(|(server, nat)| (server, *nat)),
    )
}

fn write_entry_header(
    out: &mut Vec<u8>,
    extra_flags: u8,
    address: [u8; 4],
    port: Option<u16>,
    nat: EntryNat,
) {
    let mut flags = nat.flags() | extra_flags;
    if port.is_some() {
        flags |= ENTRY_HAS_PORT;
    }
    out.push(flags);
    out.extend_from_slice(&address);
    // The port precedes every other optional field: 0x00aeb544 advances past
    // it before testing 0x02, 0x20 and 0x08.
    if let Some(port) = port {
        out.extend_from_slice(&port.to_be_bytes());
    }
    nat.write_fields(out);
}

fn build_list_payload(
    peer_ip: [u8; 4],
    query_port: u16,
    keys: &[&str],
    write_entries: impl FnOnce(&mut Vec<u8>) -> Option<()>,
) -> Option<Vec<u8>> {
    if query_port == MESSAGE_STRING_PORT
        || keys.len() > u8::MAX as usize
        || keys
            .iter()
            .any(|key| key.is_empty() || key.as_bytes().contains(&0))
    {
        return None;
    }

    let mut payload = Vec::new();
    payload.extend_from_slice(&peer_ip);
    payload.extend_from_slice(&query_port.to_be_bytes());

    // State 2: the key list.
    payload.push(keys.len() as u8);
    for key in keys {
        payload.push(KEY_TYPE_STRING);
        payload.extend_from_slice(key.as_bytes());
        payload.push(0);
    }

    // State 3: no value table, because every value is sent literally.
    payload.push(0);

    // State 4: one entry per session, then the terminator.
    write_entries(&mut payload)?;
    payload.extend_from_slice(&LIST_TERMINATOR);
    Some(payload)
}

fn list_payload_iter<'a>(
    peer_ip: [u8; 4],
    query_port: u16,
    keys: &[&str],
    servers: impl Iterator<Item = (&'a ListedServer<'a>, EntryNat)>,
) -> Option<Vec<u8>> {
    build_list_payload(peer_ip, query_port, keys, |payload| {
        for (server, nat) in servers {
            if server.values.len() != keys.len() {
                return None;
            }
            write_entry_header(payload, ENTRY_HAS_KEYS, server.address, server.port, nat);
            for value in server.values {
                if value.as_bytes().contains(&0) {
                    return None;
                }
                payload.push(VALUE_LITERAL);
                payload.extend_from_slice(value.as_bytes());
                payload.push(0);
            }
        }
        Some(())
    })
}

/// One hosted session backed by typed QR2 fields for zero-allocation list encoding.
pub struct ListedFields<'a, F> {
    pub address: [u8; 4],
    pub port: Option<u16>,
    pub nat: EntryNat,
    pub fields: &'a F,
}

/// Like [`list_payload_with_nat`], encoding each server directly from typed
/// QR2 fields without materializing intermediate value strings.
pub fn list_payload_from_fields<F: FieldLookup>(
    peer_ip: [u8; 4],
    query_port: u16,
    keys: &[&str],
    servers: &[ListedFields<'_, F>],
) -> Option<Vec<u8>> {
    build_list_payload(peer_ip, query_port, keys, |payload| {
        for server in servers {
            write_entry_header(
                payload,
                ENTRY_HAS_KEYS,
                server.address,
                server.port,
                server.nat,
            );
            for key in keys {
                payload.push(VALUE_LITERAL);
                if server
                    .fields
                    .with_field(key, |value| {
                        if value.contains_nul() {
                            return false;
                        }
                        value.write_wire(payload);
                        true
                    })
                    .is_some_and(|ok| !ok)
                {
                    return None;
                }
                payload.push(0);
            }
        }
        Some(())
    })
}

/// A reply that takes the client's **message-string** branch instead of the
/// list branch: the port field is [`MESSAGE_STRING_PORT`], after which the
/// client scans a NUL-terminated string (`0x00aebfcc`-`0x00aebfe8`), copies it
/// (`0x00aec038`), fires its notification with code 5 (`0x00aec044`) and ends
/// at state 5 (`0x00aec0ac`).
///
/// This exists as a **diagnostic**, not as a service feature. It exercises
/// decryption and state 1 only, and produces a client-visible outcome that
/// differs from the list branch — so it tells us whether the cipher is right
/// independently of anything the list staging does. If a console reacts to
/// this but not to an empty list, the cipher is correct and the fault is
/// downstream.
pub fn message_payload(peer_ip: [u8; 4], message: &str) -> Option<Vec<u8>> {
    if message.is_empty() || message.len() > 200 || message.bytes().any(|byte| byte == 0) {
        return None;
    }
    let mut payload = Vec::with_capacity(6 + message.len() + 1);
    payload.extend_from_slice(&peer_ip);
    payload.extend_from_slice(&MESSAGE_STRING_PORT.to_be_bytes());
    payload.extend_from_slice(message.as_bytes());
    payload.push(0);
    Some(payload)
}

/// Wrap a payload in the header the client's decoder expects and encrypt it
/// with the key derived from `challenge` and the title secret.
///
/// `block2` is the key salt and nothing else: the client uses it only to
/// derive the key, so random is the sensible choice there. `block1` is **not**
/// the server's choice — it is the backend game flags the client keeps and
/// acts on; see [`NO_BACKEND_GAME_FLAGS`]. Returns `None` for an empty
/// secret, or a `block2` longer than a length byte can describe.
pub fn encode(
    challenge: [u8; KEY_LEN],
    secret: &[u8],
    block1: [u8; BLOCK1_LEN],
    block2: &[u8],
    payload: &[u8],
) -> Option<Vec<u8>> {
    encode_streaming(challenge, secret, block1, block2, payload).map(|(out, _)| out)
}

/// Like [`encode`], but hand the cipher back so later messages on the same
/// connection continue the same keystream.
///
/// This matters because the client decrypts the connection as a **stream**:
/// after the list it may ask for more (a server-info request, see
/// [`server_info_message`]), and the answer is decrypted with the cipher
/// state the list left behind. Sealing a second message with a fresh cipher
/// would produce bytes the client cannot read — the same class of mistake as
/// getting the feedback direction wrong, and just as invisible to a test that
/// only re-encrypts.
pub fn encode_streaming(
    challenge: [u8; KEY_LEN],
    secret: &[u8],
    block1: [u8; BLOCK1_LEN],
    block2: &[u8],
    payload: &[u8],
) -> Option<(Vec<u8>, Cipher)> {
    if block2.len() > u8::MAX as usize {
        return None;
    }
    let key = browser_crypt::derive_key(challenge, secret, block2)?;
    let mut cipher = Cipher::new(&key)?;

    // len1 counts both length bytes plus block1, because the client computes
    // `len1 = (byte0 ^ 0xEC) + 2` and reads the second length at `len1 - 1`,
    // leaving `len1 - 2` bytes (`1..len1 - 1`) for block1.
    let len1 = (BLOCK1_LEN + 2) as u8;
    let (len1_byte, len2_byte) = browser_crypt::header_length_bytes(len1, block2.len() as u8);

    let mut out = Vec::with_capacity(1 + BLOCK1_LEN + 1 + block2.len() + payload.len());
    out.push(len1_byte);
    out.extend_from_slice(&block1);
    out.push(len2_byte);
    out.extend_from_slice(block2);

    let payload_start = out.len();
    out.extend_from_slice(payload);
    cipher.apply(&mut out[payload_start..]);
    Some((out, cipher))
}

/// Flags bit meaning "a two-byte port follows the address"
/// (`0x00aeb960`, `0x00aeb544`).
pub const ENTRY_HAS_PORT: u8 = 0x10;

/// Flags bit meaning "a block of `key\0value\0` pairs, terminated by an
/// empty key, follows everything else in this entry".
///
/// This is the client's **non-advertised data**: the keys it did not ask for
/// in its list request and therefore has no declared slot for. Read from
/// `0x00aeb4e0`: the entry's flags are stored at `server+0x15`
/// (`0x00ae9248`) and the SDK's own state byte at `server+0x14`
/// (`0x00ae925c`). Parsing the declared-key values ORs `0x01` into that
/// state byte — "has basic keys" — at `0x00aeb7ec`. Only this bit's block,
/// stored pair by pair through `0x00ae8580` and ended by an empty key
/// (`0x00aeb808`-`0x00aeb868`), ORs `0x02` — "has full keys" — at
/// `0x00aeb87c`. An entry with neither `0x40` nor `0x80` **clears** both
/// bits again (`0x00aeb898`).
///
/// That matters because `TGUISceneAutomatch`'s `VerifyServer` state
/// (TGENGINE export 40022) calls
/// `GameInterface.QueryNonAdvertisedData(result, 1)` and will not advance to
/// `Joining` until its search-complete delegate fires. A reply that declares
/// only the requested fields leaves the server on basic keys forever, so the
/// automatch dialog never leaves the screen — which is what a console did
/// against this server on 2026-10-30.
pub const ENTRY_HAS_FULL_RULES: u8 = 0x80;

/// Push-message type carrying one server's full details, which is what a
/// client's server-info request is answered with.
///
/// Read from the client's post-list dispatcher: messages are framed
/// `length (2, big-endian, counting itself and the type) + type + payload`
/// (`0x00aec558`-`0x00aec588`, with a `0x1000` sanity cap), and type 2 goes
/// to `0x00aec7f8`, which reads flags, a 4-byte address and — only when
/// flags has [`ENTRY_HAS_PORT`] — a port, **falling back to the query port
/// from the reply header otherwise** (`0x00aec870`). It then matches that
/// address against the servers it already knows and parses the rest with
/// `0x00aeb4e0`.
pub const PUSH_SERVER_INFO: u8 = 2;

/// Build a server-info push message.
///
/// The address and port must be the ones the client has for that server, or
/// it will not match its own record: `0x00aec878` looks the server up by
/// exactly these. Values are one per declared key, in key order, encoded as
/// literals the way list entries encode them (`0x00aeb758` tests the same
/// `0xFF` marker).
///
/// `full_rules` are the host's own key/value pairs, sent as the
/// [`ENTRY_HAS_FULL_RULES`] block. They are what satisfies a
/// `QueryNonAdvertisedData` call, so a reply to a server-info request should
/// carry everything the host reported rather than only the declared fields;
/// see that constant for the client code that reads them.
///
/// Returns `None` rather than truncating when the result cannot be
/// described: a value or pair containing a NUL, an empty key (it would
/// terminate the block early), or a message over the client's own `0x1000`
/// frame cap.
pub fn server_info_message(
    address: [u8; 4],
    port: Option<u16>,
    values: &[String],
    full_rules: &[(String, String)],
) -> Option<Vec<u8>> {
    server_info_message_with_nat(address, port, EntryNat::default(), values, full_rules)
}

struct ServerInfoSizer {
    total: usize,
    has_values: bool,
    has_rules: bool,
    valid: bool,
}

impl ServerInfoSizer {
    const MAX_FRAME_BYTES: usize = 0x1000;

    fn new(port: Option<u16>, nat: EntryNat) -> Self {
        // Count the frame before allocating or copying host-supplied strings.
        // The length includes itself, the type, the flags and the address.
        Self {
            total: 3 + 1 + 4 + nat.wire_len() + usize::from(port.is_some()) * 2,
            has_values: false,
            has_rules: false,
            valid: true,
        }
    }

    fn add(&mut self, bytes: usize) -> bool {
        let Some(next) = self.total.checked_add(bytes) else {
            self.valid = false;
            return false;
        };
        if next > Self::MAX_FRAME_BYTES {
            self.valid = false;
            return false;
        }
        self.total = next;
        true
    }

    fn push_value(&mut self, len: usize, has_nul: bool) -> bool {
        if !self.valid || has_nul {
            self.valid = false;
            return false;
        }
        self.has_values = true;
        self.add(len) && self.add(2)
    }

    fn push_rule(&mut self, key: &str, value_len: usize, value_has_nul: bool) -> bool {
        if !self.valid {
            return false;
        }
        if !self.has_rules {
            self.has_rules = true;
            if !self.add(1) {
                return false;
            }
        }
        if key.is_empty() || key.as_bytes().contains(&0) || value_has_nul {
            self.valid = false;
            return false;
        }
        self.add(key.len()) && self.add(value_len) && self.add(2)
    }

    fn finish(
        self,
        address: [u8; 4],
        port: Option<u16>,
        nat: EntryNat,
        write_values: impl FnOnce(&mut Vec<u8>),
        write_rules: impl FnOnce(&mut Vec<u8>),
    ) -> Option<Vec<u8>> {
        if !self.valid {
            return None;
        }
        // Only set `ENTRY_HAS_KEYS` when declared key values are actually
        // encoded. On a `NO_SERVER_LIST` connection the client's `keylist`
        // pointer is `NULL` (freed when the prior list session disconnected),
        // so setting `ENTRY_HAS_KEYS` causes `ParseServer` to dereference
        // `slist->keylist` and crash immediately.
        let mut extra_flags = 0u8;
        if self.has_values {
            extra_flags |= ENTRY_HAS_KEYS;
        }
        if self.has_rules {
            extra_flags |= ENTRY_HAS_FULL_RULES;
        }
        let mut message = Vec::with_capacity(self.total);
        message.extend_from_slice(&(self.total as u16).to_be_bytes());
        message.push(PUSH_SERVER_INFO);
        write_entry_header(&mut message, extra_flags, address, port, nat);
        write_values(&mut message);
        if self.has_rules {
            write_rules(&mut message);
            message.push(0);
        }
        debug_assert_eq!(message.len(), self.total);
        Some(message)
    }
}

/// Like [`server_info_message`], preserving [`EntryNat`] flags and optional
/// private address/port so `ParseServer` does not overwrite them on update.
pub fn server_info_message_with_nat(
    address: [u8; 4],
    port: Option<u16>,
    nat: EntryNat,
    values: &[String],
    full_rules: &[(String, String)],
) -> Option<Vec<u8>> {
    let mut sizer = ServerInfoSizer::new(port, nat);
    for value in values {
        if !sizer.push_value(value.len(), value.as_bytes().contains(&0)) {
            return None;
        }
    }
    for (key, value) in full_rules {
        if !sizer.push_rule(key, value.len(), value.as_bytes().contains(&0)) {
            return None;
        }
    }
    sizer.finish(
        address,
        port,
        nat,
        |message| {
            for value in values {
                message.push(VALUE_LITERAL);
                message.extend_from_slice(value.as_bytes());
                message.push(0);
            }
        },
        |message| {
            for (key, value) in full_rules {
                message.extend_from_slice(key.as_bytes());
                message.push(0);
                message.extend_from_slice(value.as_bytes());
                message.push(0);
            }
        },
    )
}

/// Like [`server_info_message_with_nat`], encoding declared values and full
/// rules directly from typed QR2 fields without intermediate string clones.
pub fn server_info_message_from_fields<F: FieldLookup>(
    address: [u8; 4],
    port: Option<u16>,
    nat: EntryNat,
    declared_keys: &[String],
    fields: &F,
    visit_rules: impl Fn(&mut dyn FnMut(&str, &FieldValue)),
) -> Option<Vec<u8>> {
    let mut sizer = ServerInfoSizer::new(port, nat);
    for key in declared_keys {
        let (len, has_nul) = fields
            .with_field(key, |value| (value.wire_len(), value.contains_nul()))
            .unwrap_or((0, false));
        if !sizer.push_value(len, has_nul) {
            return None;
        }
    }
    visit_rules(&mut |key, value| {
        if !sizer.valid {
            return;
        }
        let _ = sizer.push_rule(key, value.wire_len(), value.contains_nul());
    });
    sizer.finish(
        address,
        port,
        nat,
        |message| {
            for key in declared_keys {
                message.push(VALUE_LITERAL);
                let _ = fields.with_field(key, |value| value.write_wire(message));
                message.push(0);
            }
        },
        |message| {
            visit_rules(&mut |key, value| {
                message.extend_from_slice(key.as_bytes());
                message.push(0);
                value.write_wire(message);
                message.push(0);
            });
        },
    )
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod list_tests;

#[cfg(test)]
mod server_info_tests;
