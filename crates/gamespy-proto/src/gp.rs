//! Gp.

use md5::compute as md5_digest;
use serde::de::{self, DeserializeSeed, MapAccess, Visitor};
use serde::ser::{self, SerializeStruct};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt::Write as _;

pub const CONNECTION_MANAGER_PORT: u16 = crate::ports::GP;
pub const SEARCH_MANAGER_PORT: u16 = 29901;
pub const MESSAGE_END: &[u8] = b"\\final\\";
pub const MAX_MESSAGE_BYTES: usize = 16 * 1024;
pub const MAX_AUTH_TOKEN_BYTES: usize = 255;
pub const MAX_SERVER_CHALLENGE_BYTES: usize = 127;
pub const MAX_USER_CHALLENGE_BYTES: usize = 255;
/// Longest `\nick\` the client can hold: `GP_NICK_LEN` 31, less its
/// terminator.
pub const MAX_NICK_BYTES: usize = 30;

/// Longest `\uniquenick\` the client can hold.
///
/// **Twenty, not thirty.** `GP_UNIQUENICK_LEN` is 21 in the referenced SDK's
/// `gp.h`, against `GP_NICK_LEN` 31 for a display nickname — two different
/// bounds, and this is the smaller one. A longer value is truncated inside
/// the client, where this service cannot see it happen, so it is refused
/// here instead.
pub const MAX_UNIQUE_NICK_BYTES: usize = 20;

/// Longest `\statstring\` or `\locstring\` the client can hold:
/// `GP_STATUS_STRING_LEN` / `GP_LOCATION_STRING_LEN` (256 less terminator).
pub const MAX_STATUS_STRING_BYTES: usize = 255;

/// Longest `\lt\` login ticket the client can hold.
///
/// Its login-response handler copies the value into the connection object at
/// `+0x614` with a bound of `0x19` = 25 bytes (`0x00abf4bc`), so 24
/// characters plus a terminator. A longer one would be truncated inside the
/// client and the service would never know, so it is refused here instead.
pub const MAX_LOGIN_TICKET_BYTES: usize = 24;

/// Lowercase hex MD5, the form every GP proof field uses.
pub fn md5_hex(input: &[u8]) -> String {
    format!("{:x}", md5_digest(input))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum GpError {
    #[error("GP message exceeds maximum length")]
    MessageTooLong,
    #[error("GP message is not properly delimited")]
    NotDelimited,
    #[error("GP message has an odd field count")]
    OddFieldCount,
    #[error("unexpected GP command")]
    UnexpectedCommand,
    #[error("missing required GP field `{0}`")]
    MissingField(&'static str),
    #[error("GP field `{0}` exceeds maximum length")]
    FieldTooLong(&'static str),
    #[error("invalid GP field `{0}`")]
    InvalidField(&'static str),
}

const KNOWN_GP_FIELDS: &[&str] = &[
    "challenge",
    "authtoken",
    "response",
    "partnerid",
    "productid",
    "namespaceid",
    "sdkrevision",
    "quiet",
    "port",
    "gamename",
    "user",
    "uniquenick",
    "profileid",
    "sesskey",
    "id",
    "publicmask",
    "status",
    "statstring",
    "locstring",
    "nick",
    "lt",
    "proof",
];

fn static_gp_field(name: &str) -> &'static str {
    KNOWN_GP_FIELDS
        .iter()
        .copied()
        .find(|&known| known == name)
        .unwrap_or("field")
}

impl de::Error for GpError {
    fn custom<T: std::fmt::Display>(msg: T) -> Self {
        let text = msg.to_string();
        if let Some(key) = text.strip_prefix("@missing:") {
            Self::MissingField(static_gp_field(key))
        } else if let Some(key) = text.strip_prefix("@too_long:") {
            Self::FieldTooLong(static_gp_field(key))
        } else if let Some(key) = text.strip_prefix("@invalid:") {
            Self::InvalidField(static_gp_field(key))
        } else {
            Self::InvalidField("field")
        }
    }

    fn missing_field(field: &'static str) -> Self {
        Self::MissingField(field)
    }

    fn duplicate_field(field: &'static str) -> Self {
        Self::InvalidField(field)
    }
}

impl ser::Error for GpError {
    fn custom<T: std::fmt::Display>(_msg: T) -> Self {
        Self::InvalidField("field")
    }
}

fn encode_gp_error<E: de::Error>(err: GpError) -> E {
    match err {
        GpError::MissingField(key) => E::custom(format_args!("@missing:{key}")),
        GpError::FieldTooLong(key) => E::custom(format_args!("@too_long:{key}")),
        GpError::InvalidField(key) => E::custom(format_args!("@invalid:{key}")),
        _ => E::custom("@invalid:field"),
    }
}

/// Zero-copy `serde::Deserializer` over a validated GP `\cmd\val(\key\val)*\final\` frame.
struct GpFrameDeserializer<'de> {
    cmd_entry: Option<(&'static str, &'de str)>,
    tokens: std::str::Split<'de, char>,
}

impl<'de> de::Deserializer<'de> for GpFrameDeserializer<'de> {
    type Error = GpError;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_map(GpMapAccess {
            cmd_entry: self.cmd_entry,
            tokens: self.tokens,
            pending_value: None,
        })
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf option unit unit_struct newtype_struct seq tuple
        tuple_struct map struct enum identifier ignored_any
    }
}

struct GpMapAccess<'de> {
    cmd_entry: Option<(&'static str, &'de str)>,
    tokens: std::str::Split<'de, char>,
    pending_value: Option<&'de str>,
}

impl<'de> MapAccess<'de> for GpMapAccess<'de> {
    type Error = GpError;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, Self::Error> {
        if let Some((key, value)) = self.cmd_entry.take() {
            self.pending_value = Some(value);
            return seed
                .deserialize(de::value::BorrowedStrDeserializer::<GpError>::new(key))
                .map(Some);
        }
        let (Some(key), Some(val)) = (self.tokens.next(), self.tokens.next()) else {
            return Ok(None);
        };
        self.pending_value = Some(val);
        seed.deserialize(de::value::BorrowedStrDeserializer::<GpError>::new(key))
            .map(Some)
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> Result<V::Value, Self::Error> {
        let value = self.pending_value.take().ok_or(GpError::OddFieldCount)?;
        seed.deserialize(GpValueDeserializer(value))
    }
}

struct GpValueDeserializer<'de>(&'de str);

impl<'de> de::Deserializer<'de> for GpValueDeserializer<'de> {
    type Error = GpError;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_borrowed_str(self.0)
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_some(self)
    }

    fn deserialize_ignored_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_unit()
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf unit unit_struct newtype_struct seq tuple
        tuple_struct map struct enum identifier
    }
}

fn from_gp_str<'de, T: Deserialize<'de>>(
    message: &'de str,
    expected_cmd: &str,
    cmd_value_key: Option<&'static str>,
) -> Result<T, GpError> {
    let (command, command_value, tokens) = split_fields_with_value(message)?;
    if command != expected_cmd {
        return Err(GpError::UnexpectedCommand);
    }
    T::deserialize(GpFrameDeserializer {
        cmd_entry: cmd_value_key.map(|key| (key, command_value)),
        tokens,
    })
}

/// Serialize a flat GP response struct as `\<cmd>\<cmd_value>(\<key>\<val>)*\final\`.
fn to_gp_string<T: Serialize>(cmd: &str, cmd_value: &str, payload: &T) -> Result<String, GpError> {
    let mut out = String::with_capacity(128);
    out.push('\\');
    out.push_str(cmd);
    out.push('\\');
    out.push_str(cmd_value);
    payload.serialize(GpStructSerializer { out: &mut out })?;
    out.push_str("\\final\\");
    Ok(out)
}

macro_rules! unsupported_ser {
    ($self:ident => $err:expr; $($method:ident ( $($arg:ty),* ) => $ret:ty;)*) => {
        $(fn $method($self, $(_: $arg),*) -> Result<$ret, GpError> { Err($err) })*
    };
}

struct GpStructSerializer<'a> {
    out: &'a mut String,
}

impl<'a> Serializer for GpStructSerializer<'a> {
    type Ok = ();
    type Error = GpError;
    type SerializeSeq = ser::Impossible<(), GpError>;
    type SerializeTuple = ser::Impossible<(), GpError>;
    type SerializeTupleStruct = ser::Impossible<(), GpError>;
    type SerializeTupleVariant = ser::Impossible<(), GpError>;
    type SerializeMap = ser::Impossible<(), GpError>;
    type SerializeStruct = Self;
    type SerializeStructVariant = ser::Impossible<(), GpError>;

    fn serialize_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStruct, Self::Error> {
        Ok(self)
    }
    fn serialize_none(self) -> Result<(), GpError> {
        Ok(())
    }
    fn serialize_some<T: ?Sized + Serialize>(self, v: &T) -> Result<(), GpError> {
        v.serialize(self)
    }
    fn serialize_unit(self) -> Result<(), GpError> {
        Ok(())
    }
    fn serialize_unit_struct(self, _: &'static str) -> Result<(), GpError> {
        Ok(())
    }
    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _: &'static str,
        v: &T,
    ) -> Result<(), GpError> {
        v.serialize(self)
    }
    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: &T,
    ) -> Result<(), GpError> {
        Err(GpError::InvalidField("field"))
    }
    unsupported_ser! {
        self => GpError::InvalidField("field");
        serialize_bool(bool) => ();
        serialize_i8(i8) => ();
        serialize_i16(i16) => ();
        serialize_i32(i32) => ();
        serialize_i64(i64) => ();
        serialize_u8(u8) => ();
        serialize_u16(u16) => ();
        serialize_u32(u32) => ();
        serialize_u64(u64) => ();
        serialize_f32(f32) => ();
        serialize_f64(f64) => ();
        serialize_char(char) => ();
        serialize_str(&str) => ();
        serialize_bytes(&[u8]) => ();
        serialize_unit_variant(&'static str, u32, &'static str) => ();
        serialize_seq(Option<usize>) => Self::SerializeSeq;
        serialize_tuple(usize) => Self::SerializeTuple;
        serialize_tuple_struct(&'static str, usize) => Self::SerializeTupleStruct;
        serialize_tuple_variant(&'static str, u32, &'static str, usize) => Self::SerializeTupleVariant;
        serialize_map(Option<usize>) => Self::SerializeMap;
        serialize_struct_variant(&'static str, u32, &'static str, usize) => Self::SerializeStructVariant;
    }
}

impl SerializeStruct for GpStructSerializer<'_> {
    type Ok = ();
    type Error = GpError;

    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), Self::Error> {
        value.serialize(GpFieldValueSerializer { out: self.out, key })
    }

    fn end(self) -> Result<(), Self::Error> {
        Ok(())
    }
}

struct GpFieldValueSerializer<'a> {
    out: &'a mut String,
    key: &'static str,
}

impl GpFieldValueSerializer<'_> {
    fn write_key(&mut self) {
        self.out.push('\\');
        self.out.push_str(self.key);
        self.out.push('\\');
    }

    fn write_display(mut self, value: impl std::fmt::Display) -> Result<(), GpError> {
        self.write_key();
        let _ = write!(self.out, "{value}");
        Ok(())
    }
}

macro_rules! display_ser {
    ($($method:ident($ty:ty)),* $(,)?) => {
        $(fn $method(self, v: $ty) -> Result<(), GpError> { self.write_display(v) })*
    };
}

impl Serializer for GpFieldValueSerializer<'_> {
    type Ok = ();
    type Error = GpError;
    type SerializeSeq = ser::Impossible<(), GpError>;
    type SerializeTuple = ser::Impossible<(), GpError>;
    type SerializeTupleStruct = ser::Impossible<(), GpError>;
    type SerializeTupleVariant = ser::Impossible<(), GpError>;
    type SerializeMap = ser::Impossible<(), GpError>;
    type SerializeStruct = ser::Impossible<(), GpError>;
    type SerializeStructVariant = ser::Impossible<(), GpError>;

    fn serialize_none(self) -> Result<(), GpError> {
        Ok(())
    }
    fn serialize_some<T: ?Sized + Serialize>(self, value: &T) -> Result<(), GpError> {
        value.serialize(self)
    }
    fn serialize_unit(mut self) -> Result<(), GpError> {
        self.write_key();
        Ok(())
    }
    fn serialize_unit_struct(self, _: &'static str) -> Result<(), GpError> {
        self.serialize_unit()
    }
    fn serialize_str(mut self, value: &str) -> Result<(), GpError> {
        if value
            .bytes()
            .any(|b| matches!(b, b'\\' | b'\r' | b'\n' | 0))
        {
            return Err(GpError::InvalidField(self.key));
        }
        self.write_key();
        self.out.push_str(value);
        Ok(())
    }
    fn serialize_bool(self, v: bool) -> Result<(), GpError> {
        self.write_display(u8::from(v))
    }
    fn serialize_unit_variant(
        self,
        _: &'static str,
        _: u32,
        v: &'static str,
    ) -> Result<(), GpError> {
        self.serialize_str(v)
    }
    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _: &'static str,
        v: &T,
    ) -> Result<(), GpError> {
        v.serialize(self)
    }
    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: &T,
    ) -> Result<(), GpError> {
        Err(GpError::InvalidField(self.key))
    }
    fn serialize_char(mut self, v: char) -> Result<(), GpError> {
        if matches!(v, '\\' | '\r' | '\n' | '\0') {
            return Err(GpError::InvalidField(self.key));
        }
        self.write_key();
        self.out.push(v);
        Ok(())
    }
    display_ser!(
        serialize_i8(i8),
        serialize_i16(i16),
        serialize_i32(i32),
        serialize_i64(i64),
        serialize_u8(u8),
        serialize_u16(u16),
        serialize_u32(u32),
        serialize_u64(u64),
    );
    unsupported_ser! {
        self => GpError::InvalidField(self.key);
        serialize_f32(f32) => ();
        serialize_f64(f64) => ();
        serialize_bytes(&[u8]) => ();
        serialize_seq(Option<usize>) => Self::SerializeSeq;
        serialize_tuple(usize) => Self::SerializeTuple;
        serialize_tuple_struct(&'static str, usize) => Self::SerializeTupleStruct;
        serialize_tuple_variant(&'static str, u32, &'static str, usize) => Self::SerializeTupleVariant;
        serialize_map(Option<usize>) => Self::SerializeMap;
        serialize_struct(&'static str, usize) => Self::SerializeStruct;
        serialize_struct_variant(&'static str, u32, &'static str, usize) => Self::SerializeStructVariant;
    }
}

fn de_safe_str<'de, D: Deserializer<'de>>(
    d: D,
    key: &'static str,
    max: usize,
) -> Result<&'de str, D::Error> {
    let value = <&'de str>::deserialize(d)?;
    check_text(value, key, max).map_err(encode_gp_error)?;
    Ok(value)
}

fn de_user_challenge<'de, D: Deserializer<'de>>(d: D) -> Result<&'de str, D::Error> {
    de_safe_str(d, "challenge", MAX_USER_CHALLENGE_BYTES)
}

fn de_auth_token<'de, D: Deserializer<'de>>(d: D) -> Result<&'de str, D::Error> {
    de_safe_str(d, "authtoken", MAX_AUTH_TOKEN_BYTES)
}

fn de_opt_non_empty<'de, D: Deserializer<'de>>(d: D) -> Result<Option<&'de str>, D::Error> {
    Ok(non_empty(Some(<&'de str>::deserialize(d)?)))
}

fn de_opt_num<'de, D: Deserializer<'de>, T: std::str::FromStr>(
    d: D,
    key: &'static str,
) -> Result<Option<T>, D::Error> {
    let raw = <&'de str>::deserialize(d)?;
    parse_optional_number(Some(raw), key).map_err(encode_gp_error)
}

fn de_partner_id<'de, D: Deserializer<'de>>(d: D) -> Result<Option<i32>, D::Error> {
    de_opt_num(d, "partnerid")
}
fn de_product_id<'de, D: Deserializer<'de>>(d: D) -> Result<Option<i32>, D::Error> {
    de_opt_num(d, "productid")
}
fn de_namespace_id<'de, D: Deserializer<'de>>(d: D) -> Result<Option<i32>, D::Error> {
    de_opt_num(d, "namespaceid")
}
fn de_sdk_revision<'de, D: Deserializer<'de>>(d: D) -> Result<Option<i32>, D::Error> {
    de_opt_num(d, "sdkrevision")
}
fn de_quiet<'de, D: Deserializer<'de>>(d: D) -> Result<Option<i32>, D::Error> {
    de_opt_num(d, "quiet")
}
fn de_port<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u16>, D::Error> {
    de_opt_num(d, "port")
}

fn de_nonzero_id<'de, D: Deserializer<'de>>(d: D, key: &'static str) -> Result<u32, D::Error> {
    let raw = <&'de str>::deserialize(d)?;
    parse_nonzero_id(Some(raw), key).map_err(encode_gp_error)
}

fn de_profile_id<'de, D: Deserializer<'de>>(d: D) -> Result<u32, D::Error> {
    de_nonzero_id(d, "profileid")
}
fn de_sesskey<'de, D: Deserializer<'de>>(d: D) -> Result<u32, D::Error> {
    de_nonzero_id(d, "sesskey")
}
fn de_operation_id<'de, D: Deserializer<'de>>(d: D) -> Result<u32, D::Error> {
    de_nonzero_id(d, "id")
}

fn de_status_code<'de, D: Deserializer<'de>>(d: D) -> Result<i32, D::Error> {
    let raw = <&'de str>::deserialize(d)?;
    if raw.is_empty() || raw.starts_with('+') {
        return Err(encode_gp_error(GpError::InvalidField("status")));
    }
    raw.parse::<i32>()
        .map_err(|_| encode_gp_error(GpError::InvalidField("status")))
}

fn de_opt_status_sesskey<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u32>, D::Error> {
    let raw = <&'de str>::deserialize(d)?;
    if raw.is_empty() {
        return Err(encode_gp_error(GpError::InvalidField("sesskey")));
    }
    parse_nonzero_id(Some(raw), "sesskey")
        .map(Some)
        .map_err(encode_gp_error)
}

fn de_opt_bounded_status<'de, D: Deserializer<'de>>(
    d: D,
    key: &'static str,
) -> Result<Option<&'de str>, D::Error> {
    let value = <&'de str>::deserialize(d)?;
    if value.len() > MAX_STATUS_STRING_BYTES {
        return Err(encode_gp_error(GpError::FieldTooLong(key)));
    }
    Ok(Some(value))
}

fn de_statstring<'de, D: Deserializer<'de>>(d: D) -> Result<Option<&'de str>, D::Error> {
    de_opt_bounded_status(d, "statstring")
}
fn de_locstring<'de, D: Deserializer<'de>>(d: D) -> Result<Option<&'de str>, D::Error> {
    de_opt_bounded_status(d, "locstring")
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct LoginRequest<'a> {
    pub user_challenge: &'a str,
    pub auth_token: &'a str,
    pub client_response: Option<&'a str>,
    pub partner_id: Option<i32>,
    pub product_id: Option<i32>,
    pub namespace_id: Option<i32>,
    pub sdk_revision: Option<i32>,
    pub quiet: Option<i32>,
    pub port: Option<u16>,
    pub game_name: Option<&'a str>,
    pub user: Option<&'a str>,
    pub unique_nick: Option<&'a str>,
}

#[derive(Deserialize)]
struct WireLoginRequest<'a> {
    #[serde(rename = "challenge", deserialize_with = "de_user_challenge")]
    user_challenge: &'a str,
    #[serde(rename = "authtoken", deserialize_with = "de_auth_token")]
    auth_token: &'a str,
    #[serde(default, rename = "response", deserialize_with = "de_opt_non_empty")]
    client_response: Option<&'a str>,
    #[serde(default, rename = "partnerid", deserialize_with = "de_partner_id")]
    partner_id: Option<i32>,
    #[serde(default, rename = "productid", deserialize_with = "de_product_id")]
    product_id: Option<i32>,
    #[serde(default, rename = "namespaceid", deserialize_with = "de_namespace_id")]
    namespace_id: Option<i32>,
    #[serde(default, rename = "sdkrevision", deserialize_with = "de_sdk_revision")]
    sdk_revision: Option<i32>,
    #[serde(default, deserialize_with = "de_quiet")]
    quiet: Option<i32>,
    #[serde(default, deserialize_with = "de_port")]
    port: Option<u16>,
    #[serde(default, rename = "gamename", deserialize_with = "de_opt_non_empty")]
    game_name: Option<&'a str>,
    #[serde(default, deserialize_with = "de_opt_non_empty")]
    user: Option<&'a str>,
    #[serde(default, rename = "uniquenick", deserialize_with = "de_opt_non_empty")]
    unique_nick: Option<&'a str>,
}

impl std::fmt::Debug for LoginRequest<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginRequest")
            .field("user_challenge", &self.user_challenge)
            .field("auth_token", &"[redacted]")
            .field(
                "client_response",
                &self.client_response.map(|_| "[redacted]"),
            )
            .field("partner_id", &self.partner_id)
            .field("product_id", &self.product_id)
            .field("namespace_id", &self.namespace_id)
            .field("sdk_revision", &self.sdk_revision)
            .field("quiet", &self.quiet)
            .field("port", &self.port)
            .field("game_name", &self.game_name)
            .field("user", &self.user)
            .field("unique_nick", &self.unique_nick)
            .finish()
    }
}

/// Parse the pre-authenticated `\login\...\final\` message. Unknown fields are
/// ignored because the shipped client adds platform-specific ones; known
/// fields are length- and syntax-checked.
pub fn parse_login(message: &str) -> Result<LoginRequest<'_>, GpError> {
    let wire: WireLoginRequest<'_> = from_gp_str(message, "login", None)?;
    Ok(LoginRequest {
        user_challenge: wire.user_challenge,
        auth_token: wire.auth_token,
        client_response: wire.client_response,
        partner_id: wire.partner_id,
        product_id: wire.product_id,
        namespace_id: wire.namespace_id,
        sdk_revision: wire.sdk_revision,
        quiet: wire.quiet,
        port: wire.port,
        game_name: wire.game_name,
        user: wire.user,
        unique_nick: wire.unique_nick,
    })
}

/// The command word of any `\...\final\` message, for dispatching post-login
/// traffic without committing to a full parse of every command.
pub fn command_of(message: &str) -> Result<&str, GpError> {
    Ok(split_fields(message)?.0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GetProfileRequest {
    pub profile_id: u32,
    pub session_key: u32,
    pub operation_id: u32,
}

#[derive(Deserialize)]
struct WireGetProfileRequest {
    #[serde(rename = "profileid", deserialize_with = "de_profile_id")]
    profile_id: u32,
    #[serde(rename = "sesskey", deserialize_with = "de_sesskey")]
    session_key: u32,
    #[serde(rename = "id", deserialize_with = "de_operation_id")]
    operation_id: u32,
}

fn parse_nonzero_id(found: Option<&str>, name: &'static str) -> Result<u32, GpError> {
    let raw = required_str(found, name, 10)?;
    crate::wire::parse_ascii_digits::<u32>(raw)
        .filter(|&number| number != 0)
        .ok_or(GpError::InvalidField(name))
}

/// The game's stats callback queues this lookup for row display names.
/// Native request: 0x00ac1158..0x00ac11f8; response parser: 0x00ac0280.
pub fn parse_get_profile(message: &str) -> Result<GetProfileRequest, GpError> {
    let wire: WireGetProfileRequest = from_gp_str(message, "getprofile", None)?;
    Ok(GetProfileRequest {
        profile_id: wire.profile_id,
        session_key: wire.session_key,
        operation_id: wire.operation_id,
    })
}

/// Parsed `\updatepro\` profile-attribute update (`gpSetInfoMask`, `gpSetInfoi`,
/// `gpSetInfos`). Fire-and-forget on the wire: the SDK expects no reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UpdateProfileRequest {
    pub session_key: u32,
    pub public_mask: Option<i32>,
    pub partner_id: Option<i32>,
}

struct WireUpdateProfileRequest(UpdateProfileRequest);

impl<'de> Deserialize<'de> for WireUpdateProfileRequest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct UpdateProfileVisitor;
        impl<'de> Visitor<'de> for UpdateProfileVisitor {
            type Value = WireUpdateProfileRequest;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("GP updatepro key/value map")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut session_key: Option<&'de str> = None;
                let mut public_mask: Option<i32> = None;
                let mut partner_id: Option<&'de str> = None;
                while let Some(key) = map.next_key::<&'de str>()? {
                    match key {
                        "sesskey" => {
                            let val = map.next_value::<&'de str>()?;
                            if session_key.replace(val).is_some() {
                                return Err(de::Error::duplicate_field("sesskey"));
                            }
                        }
                        "partnerid" => {
                            let val = map.next_value::<&'de str>()?;
                            if partner_id.replace(val).is_some() {
                                return Err(de::Error::duplicate_field("partnerid"));
                            }
                        }
                        "publicmask" => {
                            let val = map.next_value::<&'de str>()?;
                            public_mask = parse_optional_number(Some(val), "publicmask")
                                .map_err(encode_gp_error)?;
                        }
                        _ => {
                            let _ = map.next_value::<de::IgnoredAny>()?;
                        }
                    }
                }
                Ok(WireUpdateProfileRequest(UpdateProfileRequest {
                    session_key: parse_nonzero_id(session_key, "sesskey")
                        .map_err(encode_gp_error)?,
                    public_mask,
                    partner_id: parse_optional_number(partner_id, "partnerid")
                        .map_err(encode_gp_error)?,
                }))
            }
        }
        deserializer.deserialize_map(UpdateProfileVisitor)
    }
}

/// Parse `\updatepro\\sesskey\<n>[\publicmask\<m>][\partnerid\<p>]...\final\`.
/// Unknown profile attribute keys are ignored after framing validation.
///
/// The GameSpy GP SDK (`gpiSendLocalInfo` / `gpiAddLocalInfo`) appends
/// repeated `gpSetInfoMask` updates into `updateproBuffer` without
/// deduplicating, so repeated `\publicmask\` fields are validated and resolved
/// last-value-wins while framing-added `\sesskey\` and `\partnerid\` remain
/// single-occurrence.
pub fn parse_update_profile(message: &str) -> Result<UpdateProfileRequest, GpError> {
    from_gp_str::<WireUpdateProfileRequest>(message, "updatepro", None).map(|wire| wire.0)
}

/// Parsed `\status\` presence update (`gpSetStatus`). Fire-and-forget on the wire.
///
/// `sesskey` is optional because GameSpy GP SDK revisions differ on whether
/// `\status\` carries it; when present it must be a nonzero session key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatusUpdate<'a> {
    pub status: i32,
    pub session_key: Option<u32>,
    pub status_string: Option<&'a str>,
    pub location_string: Option<&'a str>,
}

#[derive(Deserialize)]
struct WireStatusUpdate<'a> {
    #[serde(deserialize_with = "de_status_code")]
    status: i32,
    #[serde(
        default,
        rename = "sesskey",
        deserialize_with = "de_opt_status_sesskey"
    )]
    session_key: Option<u32>,
    #[serde(default, rename = "statstring", deserialize_with = "de_statstring")]
    status_string: Option<&'a str>,
    #[serde(default, rename = "locstring", deserialize_with = "de_locstring")]
    location_string: Option<&'a str>,
}

/// Parse `\status\<code_i32>[\sesskey\<n>][\statstring\...][\locstring\...]\final\`.
pub fn parse_status(message: &str) -> Result<StatusUpdate<'_>, GpError> {
    let wire: WireStatusUpdate<'_> = from_gp_str(message, "status", Some("status"))?;
    Ok(StatusUpdate {
        status: wire.status,
        session_key: wire.session_key,
        status_string: wire.status_string,
        location_string: wire.location_string,
    })
}

/// Parsed `\updateui\` user-info update. Fire-and-forget on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UpdateUserInfoRequest {
    pub session_key: u32,
}

#[derive(Deserialize)]
struct WireUpdateUserInfoRequest {
    #[serde(rename = "sesskey", deserialize_with = "de_sesskey")]
    session_key: u32,
}

/// Parse `\updateui\\sesskey\<n>...\final\`.
pub fn parse_update_ui(message: &str) -> Result<UpdateUserInfoRequest, GpError> {
    let wire: WireUpdateUserInfoRequest = from_gp_str(message, "updateui", None)?;
    Ok(UpdateUserInfoRequest {
        session_key: wire.session_key,
    })
}

#[derive(Serialize)]
struct ProfileInfoWire<'a> {
    profileid: u32,
    nick: &'a str,
    uniquenick: &'a str,
    sig: &'static str,
    id: u32,
}

/// `sig` must be present but may be empty: 0x00ac0a90..0x00ac0ba4 only
/// caches it, and 0x00aca25c accepts a present empty value. No fake signature
/// or personal fields are needed. `id` correlates the asynchronous request.
pub fn profile_info_response(
    profile_id: u32,
    operation_id: u32,
    nick: &str,
) -> Result<String, GpError> {
    if profile_id == 0 || operation_id == 0 {
        return Err(GpError::InvalidField("id"));
    }
    // A display nickname, so GP_NICK_LEN bounds it — but it is also sent as
    // `\uniquenick\` below, which has the shorter bound, so the value has to
    // satisfy both.
    if nick.len() > MAX_NICK_BYTES.min(MAX_UNIQUE_NICK_BYTES) || !is_safe_value(nick) {
        return Err(GpError::InvalidField("nick"));
    }
    to_gp_string(
        "pi",
        "",
        &ProfileInfoWire {
            profileid: profile_id,
            nick,
            uniquenick: nick,
            sig: "",
            id: operation_id,
        },
    )
}

/// A failed profile lookup, scoped to the operation that asked.
///
/// Not fatal: this answers one `getprofile`, and a name this service cannot
/// resolve must not take the presence connection down with it. The `\id\` is
/// what routes it to that operation rather than to the connection's global
/// error callback.
pub fn profile_info_error(operation_id: u32, message: &str) -> String {
    error_with(256, false, message, Some(operation_id))
}

#[derive(Serialize)]
struct ChallengeWire<'a> {
    challenge: &'a str,
    id: u32,
}

/// Server challenge message. The connect operation is always id 1 in the SDK.
pub fn challenge_message(server_challenge: &str) -> Result<String, GpError> {
    check_text(server_challenge, "challenge", MAX_SERVER_CHALLENGE_BYTES)?;
    to_gp_string(
        "lc",
        "1",
        &ChallengeWire {
            challenge: server_challenge,
            id: 1,
        },
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginSuccess<'a> {
    pub sess_key: u32,
    pub user_id: u32,
    pub profile_id: u32,
    pub unique_nick: &'a str,
    /// The `\lt\` login ticket: the credential SAKE sends back as
    /// `<loginTicket>`.
    ///
    /// Empty omits the field, which is what this service did until
    /// 2026-10-31. The client treats a missing `\lt\` as an empty string
    /// and logs in anyway (`0x00abf4d4`-`0x00abf4e0`), so omitting it is not
    /// a failure — it is a credential the client then cannot present. Every
    /// SAKE request captured from a console carried
    /// `<loginTicket></loginTicket>` for exactly that reason, and a SAKE
    /// *write* is the one operation that needs it.
    pub login_ticket: &'a str,
    pub proof: &'a str,
}

#[derive(Serialize)]
struct LoginResponseWire<'a> {
    sesskey: u32,
    userid: u32,
    profileid: u32,
    uniquenick: &'a str,
    lt: Option<&'a str>,
    proof: &'a str,
    id: u32,
}

/// `\lc\2` success message, read by `gpiProcessConnect` in state `GPI_LOGIN`.
pub fn login_response(success: &LoginSuccess<'_>) -> Result<String, GpError> {
    if success.sess_key == 0 || success.sess_key > i32::MAX as u32 {
        return Err(GpError::InvalidField("sesskey"));
    }
    if success.user_id == 0 {
        return Err(GpError::InvalidField("userid"));
    }
    if success.profile_id == 0 {
        return Err(GpError::InvalidField("profileid"));
    }
    check_text(success.unique_nick, "uniquenick", MAX_UNIQUE_NICK_BYTES)?;
    if !success.login_ticket.is_empty() {
        check_text(success.login_ticket, "lt", MAX_LOGIN_TICKET_BYTES)?;
    }
    if success.proof.len() != 32
        || !success
            .proof
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(GpError::InvalidField("proof"));
    }

    // The ticket sits between the nickname and the proof, which is where
    // the SDK's own login response carries it. The client searches by key
    // rather than by position, so the order is convention, not contract.
    to_gp_string(
        "lc",
        "2",
        &LoginResponseWire {
            sesskey: success.sess_key,
            userid: success.user_id,
            profileid: success.profile_id,
            uniquenick: success.unique_nick,
            lt: (!success.login_ticket.is_empty()).then_some(success.login_ticket),
            proof: success.proof,
            id: 1,
        },
    )
}

/// Error message shape read by `gpiCheckForError`:
/// `\error\\err\...\fatal\\errmsg\...`.
///
/// **Carries `\fatal\`.** `gpiCheckForError` searches the whole message for
/// that key and passes `GP_FATAL` to the application's error callback when it
/// is there and `GP_NON_FATAL` when it is not — while the caller returns
/// `GP_SERVER_ERROR` either way and the connection ends. Without the key an
/// application is told a connection-ending error was survivable, which is the
/// one thing the field exists to distinguish.
///
/// Use [`error_message_non_fatal`] for an error the connection really does
/// survive.
pub fn error_message(code: u16, message: &str) -> String {
    error_with(code, true, message, None)
}

/// [`error_message`] without `\fatal\`, for an error that leaves the
/// connection usable.
pub fn error_message_non_fatal(code: u16, message: &str) -> String {
    error_with(code, false, message, None)
}

#[derive(Serialize)]
struct ErrorWire<'a> {
    err: u16,
    fatal: Option<()>,
    errmsg: &'a str,
    id: Option<u32>,
}

fn error_with(code: u16, fatal: bool, message: &str, operation_id: Option<u32>) -> String {
    let mut sanitized = String::with_capacity(message.len().min(128));
    for character in message.chars() {
        let ch = match character {
            '\\' | '\r' | '\n' | '\0' => ' ',
            other => other,
        };
        if sanitized.len() + ch.len_utf8() > 128 {
            break;
        }
        sanitized.push(ch);
    }
    if sanitized.eq_ignore_ascii_case("final") {
        sanitized.push('.');
    }
    to_gp_string(
        "error",
        "",
        &ErrorWire {
            err: code,
            fatal: fatal.then_some(()),
            errmsg: &sanitized,
            id: operation_id,
        },
    )
    .expect("in-memory GP error serialization cannot fail")
}

/// Keep-alive the client answers on its presence connection.
pub fn keepalive_message() -> &'static str {
    "\\ka\\\\final\\"
}

/// Compute the `proof` the client checks:
/// `MD5(passwordHash + 48 spaces + user + serverChallenge + userChallenge +
/// passwordHash)`, where `passwordHash = MD5(partnerChallenge)` and `user` is
/// the auth token on the pre-authenticated path.
pub fn proof(
    partner_challenge: &str,
    auth_token: &str,
    server_challenge: &str,
    user_challenge: &str,
) -> String {
    challenge_hash(
        partner_challenge,
        auth_token,
        server_challenge,
        user_challenge,
    )
}

/// What the client itself sends as `response`: the same construction with the
/// two challenges swapped. Checking it is how the server confirms the client
/// knows the `partnerChallenge` its AuthService issued.
pub fn expected_client_response(
    partner_challenge: &str,
    auth_token: &str,
    server_challenge: &str,
    user_challenge: &str,
) -> String {
    challenge_hash(
        partner_challenge,
        auth_token,
        user_challenge,
        server_challenge,
    )
}

fn challenge_hash(
    partner_challenge: &str,
    auth_token: &str,
    first_challenge: &str,
    second_challenge: &str,
) -> String {
    let password_hash = md5_hex(partner_challenge.as_bytes());
    let mut input = md5::Context::new();
    input.consume(&password_hash);
    input.consume([b' '; 48]);
    input.consume(auth_token);
    input.consume(first_challenge);
    input.consume(second_challenge);
    input.consume(&password_hash);
    format!("{:x}", input.finalize())
}

const FINAL_TOKEN: &[u8; 5] = b"final";

/// Result of feeding a chunk of wire bytes into [`FrameDecoder`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameStep {
    /// Consumed the entire input chunk; more bytes are required to reach `\final\`.
    Incomplete,
    /// Reached the terminal `Final` state after consuming `usize` bytes from the
    /// provided chunk. Any remaining bytes belong to the next frame.
    Complete(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FrameState {
    /// Expecting the opening `\` of a GP frame.
    Start,
    /// Opening `\` read; expecting the first (non-`\`) byte of the command word.
    CommandStart,
    /// Reading the command word until `\`.
    Command,
    /// Reading the command's value (may be empty) until `\`, which enters [`Self::Slash`].
    CommandValue,
    /// Delimiter state immediately following a complete `(command, command_value)` or
    /// `(key, value)` pair.
    ///
    /// Only this state may transition into matching the `final\` terminator.
    Slash,
    /// Matching the `final\` terminator strictly after [`Self::Slash`] (`1..=5` bytes matched).
    /// Any diverging non-`\` byte demotes to [`Self::Key`]; `\` before byte 5 finishes a
    /// short key (`f`, `fi`, `fin`, `fina`) and enters [`Self::Value`].
    FinalPrefix(u8),
    /// Reading an ordinary key name until `\`.
    Key,
    /// Reading a field value (may be empty) until `\`, which returns to [`Self::Slash`].
    /// Cannot transition into [`Self::Final`].
    Value,
    /// Terminal state: `\final\` matched strictly following [`Self::Slash`].
    Final,
    /// Latched error state; remains failed until [`FrameDecoder::reset`].
    Failed(GpError),
}

/// Incremental byte-stepped state machine for framing GP wire messages
/// (`\<command>\<cmd_value>(\<key>\<value>)*\final\`).
///
/// Enforces [`MAX_MESSAGE_BYTES`], rejects forbidden control bytes (`\r`, `\n`, `\0`),
/// enforces key/value parity, and allows entering the terminal `Final` state **only**
/// immediately following a pair-closing `Slash` state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameDecoder {
    state: FrameState,
    bytes_read: usize,
}

impl Default for FrameDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl FrameDecoder {
    pub const fn new() -> Self {
        Self {
            state: FrameState::Start,
            bytes_read: 0,
        }
    }

    pub const fn reset(&mut self) {
        self.state = FrameState::Start;
        self.bytes_read = 0;
    }

    /// Total wire bytes consumed for the current frame so far.
    pub const fn bytes_read(&self) -> usize {
        self.bytes_read
    }

    /// Whether the decoder has reached the terminal `Final` state.
    pub const fn is_final(&self) -> bool {
        matches!(self.state, FrameState::Final)
    }

    /// Advance the state machine by exactly one wire byte.
    ///
    /// Returns `Ok(true)` on the byte that completes the frame (transitioning into
    /// `Final`), `Ok(false)` when more bytes are needed, or `Err(GpError)` on any
    /// framing violation or length overflow.
    pub fn step(&mut self, byte: u8) -> Result<bool, GpError> {
        if let FrameState::Failed(err) = self.state {
            return Err(err);
        }
        if matches!(self.state, FrameState::Final) {
            return self.fail(GpError::NotDelimited);
        }
        self.bytes_read += 1;
        if self.bytes_read > MAX_MESSAGE_BYTES {
            return self.fail(GpError::MessageTooLong);
        }
        if matches!(byte, b'\r' | b'\n' | 0) {
            return self.fail(GpError::NotDelimited);
        }

        self.state = match (self.state, byte) {
            (FrameState::Start, b'\\') => FrameState::CommandStart,
            (FrameState::Start, _) => return self.fail(GpError::NotDelimited),
            (FrameState::CommandStart, b'\\') => return self.fail(GpError::OddFieldCount),
            (FrameState::CommandStart, _) => FrameState::Command,
            (FrameState::Command, b'\\') => FrameState::CommandValue,
            (FrameState::CommandValue, b'\\') => FrameState::Slash,
            (FrameState::Slash, b'f') => FrameState::FinalPrefix(1),
            (FrameState::Slash, b'\\') => return self.fail(GpError::NotDelimited),
            (FrameState::Slash, _) => FrameState::Key,
            (FrameState::FinalPrefix(5), b'\\') => {
                self.state = FrameState::Final;
                return Ok(true);
            }
            (FrameState::FinalPrefix(5), _) => FrameState::Key,
            (FrameState::FinalPrefix(_), b'\\') => FrameState::Value,
            (FrameState::FinalPrefix(matched), b) if b == FINAL_TOKEN[matched as usize] => {
                FrameState::FinalPrefix(matched + 1)
            }
            (FrameState::FinalPrefix(_), _) => FrameState::Key,
            (FrameState::Key, b'\\') => FrameState::Value,
            (FrameState::Value, b'\\') => FrameState::Slash,
            (
                FrameState::Command
                | FrameState::CommandValue
                | FrameState::Key
                | FrameState::Value,
                _,
            ) => self.state,
            (FrameState::Final | FrameState::Failed(_), _) => unreachable!(),
        };
        Ok(false)
    }

    /// Feed a chunk of wire bytes into the state machine.
    ///
    /// Stops immediately upon reaching the terminal `Final` state, returning the
    /// exact byte count consumed from `chunk`.
    pub fn feed(&mut self, chunk: &[u8]) -> Result<FrameStep, GpError> {
        if let FrameState::Failed(err) = self.state {
            return Err(err);
        }
        if matches!(self.state, FrameState::Final) {
            return Ok(FrameStep::Complete(0));
        }
        for (index, &byte) in chunk.iter().enumerate() {
            if self.step(byte)? {
                return Ok(FrameStep::Complete(index + 1));
            }
        }
        Ok(FrameStep::Incomplete)
    }

    fn fail(&mut self, err: GpError) -> Result<bool, GpError> {
        self.state = FrameState::Failed(err);
        Err(err)
    }
}

/// Offset one past the first complete GP frame terminated by `\final\` at a
/// valid key/pair `Slash` boundary, if `data` contains one.
pub fn find_message_end(data: &[u8]) -> Option<usize> {
    let mut decoder = FrameDecoder::new();
    match decoder.feed(data) {
        Ok(FrameStep::Complete(end)) => Some(end),
        Ok(FrameStep::Incomplete) | Err(_) => None,
    }
}

#[cfg(test)]
#[derive(Debug)]
struct Fields<'a> {
    command: &'a str,
    values: Vec<(&'a str, &'a str)>,
}

#[cfg(test)]
fn parse_fields(message: &str) -> Result<Fields<'_>, GpError> {
    let (command, mut tokens) = split_fields(message)?;
    let values = std::iter::from_fn(|| Some((tokens.next()?, tokens.next()?))).collect();
    Ok(Fields { command, values })
}

fn split_fields(message: &str) -> Result<(&str, std::str::Split<'_, char>), GpError> {
    let (command, _command_value, tokens) = split_fields_with_value(message)?;
    Ok((command, tokens))
}

fn split_fields_with_value(
    message: &str,
) -> Result<(&str, &str, std::str::Split<'_, char>), GpError> {
    let bytes = message.as_bytes();
    if bytes.len() > MAX_MESSAGE_BYTES {
        return Err(GpError::MessageTooLong);
    }
    let mut decoder = FrameDecoder::new();
    match decoder.feed(bytes)? {
        FrameStep::Complete(consumed) if consumed == bytes.len() => {}
        FrameStep::Complete(_) => return Err(GpError::NotDelimited),
        FrameStep::Incomplete => {
            // A `\final\` that landed in a value/command-value position advances back
            // to `Slash` instead of `Final`, indicating an odd token count before the
            // intended terminator.
            if matches!(decoder.state, FrameState::Slash) && bytes.ends_with(MESSAGE_END) {
                return Err(GpError::OddFieldCount);
            }
            return Err(GpError::NotDelimited);
        }
    }

    // Validated by `FrameDecoder`: starts with `\`, ends with `\final\` after a
    // complete `(command, command_value)` plus zero or more `(key, value)` pairs.
    let body = &message[1..message.len() - MESSAGE_END.len()];
    let mut tokens = body.split('\\');
    let command = tokens.next().expect("FrameDecoder validated command");
    let command_value = tokens.next().expect("FrameDecoder validated command value");
    Ok((command, command_value, tokens))
}

#[cfg(test)]
fn value<'a>(message: &Fields<'a>, key: &str) -> Option<&'a str> {
    message
        .values
        .iter()
        .find(|(field, _)| *field == key)
        .map(|(_, value)| *value)
}

fn required_str<'a>(
    found: Option<&'a str>,
    key: &'static str,
    max: usize,
) -> Result<&'a str, GpError> {
    let found = found.ok_or(GpError::MissingField(key))?;
    if found.is_empty() {
        return Err(GpError::MissingField(key));
    }
    if found.len() > max {
        return Err(GpError::FieldTooLong(key));
    }
    Ok(found)
}

fn non_empty(found: Option<&str>) -> Option<&str> {
    found.filter(|value| !value.is_empty())
}

/// An absent or empty field is `None`; present but unparseable in the target
/// type (a negative `port`, say) is rejected rather than defaulted.
fn parse_optional_number<T: std::str::FromStr>(
    found: Option<&str>,
    key: &'static str,
) -> Result<Option<T>, GpError> {
    match non_empty(found) {
        Some(found) if !found.starts_with('+') => found
            .parse()
            .map(Some)
            .map_err(|_| GpError::InvalidField(key)),
        Some(_) => Err(GpError::InvalidField(key)),
        None => Ok(None),
    }
}

fn check_text(value: &str, key: &'static str, max: usize) -> Result<(), GpError> {
    if value.is_empty() {
        return Err(GpError::MissingField(key));
    }
    if value.len() > max {
        return Err(GpError::FieldTooLong(key));
    }
    if !is_safe_value(value) {
        return Err(GpError::InvalidField(key));
    }
    Ok(())
}

fn is_safe_value(value: &str) -> bool {
    !value.is_empty()
        && !value.eq_ignore_ascii_case("final")
        && value
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'\\')
}

#[cfg(test)]
mod tests;
