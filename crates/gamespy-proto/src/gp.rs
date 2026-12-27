//! Gp.

use md5::compute as md5_digest;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GpError {
    MessageTooLong,
    NotDelimited,
    OddFieldCount,
    UnexpectedCommand,
    MissingField(&'static str),
    FieldTooLong(&'static str),
    InvalidField(&'static str),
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

fn extract_fields_with_value<'a, const N: usize>(
    message: &'a str,
    expected_cmd: &str,
    keys: [&'static str; N],
) -> Result<(&'a str, [Option<&'a str>; N]), GpError> {
    let (command, command_value, mut tokens) = split_fields_with_value(message)?;
    if command != expected_cmd {
        return Err(GpError::UnexpectedCommand);
    }
    let mut slots = [None; N];
    while let (Some(key), Some(val)) = (tokens.next(), tokens.next()) {
        if let Some(index) = keys.iter().position(|&known| known == key)
            && slots[index].replace(val).is_some()
        {
            return Err(GpError::InvalidField(keys[index]));
        }
    }
    Ok((command_value, slots))
}

fn extract_fields<'a, const N: usize>(
    message: &'a str,
    expected_cmd: &str,
    keys: [&'static str; N],
) -> Result<[Option<&'a str>; N], GpError> {
    extract_fields_with_value(message, expected_cmd, keys).map(|(_, slots)| slots)
}

/// Parse the pre-authenticated `\login\...\final\` message. Unknown fields are
/// ignored because the shipped client adds platform-specific ones; known
/// fields are length- and syntax-checked.
pub fn parse_login(message: &str) -> Result<LoginRequest<'_>, GpError> {
    let [
        user_challenge,
        auth_token,
        client_response,
        partner_id,
        product_id,
        namespace_id,
        sdk_revision,
        quiet,
        port,
        game_name,
        user,
        unique_nick,
    ] = extract_fields(
        message,
        "login",
        [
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
        ],
    )?;

    let user_challenge = required_safe_str(user_challenge, "challenge", MAX_USER_CHALLENGE_BYTES)?;
    let auth_token = required_safe_str(auth_token, "authtoken", MAX_AUTH_TOKEN_BYTES)?;

    Ok(LoginRequest {
        user_challenge,
        auth_token,
        client_response: non_empty(client_response),
        partner_id: parse_optional_number(partner_id, "partnerid")?,
        product_id: parse_optional_number(product_id, "productid")?,
        namespace_id: parse_optional_number(namespace_id, "namespaceid")?,
        sdk_revision: parse_optional_number(sdk_revision, "sdkrevision")?,
        quiet: parse_optional_number(quiet, "quiet")?,
        port: parse_optional_number(port, "port")?,
        game_name: non_empty(game_name),
        user: non_empty(user),
        unique_nick: non_empty(unique_nick),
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

fn parse_nonzero_id(found: Option<&str>, name: &'static str) -> Result<u32, GpError> {
    let raw = required_str(found, name, 10)?;
    crate::wire::parse_ascii_digits::<u32>(raw)
        .filter(|&number| number != 0)
        .ok_or(GpError::InvalidField(name))
}

/// The game's stats callback queues this lookup for row display names.
/// Native request: 0x00ac1158..0x00ac11f8; response parser: 0x00ac0280.
pub fn parse_get_profile(message: &str) -> Result<GetProfileRequest, GpError> {
    let [profile_id, session_key, operation_id] =
        extract_fields(message, "getprofile", ["profileid", "sesskey", "id"])?;
    Ok(GetProfileRequest {
        profile_id: parse_nonzero_id(profile_id, "profileid")?,
        session_key: parse_nonzero_id(session_key, "sesskey")?,
        operation_id: parse_nonzero_id(operation_id, "id")?,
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

/// Parse `\updatepro\\sesskey\<n>[\publicmask\<m>][\partnerid\<p>]...\final\`.
/// Unknown profile attribute keys are ignored after framing validation.
///
/// The GameSpy GP SDK (`gpiSendLocalInfo` / `gpiAddLocalInfo`) appends
/// repeated `gpSetInfoMask` updates into `updateproBuffer` without
/// deduplicating, so repeated `\publicmask\` fields are validated and resolved
/// last-value-wins while framing-added `\sesskey\` and `\partnerid\` remain
/// single-occurrence.
pub fn parse_update_profile(message: &str) -> Result<UpdateProfileRequest, GpError> {
    let (command, mut tokens) = split_fields(message)?;
    if command != "updatepro" {
        return Err(GpError::UnexpectedCommand);
    }
    let mut session_key = None;
    let mut public_mask = None;
    let mut partner_id = None;
    while let (Some(key), Some(val)) = (tokens.next(), tokens.next()) {
        match key {
            "sesskey" => {
                if session_key.replace(val).is_some() {
                    return Err(GpError::InvalidField("sesskey"));
                }
            }
            "partnerid" => {
                if partner_id.replace(val).is_some() {
                    return Err(GpError::InvalidField("partnerid"));
                }
            }
            "publicmask" => {
                public_mask = parse_optional_number(Some(val), "publicmask")?;
            }
            _ => {}
        }
    }
    Ok(UpdateProfileRequest {
        session_key: parse_nonzero_id(session_key, "sesskey")?,
        public_mask,
        partner_id: parse_optional_number(partner_id, "partnerid")?,
    })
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

/// Parse `\status\<code_i32>[\sesskey\<n>][\statstring\...][\locstring\...]\final\`.
pub fn parse_status(message: &str) -> Result<StatusUpdate<'_>, GpError> {
    let (status_raw, [session_key, status_string, location_string]) =
        extract_fields_with_value(message, "status", ["sesskey", "statstring", "locstring"])?;
    if status_raw.is_empty() || status_raw.starts_with('+') {
        return Err(GpError::InvalidField("status"));
    }
    let status = status_raw
        .parse::<i32>()
        .map_err(|_| GpError::InvalidField("status"))?;
    let session_key = match session_key {
        Some("") => return Err(GpError::InvalidField("sesskey")),
        Some(raw) => Some(parse_nonzero_id(Some(raw), "sesskey")?),
        None => None,
    };
    if let Some(value) = status_string
        && value.len() > MAX_STATUS_STRING_BYTES
    {
        return Err(GpError::FieldTooLong("statstring"));
    }
    if let Some(value) = location_string
        && value.len() > MAX_STATUS_STRING_BYTES
    {
        return Err(GpError::FieldTooLong("locstring"));
    }
    Ok(StatusUpdate {
        status,
        session_key,
        status_string,
        location_string,
    })
}

/// Parsed `\updateui\` user-info update. Fire-and-forget on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UpdateUserInfoRequest {
    pub session_key: u32,
}

/// Parse `\updateui\\sesskey\<n>...\final\`.
pub fn parse_update_ui(message: &str) -> Result<UpdateUserInfoRequest, GpError> {
    let [session_key] = extract_fields(message, "updateui", ["sesskey"])?;
    Ok(UpdateUserInfoRequest {
        session_key: parse_nonzero_id(session_key, "sesskey")?,
    })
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
    Ok(format!(
        "\\pi\\\\profileid\\{profile_id}\\nick\\{nick}\\uniquenick\\{nick}\\sig\\\\id\\{operation_id}\\final\\"
    ))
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

/// Server challenge message. The connect operation is always id 1 in the SDK.
pub fn challenge_message(server_challenge: &str) -> Result<String, GpError> {
    check_text(server_challenge, "challenge", MAX_SERVER_CHALLENGE_BYTES)?;
    Ok(format!(
        "\\lc\\1\\challenge\\{server_challenge}\\id\\1\\final\\"
    ))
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
    let (lt_key, lt_val) = if success.login_ticket.is_empty() {
        ("", "")
    } else {
        ("\\lt\\", success.login_ticket)
    };
    Ok(format!(
        "\\lc\\2\\sesskey\\{}\\userid\\{}\\profileid\\{}\\uniquenick\\{}{lt_key}{lt_val}\\proof\\{}\\id\\1\\final\\",
        success.sess_key, success.user_id, success.profile_id, success.unique_nick, success.proof,
    ))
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
    let fatal = if fatal { "\\fatal\\" } else { "" };
    match operation_id {
        Some(id) => {
            format!("\\error\\\\err\\{code}{fatal}\\errmsg\\{sanitized}\\id\\{id}\\final\\")
        }
        None => format!("\\error\\\\err\\{code}{fatal}\\errmsg\\{sanitized}\\final\\"),
    }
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

fn required_safe_str<'a>(
    found: Option<&'a str>,
    key: &'static str,
    max: usize,
) -> Result<&'a str, GpError> {
    let value = found.ok_or(GpError::MissingField(key))?;
    check_text(value, key, max)?;
    Ok(value)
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
