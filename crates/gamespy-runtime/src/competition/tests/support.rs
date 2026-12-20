//! Synthetic policy only. No RSA verification or real-client acceptance claim.
use super::super::*;
use std::sync::{
    Mutex,
    atomic::{AtomicBool, Ordering},
};

pub const SESSION: Session = Session {
    session_id: [1; 16],
    connection_id: [2; 16],
};

#[derive(Default)]
pub struct State {
    pub live: bool,
    pub intended: bool,
    pub reports: Vec<Vec<u8>>,
}

#[derive(Default)]
pub struct Store {
    pub state: Mutex<State>,
    pub fail: AtomicBool,
    pub pause: AtomicBool,
    pub allow_reports: AtomicBool,
}

impl Backend for Store {
    type Principal = (u32, u32, u32, u32);

    async fn authenticate(&self, credentials: Credentials<'_>) -> Result<Self::Principal, Refusal> {
        // Exact synthetic credential binding includes game, profile, issuer,
        // key and proof. Real applications call the RSA verifier/store here.
        if credentials.game_id != 42
            || credentials.certificate
                != "<certificate><profileid>7</profileid><issuer>9</issuer><key>11</key></certificate>"
            || credentials.proof != &[0x11; 16]
        {
            return Err(Refusal::Authentication);
        }
        Ok((42, 7, 9, 11))
    }

    async fn create(
        &self,
        _: &Self::Principal,
        operation: wire::Operation,
        platform: Option<u32>,
    ) -> Result<Session, Refusal> {
        assert!(matches!(
            operation,
            wire::Operation::CreateSession | wire::Operation::CreateMatchlessSession
        ));
        assert_eq!(platform, None);
        if self.fail.load(Ordering::Relaxed) {
            return Err(Refusal::Persistence);
        }
        self.state.lock().unwrap().live = true;
        // Fixed IDs are confined to the fixture, never production entropy.
        Ok(SESSION)
    }

    async fn intend(
        &self,
        _: &Self::Principal,
        session: Session,
        authoritative: bool,
    ) -> Result<[u8; 16], Refusal> {
        let mut state = self.state.lock().unwrap();
        if !state.live
            || session.session_id != SESSION.session_id
            || (session.connection_id != SESSION.connection_id && session.connection_id != [0; 16])
            || !authoritative
        {
            return Err(Refusal::Session);
        }
        if self.fail.load(Ordering::Relaxed) {
            return Err(Refusal::Persistence);
        }
        state.intended = true;
        Ok(SESSION.connection_id)
    }

    fn supports_report(&self, _: &Self::Principal, report: &wire::Report) -> bool {
        self.allow_reports.load(Ordering::Relaxed) && report.developer_version == 3
    }

    async fn submit(
        &self,
        _: &Self::Principal,
        session: Session,
        _: Option<bool>,
        report: &wire::Report,
        raw: &[u8],
    ) -> Result<Submission, Refusal> {
        if self.pause.load(Ordering::Relaxed) {
            std::future::pending::<()>().await;
        }
        let mut state = self.state.lock().unwrap();
        if !state.live || !state.intended || session != SESSION {
            return Err(Refusal::Session);
        }
        if report.players.len() != 1
            || report.players[0].connection_id != SESSION.connection_id
            || report.players[0].auth_hash != [0x11; 16]
        {
            return Err(Refusal::Session);
        }
        if !report.global_values.is_empty() || !report.players[0].values.is_empty() {
            return Err(Refusal::Unsupported);
        }
        if self.fail.load(Ordering::Relaxed) {
            return Err(Refusal::Persistence);
        }
        if state.reports.iter().any(|prior| prior == raw) {
            return Ok(Submission::Duplicate);
        }
        state.reports.push(raw.to_vec());
        Ok(Submission::Committed)
    }
}

pub fn xml(operation: &str) -> String {
    let session = if matches!(operation, "SetReportIntention" | "SubmitReport") {
        format!(
            "<csid>{}</csid><ccid>{}</ccid>",
            wire::format_guid(&SESSION.session_id),
            wire::format_guid(&SESSION.connection_id)
        )
    } else {
        String::new()
    };
    let intention = if operation == "SetReportIntention" {
        "<authoritative>1</authoritative>"
    } else {
        ""
    };
    format!(
        "<s:Envelope xmlns:s='http://schemas.xmlsoap.org/soap/envelope/'><s:Body><{operation} xmlns='{}'><gameid>42</gameid><certificate><profileid>7</profileid><issuer>9</issuer><key>11</key></certificate><proof>{}</proof>{session}{intention}</{operation}></s:Body></s:Envelope>",
        wire::NAMESPACE,
        "11".repeat(16)
    )
}

pub async fn dispatch(store: &Store, body: &[u8], dime: bool) -> Result<Reply, Error> {
    let request = http::RawRequest {
        method: "POST",
        target: wire::PATH,
        host: None,
        soap_action: None,
        keep_alive: false,
        content_type: Some(if dime { "application/dime" } else { "text/xml" }),
        body,
    };
    handle_request(&request, "127.0.0.1:1234".parse().unwrap(), store).await
}

/// Independently laid out zero-team synthetic report, one player, no stats.
/// This tests dispatch through the existing decoder, not F.E.A.R. 2 compatibility.
pub fn report() -> Vec<u8> {
    let mut bytes = vec![0; 110];
    for (at, value) in [(0, 2u32), (4, 3), (44, 20), (48, 16), (52, 4), (60, 2)] {
        bytes[at..at + 4].copy_from_slice(&value.to_be_bytes());
    }
    bytes[32..34].copy_from_slice(&1u16.to_be_bytes());
    bytes[68..84].copy_from_slice(&SESSION.connection_id);
    bytes[88..104].copy_from_slice(&[0x11; 16]);
    checksum(&mut bytes);
    bytes
}

pub fn checksum(bytes: &mut [u8]) {
    bytes[8..24].fill(0);
    let digest = md5::compute(&*bytes);
    bytes[8..24].copy_from_slice(&digest.0);
}

pub fn dime(xml: &str, report: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for (flags, format, id, kind, data) in [
        (
            0x0c,
            0x20,
            &b""[..],
            &b"http://schemas.xmlsoap.org/soap/envelope/"[..],
            xml.as_bytes(),
        ),
        (0x0a, 0x10, &b"report"[..], &b"application/bin"[..], report),
    ] {
        out.extend_from_slice(&[flags, format, 0, 0]);
        out.extend_from_slice(&(id.len() as u16).to_be_bytes());
        out.extend_from_slice(&(kind.len() as u16).to_be_bytes());
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        for part in [id, kind, data] {
            out.extend_from_slice(part);
            out.resize(out.len().next_multiple_of(4), 0);
        }
    }
    out
}

pub async fn ready(store: &Store) {
    store.allow_reports.store(true, Ordering::Relaxed);
    assert!(
        dispatch(store, xml("CreateSession").as_bytes(), false)
            .await
            .unwrap()
            .refusal
            .is_none()
    );
    assert!(
        dispatch(store, xml("SetReportIntention").as_bytes(), false)
            .await
            .unwrap()
            .refusal
            .is_none()
    );
}
