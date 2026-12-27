#[cfg(test)]
use gamespy_server::error;
use gamespy_server::{api, rpc};
use rootcause::prelude::*;
use std::process::ExitCode;
use tracing_subscriber::{filter::Targets, fmt::format::FmtSpan, prelude::*};

mod auth_hooks;
mod bootstrap;
mod credentials;
mod daemon;
mod fixture_sequence;
mod frontend_service;
mod gp_login;
mod rate_limit;
mod report;
mod state;
mod with_game_id;

fn main() -> ExitCode {
    tracing_subscriber::registry()
        .with(Targets::new().with_target("gamespy_server", tracing::Level::INFO))
        .with(rootcause_tracing::RootcauseLayer)
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(std::io::stderr)
                .with_span_events(FmtSpan::NEW | FmtSpan::CLOSE),
        )
        .init();
    report::install_hooks();

    match try_main() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(
                service = "daemon",
                event = "failed",
                error = %report::flatten(&error),
            );
            ExitCode::FAILURE
        }
    }
}

fn try_main() -> rootcause::Result<()> {
    let mut args = std::env::args_os().skip(1);
    match (args.next(), args.next(), args.next()) {
        (Some(flag), Some(path), None) if flag == "--config" => {
            let config = daemon::Config::load(&path).context("load daemon config")?;
            daemon::run(config)
        }
        _ => bail!("usage: gamespy-server --config <file>"),
    }
}

#[cfg(test)]
pub(crate) fn test_authority_pem() -> &'static [u8] {
    use rsa::pkcs8::{EncodePrivateKey, LineEnding};
    use std::sync::OnceLock;
    static PEM: OnceLock<Vec<u8>> = OnceLock::new();
    PEM.get_or_init(|| {
        let mut rng = getrandom::SysRng;
        let key = rsa::PrivateKey::new(&mut rng, 1024).unwrap();
        key.to_pkcs8_pem(LineEnding::LF)
            .unwrap()
            .as_bytes()
            .to_vec()
    })
}
