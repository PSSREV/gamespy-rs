//! Explicit startup and callback composition. No listener or identity policy.
use gamespy_proto::{authservice, http};
use gamespy_runtime::auth::{
    self, Refusal, Runtime,
    authority::{Authority, CredentialBinding, Login},
};

/// Implement with your token/ticket validator, GP identity and active store.
pub trait Application {
    fn authenticate_ticket(
        &self,
        request: &authservice::CertLoginRequest,
    ) -> Result<authservice::CertLoginResponse, Refusal>;
    fn authenticate_remote(
        &self,
        request: &authservice::RemoteAuthRequest,
    ) -> Result<Login, Refusal>;
    /// Retain atomically before returning Ok; failures must not authorize login.
    fn retain(&self, binding: &CredentialBinding) -> Result<(), Refusal>;
}

pub fn dispatch(
    runtime: &Runtime,
    application: &impl Application,
    request: &http::Request,
) -> auth::Handled {
    runtime.handle_request(
        request,
        |login| application.authenticate_ticket(login),
        |login| application.authenticate_remote(login),
        |binding| application.retain(binding),
    )
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args_os()
        .nth(1)
        .ok_or("usage: auth <explicit-authority.pem>")?;
    // Resolve/select the file in the embedding application, not the library.
    // Propagate every failure before starting any authentication transport.
    let authority = Authority::from_reader(std::fs::File::open(path)?)?;
    let _runtime = Runtime::new(authority);
    println!("AuthService runtime initialized");
    Ok(())
}
