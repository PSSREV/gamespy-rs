use super::*;

#[test]
fn dialect_descriptor_maps_methods_fields_roots_and_extras() {
    assert_eq!(
        AuthDialect::from_method_name(CERT_LOGIN_METHOD),
        Some((AuthMethodKind::CertLogin, AuthDialect::Standard))
    );
    assert_eq!(
        AuthDialect::from_method_name(REMOTE_AUTH_METHOD),
        Some((AuthMethodKind::RemoteAuth, AuthDialect::Standard))
    );
    assert_eq!(
        AuthDialect::from_method_name(CERT_LOGIN_METHOD_WITH_GAME_ID),
        Some((AuthMethodKind::CertLogin, AuthDialect::WithGameId))
    );
    assert_eq!(
        AuthDialect::from_method_name(REMOTE_AUTH_METHOD_WITH_GAME_ID),
        Some((AuthMethodKind::RemoteAuth, AuthDialect::WithGameId))
    );
    assert_eq!(AuthDialect::from_method_name("LoginUniqueNick"), None);

    assert_eq!(
        AuthDialect::Standard.method_name(AuthMethodKind::CertLogin),
        CERT_LOGIN_METHOD
    );
    assert_eq!(
        AuthDialect::Standard.method_name(AuthMethodKind::RemoteAuth),
        REMOTE_AUTH_METHOD
    );
    assert_eq!(
        AuthDialect::WithGameId.method_name(AuthMethodKind::CertLogin),
        CERT_LOGIN_METHOD_WITH_GAME_ID
    );
    assert_eq!(
        AuthDialect::WithGameId.method_name(AuthMethodKind::RemoteAuth),
        REMOTE_AUTH_METHOD_WITH_GAME_ID
    );

    assert!(!AuthDialect::Standard.remote_auth_requires_game_id());
    assert!(AuthDialect::WithGameId.remote_auth_requires_game_id());
    assert!(
        !AuthDialect::Standard
            .allowed_request_fields(AuthMethodKind::RemoteAuth)
            .contains(&"gameid")
    );
    assert!(
        AuthDialect::WithGameId
            .allowed_request_fields(AuthMethodKind::RemoteAuth)
            .contains(&"gameid")
    );

    assert_eq!(
        AuthDialect::Standard.result_root_name(AuthMethodKind::CertLogin),
        "LoginPs3CertResult"
    );
    assert_eq!(
        AuthDialect::Standard.result_root_name(AuthMethodKind::RemoteAuth),
        "LoginRemoteAuthResult"
    );
    assert_eq!(
        AuthDialect::WithGameId.result_root_name(AuthMethodKind::CertLogin),
        "LoginPs3CertWithGameIdResult"
    );
    assert_eq!(
        AuthDialect::WithGameId.result_root_name(AuthMethodKind::RemoteAuth),
        "LoginRemoteAuthWithGameIdResult"
    );

    assert!(AuthDialect::Standard.certificate_extra_fields().is_empty());
    assert_eq!(
        AuthDialect::WithGameId.certificate_extra_fields(),
        &[("timestamp", "0")]
    );
}
