use super::*;

#[test]
fn normalize_oauth_scopes_defaults_to_client_global_intersection() {
    let normalized =
        normalize_oauth_scopes(None, "project:write runtime:read agent:poll admin").unwrap();

    assert_eq!(normalized, "runtime:read project:write");
}

#[test]
fn normalize_oauth_scopes_default_rejects_empty_intersection() {
    let err = normalize_oauth_scopes(None, "agent:poll admin unknown").unwrap_err();

    assert_eq!(err, OAuthAuthorizeError::InvalidScope("empty scope"));
}

#[test]
fn normalize_oauth_scopes_requested_subset_success() {
    let normalized = normalize_oauth_scopes(
        Some("project:write runtime:read"),
        "runtime:read project:read project:write",
    )
    .unwrap();

    assert_eq!(normalized, "runtime:read project:write");
}

#[test]
fn normalize_oauth_scopes_accepts_offline_access_without_expanding_client_permissions() {
    let normalized =
        normalize_oauth_scopes(Some("offline_access runtime:read"), "runtime:read").unwrap();

    assert_eq!(normalized, "runtime:read offline_access");
}

#[test]
fn oauth_discovery_scopes_include_offline_access_but_permission_registry_does_not() {
    assert!(oauth_discovery_scopes_supported().contains(&OAUTH_OFFLINE_ACCESS_SCOPE));
    assert!(!oauth_scopes_supported().contains(&OAUTH_OFFLINE_ACCESS_SCOPE));
}

#[test]
fn direct_shared_key_model_scopes_are_all_oauth_delegable() {
    for scope in crate::auth::DIRECT_SHARED_KEY_MODEL_SCOPES {
        assert!(
            oauth_scopes_supported().contains(scope),
            "direct shared-key model scope {scope} must be present in the OAuth permission registry"
        );
    }
}

#[test]
fn normalize_oauth_scopes_deduplicates_and_orders() {
    let normalized = normalize_oauth_scopes(
        Some("project:write runtime:read runtime:read"),
        "runtime:read project:read project:write",
    )
    .unwrap();

    assert_eq!(normalized, "runtime:read project:write");
}

#[test]
fn normalize_oauth_scopes_rejects_unknown_scope() {
    let err = normalize_oauth_scopes(Some("unknown"), "runtime:read unknown").unwrap_err();

    assert_eq!(err, OAuthAuthorizeError::InvalidScope("invalid scope"));
}

#[test]
fn normalize_oauth_scopes_rejects_scope_not_allowed_by_client() {
    let err = normalize_oauth_scopes(Some("runtime:read"), "project:read").unwrap_err();

    assert_eq!(err, OAuthAuthorizeError::InvalidScope("invalid scope"));
}

#[test]
fn normalize_oauth_scopes_rejects_agent_scope() {
    let err = normalize_oauth_scopes(Some("agent:poll"), "agent:poll").unwrap_err();

    assert_eq!(err, OAuthAuthorizeError::InvalidScope("invalid scope"));
}

#[test]
fn normalize_oauth_scopes_rejects_admin_scope() {
    let err = normalize_oauth_scopes(Some("admin"), "admin").unwrap_err();

    assert_eq!(err, OAuthAuthorizeError::InvalidScope("invalid scope"));
}

#[test]
fn normalize_oauth_scopes_treats_empty_requested_as_default() {
    let normalized =
        normalize_oauth_scopes(Some(" \t\n"), "project:write runtime:read admin").unwrap();

    assert_eq!(normalized, "runtime:read project:write");
}

#[test]
fn dynamically_registered_clients_narrow_global_discovery_scopes_without_widening_authority() {
    let (_tmp, db) = test_db();
    let owner = seed_user(&db, "scope-owner");
    let (mut client, _) = seed_client(&db, &owner, "manual");
    let global = oauth_discovery_scopes_supported().join(" ");

    // Manual and dynamic clients both narrow; neither receives scopes outside
    // its stored allow-list.
    let manual = scope_registry::normalize_authorize_scopes(Some(&global), &client, false).unwrap();
    assert_eq!(manual, "runtime:read project:read offline_access");
    assert!(!manual.contains("account:manage"));
    assert!(!manual.contains("admin"));
    assert!(!manual.contains("computer:control"));

    client.dynamic_registration = Some(crate::models::DynamicClientRegistration {
        issuer: "https://example.test".to_string(),
        auth_method: crate::models::DynamicClientAuth::Post,
        refresh: true,
    });
    client.allowed_scopes = webcodex_core::authority::profiles::LOCAL_USER.join(" ");
    let narrowed =
        scope_registry::normalize_authorize_scopes(Some(&global), &client, true).unwrap();
    assert_eq!(
        narrowed,
        format!("{} offline_access", client.allowed_scopes)
    );
    assert!(!narrowed.contains("account:manage"));
    assert!(!narrowed.contains("computer:control"));

    client.allowed_scopes = format!("{} account:manage", client.allowed_scopes);
    let public_grant =
        scope_registry::normalize_authorize_scopes(Some(&global), &client, true).unwrap();
    assert!(!public_grant
        .split_whitespace()
        .any(|scope| scope == "account:manage"));
    assert!(!public_grant
        .split_whitespace()
        .any(|scope| scope == "admin"));
    let private_grant = scope_registry::normalize_authorize_scopes(
        Some("runtime:read account:manage"),
        &client,
        false,
    )
    .unwrap();
    assert!(private_grant
        .split_whitespace()
        .any(|scope| scope == "account:manage"));

    // Unknown scopes and a request with no permitted WebCodex permission fail closed.
    assert_eq!(
        scope_registry::normalize_authorize_scopes(Some("runtime:read unknown"), &client, true)
            .unwrap_err(),
        OAuthAuthorizeError::InvalidScope("invalid scope")
    );
    assert_eq!(
        scope_registry::normalize_authorize_scopes(
            Some("account:manage offline_access"),
            &client,
            true
        )
        .unwrap_err(),
        OAuthAuthorizeError::InvalidScope("empty scope")
    );
}

#[test]
fn public_ingress_discovery_omits_account_administration_and_keeps_offline_access() {
    let scopes = scope_registry::oauth_public_ingress_discovery_scopes();
    assert!(scopes.contains(&"offline_access"));
    assert!(scopes.contains(&"runtime:read"));
    assert!(!scopes
        .iter()
        .any(|scope| *scope == "account:manage" || *scope == "admin"));
    assert!(oauth_discovery_scopes_supported().contains(&"account:manage"));
}

#[test]
fn oauth_failure_diagnostics_keep_scope_names_and_drop_credentials() {
    let requested = "runtime:read account:manage offline_access Bearer private-pat eyJhbGciOiJsecret.payload.signature client_secret=super-secret";
    let line = scope_registry::oauth_failure_line(
        "registration",
        "invalid_client_metadata",
        "dcr",
        Some(requested),
        "trace-fixture",
    );
    assert!(line.contains("stage=registration"));
    assert!(line.contains("error=invalid_client_metadata"));
    assert!(line.contains("client=dcr"));
    assert!(line.contains("account:manage"));
    assert!(line.contains("offline_access"));
    assert!(line.contains("trace=trace-fixture"));
    assert!(!line.contains("private-pat"));
    assert!(!line.contains("eyJ"));
    assert!(!line.contains("super-secret"));
    assert!(!line.to_ascii_lowercase().contains("bearer"));
    assert!(!line.contains("client_secret"));
}
