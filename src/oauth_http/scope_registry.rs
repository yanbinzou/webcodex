use crate::auth::scopes;

use super::OAuthAuthorizeError;

/// Non-agent scopes that OAuth2 clients may request. Runner transport scopes
/// (`agent:*`) are excluded because OAuth2 access tokens are rejected on agent
/// transport surfaces. `admin` is never requestable: managed grants can only
/// inherit it internally from an admin PAT authorizing its own client.
const OAUTH_SCOPES_SUPPORTED: &[&str] = &[
    scopes::SCOPE_RUNTIME_READ,
    scopes::SCOPE_RUNNER_MANAGE,
    scopes::SCOPE_SESSION_COLLABORATE,
    scopes::SCOPE_COMMUNICATION_READ,
    scopes::SCOPE_COMMUNICATION_MANAGE,
    scopes::SCOPE_PROJECT_READ,
    scopes::SCOPE_PROJECT_WRITE,
    scopes::SCOPE_MEMORY_READ,
    scopes::SCOPE_MEMORY_MANAGE,
    scopes::SCOPE_JOB_RUN,
    scopes::SCOPE_JOB_DETACH,
    scopes::SCOPE_BROWSER_READ,
    scopes::SCOPE_BROWSER_CONTROL,
    scopes::SCOPE_BROWSER_LAUNCH,
    scopes::SCOPE_COMPUTER_READ,
    scopes::SCOPE_COMPUTER_CONTROL,
    scopes::SCOPE_COMPUTER_LAUNCH,
    scopes::SCOPE_COMPUTER_DISPLAY_READ,
    scopes::SCOPE_COMPUTER_POINTER_CONTROL,
    scopes::SCOPE_COMPUTER_CLIPBOARD_READ,
    scopes::SCOPE_COMPUTER_CLIPBOARD_WRITE,
    scopes::SCOPE_MCP_LOCAL,
    scopes::SCOPE_PLUGIN_INSPECT,
    scopes::SCOPE_PLUGIN_INVOKE,
    scopes::SCOPE_PLUGIN_MANAGE,
    scopes::SCOPE_SSH_LOCAL,
    scopes::SCOPE_CODING_AGENT_RUN,
    scopes::SCOPE_ACCOUNT_MANAGE,
];

/// Protocol-level scope used by OAuth clients to request refresh-token access.
/// It does not grant any WebCodex API permission by itself and therefore is not
/// stored in a client's `allowed_scopes` permission allow-list.
pub(crate) const OAUTH_OFFLINE_ACCESS_SCOPE: &str = "offline_access";

/// Return the canonical global OAuth scope registry.
///
/// The order is stable and is used for authorization-time normalization.
pub(crate) fn oauth_scopes_supported() -> &'static [&'static str] {
    OAUTH_SCOPES_SUPPORTED
}

/// Return scopes advertised through OAuth authorization-server discovery. This
/// includes WebCodex permission scopes plus protocol capabilities such as
/// `offline_access`.
pub(crate) fn oauth_discovery_scopes_supported() -> Vec<&'static str> {
    let mut scopes = oauth_scopes_supported().to_vec();
    scopes.push(OAUTH_OFFLINE_ACCESS_SCOPE);
    scopes
}

/// Normalize authorize-time OAuth scopes against a registered client's allowed
/// scopes and the global OAuth scope registry.
///
/// If `requested` is absent or ASCII-whitespace-only, default to the
/// intersection of `client_allowed` and the WebCodex permission-scope registry.
/// When `requested` is present, permission scopes must also be allowed by the
/// registered client. Protocol scopes such as `offline_access` are accepted
/// independently because they confer no WebCodex API permission and refresh
/// tokens were already issued by the pre-existing flow. Output is deduplicated
/// and ordered by permission scope first, then protocol scope.
pub(crate) fn normalize_oauth_scopes(
    requested: Option<&str>,
    client_allowed: &str,
) -> Result<String, OAuthAuthorizeError> {
    let client_allowed: std::collections::HashSet<&str> =
        client_allowed.split_ascii_whitespace().collect();

    let normalized = match requested {
        Some(raw) if raw.split_ascii_whitespace().next().is_some() => {
            let mut requested_scopes = std::collections::HashSet::new();
            for scope in raw.split_ascii_whitespace() {
                if oauth_scopes_supported().contains(&scope) {
                    if !client_allowed.contains(scope) {
                        return Err(OAuthAuthorizeError::InvalidScope("invalid scope"));
                    }
                } else if scope != OAUTH_OFFLINE_ACCESS_SCOPE {
                    return Err(OAuthAuthorizeError::InvalidScope("invalid scope"));
                }
                requested_scopes.insert(scope);
            }

            let mut normalized = oauth_scopes_supported()
                .iter()
                .copied()
                .filter(|scope| requested_scopes.contains(scope))
                .collect::<Vec<_>>();
            if requested_scopes.contains(OAUTH_OFFLINE_ACCESS_SCOPE) {
                normalized.push(OAUTH_OFFLINE_ACCESS_SCOPE);
            }
            normalized
        }
        _ => oauth_scopes_supported()
            .iter()
            .copied()
            .filter(|scope| client_allowed.contains(scope))
            .collect::<Vec<_>>(),
    };

    if normalized.is_empty() {
        return Err(OAuthAuthorizeError::InvalidScope("empty scope"));
    }

    Ok(normalized.join(" "))
}

/// Permissions a Cloudflare public ingress can grant. `account:manage` and
/// `admin` stay off this entry even when the global registry contains them.
pub(crate) fn oauth_public_ingress_permission_scopes() -> Vec<&'static str> {
    oauth_scopes_supported()
        .iter()
        .copied()
        .filter(|scope| !matches!(*scope, "admin" | "account:manage"))
        .collect()
}

pub(crate) fn oauth_public_ingress_discovery_scopes() -> Vec<&'static str> {
    let mut scopes = oauth_public_ingress_permission_scopes();
    scopes.push(OAUTH_OFFLINE_ACCESS_SCOPE);
    scopes
}

/// Only canonical scope names are safe to write. Credentials, headers and
/// arbitrary request text never match this allow-list.
pub(crate) fn diagnostic_scope(scope: &str) -> Option<&str> {
    (scope == OAUTH_OFFLINE_ACCESS_SCOPE
        || scope == "admin"
        || oauth_scopes_supported().contains(&scope))
    .then_some(scope)
}

pub(crate) fn oauth_failure_line(
    stage: &str,
    error_code: &str,
    client_kind: &str,
    requested: Option<&str>,
    trace_id: &str,
) -> String {
    let rejected = requested
        .unwrap_or("")
        .split_ascii_whitespace()
        .filter_map(diagnostic_scope)
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "stage={stage} error={error_code} client={client_kind} rejected_scopes={rejected} trace={trace_id}"
    )
}

pub(crate) fn record_oauth_failure(
    stage: &'static str,
    error_code: &'static str,
    client_kind: &'static str,
    requested: Option<&str>,
) {
    let trace_id = uuid::Uuid::new_v4().simple().to_string();
    tracing::warn!(
        target: "webcodex_oauth",
        "{}",
        oauth_failure_line(stage, error_code, client_kind, requested, &trace_id)
    );
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OauthGrant {
    pub granted: String,
    pub rejected: Vec<String>,
}

/// `requested ∩ allow_list ∩ entry ceiling`, plus `offline_access` when asked.
/// Unknown tokens fail closed. A request that keeps no WebCodex permission does
/// not fall back to the client's full allow-list. Public ingress also drops
/// `account:manage` and `admin` even if a stored allow-list still names them.
pub(crate) fn narrow_oauth_grant(
    requested: Option<&str>,
    allow_list: &str,
    public_ingress: bool,
) -> Result<OauthGrant, OAuthAuthorizeError> {
    let allowed: std::collections::HashSet<&str> = allow_list.split_ascii_whitespace().collect();
    let denied = public_ingress;
    let raw = requested.filter(|value| value.split_ascii_whitespace().next().is_some());
    let mut rejected = Vec::new();
    let selected: Vec<&str> = if let Some(raw) = raw {
        let mut kept = Vec::new();
        for scope in raw.split_ascii_whitespace() {
            if scope != OAUTH_OFFLINE_ACCESS_SCOPE && !oauth_scopes_supported().contains(&scope) {
                return Err(OAuthAuthorizeError::InvalidScope("invalid scope"));
            }
            let blocked = scope != OAUTH_OFFLINE_ACCESS_SCOPE
                && (denied && matches!(scope, "admin" | "account:manage")
                    || !allowed.contains(scope));
            if blocked {
                if let Some(safe) = diagnostic_scope(scope) {
                    if !rejected.iter().any(|existing| existing == safe) {
                        rejected.push(safe.to_owned());
                    }
                }
            } else if !kept.contains(&scope) {
                kept.push(scope);
            }
        }
        if !kept
            .iter()
            .any(|scope| *scope != OAUTH_OFFLINE_ACCESS_SCOPE)
        {
            return Err(OAuthAuthorizeError::InvalidScope("empty scope"));
        }
        kept
    } else {
        Vec::new()
    };
    let granted = if raw.is_some() {
        normalize_oauth_scopes(Some(&selected.join(" ")), allow_list)?
    } else {
        let scopes = oauth_scopes_supported()
            .iter()
            .copied()
            .filter(|scope| allowed.contains(scope))
            .filter(|scope| !denied || !matches!(*scope, "admin" | "account:manage"))
            .collect::<Vec<_>>();
        if scopes.is_empty() {
            return Err(OAuthAuthorizeError::InvalidScope("empty scope"));
        }
        scopes.join(" ")
    };
    Ok(OauthGrant { granted, rejected })
}

/// OAuth hosts, including Claude, may request every advertised scope. Narrow
/// the grant for both dynamic and manual clients. Never widen the stored
/// allow-list.
pub(crate) fn normalize_authorize_scopes(
    requested: Option<&str>,
    client: &crate::models::OAuthClientRecord,
    public_ingress: bool,
) -> Result<String, OAuthAuthorizeError> {
    Ok(narrow_oauth_grant(requested, &client.allowed_scopes, public_ingress)?.granted)
}
