//! Bounded Cloudflare connector recovery and redacted diagnostics.
//!
//! Decisions are pure so tests can simulate a live process with zero edge
//! connections, a long `/ready` 503, and repeated QUIC failures without
//! spawning cloudflared. Restarting one connector never touches another tunnel.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub(crate) const DIAGNOSTIC_LOG_MAX_BYTES: u64 = 256 * 1024;
const SNAPSHOT_MAX_BYTES: usize = 4 * 1024;
const REASON_MAX_CHARS: usize = 160;
const UNHEALTHY_GRACE: Duration = Duration::from_secs(20);
const PROCESS_EXIT_GRACE: Duration = Duration::from_secs(2);
const BACKOFF_BASE: Duration = Duration::from_secs(2);
const BACKOFF_CAP: Duration = Duration::from_secs(60);
const RESTART_WINDOW: Duration = Duration::from_secs(15 * 60);
const MAX_RESTARTS_PER_WINDOW: usize = 5;
const QUIC_FAILURES_BEFORE_HTTP2: u32 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EffectiveProtocol {
    Auto,
    Quic,
    Http2,
}

impl EffectiveProtocol {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Quic => "quic",
            Self::Http2 => "http2",
        }
    }

    /// `None` omits `--protocol`, which is cloudflared's auto default.
    pub(crate) fn cloudflared_flag(self) -> Option<&'static str> {
        match self {
            Self::Auto => None,
            Self::Quic => Some("quic"),
            Self::Http2 => Some("http2"),
        }
    }

    fn from_requested(protocol: webcodex_environment::CloudflareTransportProtocol) -> Self {
        match protocol {
            webcodex_environment::CloudflareTransportProtocol::Auto => Self::Auto,
            webcodex_environment::CloudflareTransportProtocol::Quic => Self::Quic,
            webcodex_environment::CloudflareTransportProtocol::Http2 => Self::Http2,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HealthSample {
    pub now: std::time::Instant,
    pub now_ms: u64,
    pub process_alive: bool,
    pub ready_ok: bool,
    pub ready_unavailable: bool,
    pub metrics_edges: Option<u32>,
    pub log_edges: u32,
    pub quic_failures: u32,
    pub active_protocol: Option<EffectiveProtocol>,
    pub disconnect_reason: Option<String>,
    pub start_failure: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RecoveryAction {
    Continue,
    Restart {
        delay: Duration,
        protocol: EffectiveProtocol,
    },
    /// The sliding window is full. Wait, do not spawn another process.
    Wait {
        delay: Duration,
    },
}

#[derive(Debug, Clone)]
pub(crate) struct RecoveryController {
    requested: EffectiveProtocol,
    effective: EffectiveProtocol,
    fallback: bool,
    ever_connected: bool,
    unhealthy_since: Option<std::time::Instant>,
    restart_times: Vec<std::time::Instant>,
    restarting: bool,
    quic_failures_seen: u32,
    pub reconnect_count: u64,
    pub last_reconnect_ms: Option<u64>,
    pub last_start_failure: Option<String>,
    pub last_disconnect_reason: Option<String>,
    pub edge_connections: u32,
    pub active_protocol: Option<EffectiveProtocol>,
}

impl RecoveryController {
    pub(crate) fn new(requested: webcodex_environment::CloudflareTransportProtocol) -> Self {
        let requested = EffectiveProtocol::from_requested(requested);
        Self {
            requested,
            effective: requested,
            fallback: false,
            ever_connected: false,
            unhealthy_since: None,
            restart_times: Vec::new(),
            restarting: false,
            quic_failures_seen: 0,
            reconnect_count: 0,
            last_reconnect_ms: None,
            last_start_failure: None,
            last_disconnect_reason: None,
            edge_connections: 0,
            active_protocol: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn effective(&self) -> EffectiveProtocol {
        self.effective
    }

    pub(crate) fn force_http2_fallback(&mut self) {
        if self.requested == EffectiveProtocol::Auto {
            self.fallback = true;
            self.effective = EffectiveProtocol::Http2;
        }
    }

    #[cfg(test)]
    pub(crate) fn fallback(&self) -> bool {
        self.fallback
    }

    pub(crate) fn note_spawn_finished(&mut self) {
        self.restarting = false;
    }

    pub(crate) fn decide(&mut self, sample: &HealthSample) -> RecoveryAction {
        if let Some(reason) = sample
            .start_failure
            .as_deref()
            .filter(|reason| !reason.is_empty())
        {
            self.last_start_failure = Some(bound_reason(reason));
        }
        if let Some(protocol) = sample.active_protocol {
            if matches!(protocol, EffectiveProtocol::Quic | EffectiveProtocol::Http2) {
                self.active_protocol = Some(protocol);
            }
        }
        self.edge_connections = sample.metrics_edges.unwrap_or(sample.log_edges);
        self.consider_quic_fallback(sample);

        if self.is_healthy(sample) {
            if sample.metrics_edges.is_some_and(|count| count > 0)
                || sample.ready_ok
                || sample.log_edges > 0
            {
                self.ever_connected = true;
            }
            self.unhealthy_since = None;
            self.quic_failures_seen = sample.quic_failures;
            return RecoveryAction::Continue;
        }

        if let Some(reason) = sample.disconnect_reason.as_deref() {
            self.last_disconnect_reason = Some(bound_reason(reason));
        } else if sample.ready_unavailable && self.last_disconnect_reason.is_none() {
            self.last_disconnect_reason = Some("ready_unavailable".to_owned());
        } else if sample.metrics_edges == Some(0) && self.ever_connected {
            self.last_disconnect_reason = Some("edge_connections_lost".to_owned());
        } else if !sample.process_alive && self.last_disconnect_reason.is_none() {
            self.last_disconnect_reason = Some("process_exited".to_owned());
        }

        if self.restarting {
            return RecoveryAction::Continue;
        }
        let since = *self.unhealthy_since.get_or_insert(sample.now);
        let grace = if sample.process_alive {
            UNHEALTHY_GRACE
        } else {
            PROCESS_EXIT_GRACE
        };
        if sample.now.saturating_duration_since(since) < grace {
            return RecoveryAction::Continue;
        }
        self.restart_times
            .retain(|time| sample.now.saturating_duration_since(*time) < RESTART_WINDOW);
        if self.restart_times.len() >= MAX_RESTARTS_PER_WINDOW {
            let oldest = self.restart_times[0];
            let elapsed = sample.now.saturating_duration_since(oldest);
            let delay = RESTART_WINDOW
                .saturating_sub(elapsed)
                .max(Duration::from_secs(1));
            return RecoveryAction::Wait { delay };
        }
        let shift = self.restart_times.len().min(5) as u32;
        let delay = BACKOFF_BASE.saturating_mul(1_u32 << shift).min(BACKOFF_CAP);
        self.restarting = true;
        RecoveryAction::Restart {
            delay,
            protocol: self.effective,
        }
    }

    /// A healthy sample during backoff cancels a restart that has not spawned.
    pub(crate) fn cancel_pending(&mut self) {
        self.restarting = false;
        self.unhealthy_since = None;
    }

    pub(crate) fn commit_restart(&mut self, now: std::time::Instant, now_ms: u64) {
        self.restart_times.push(now);
        self.reconnect_count = self.reconnect_count.saturating_add(1);
        self.last_reconnect_ms = Some(now_ms);
        self.restarting = true;
        self.unhealthy_since = None;
        self.quic_failures_seen = 0;
    }

    pub(crate) fn is_healthy(&self, sample: &HealthSample) -> bool {
        if !sample.process_alive {
            return false;
        }
        if sample.ready_unavailable {
            return false;
        }
        if sample.metrics_edges == Some(0) {
            return false;
        }
        if sample.metrics_edges.is_some_and(|count| count > 0) || sample.ready_ok {
            return true;
        }
        if sample.log_edges > 0 {
            return true;
        }
        // Metrics and logs are both silent. Before the first registration this
        // is still startup, not a dropped tunnel. Afterward it is unhealthy.
        !self.ever_connected
    }

    fn consider_quic_fallback(&mut self, sample: &HealthSample) {
        if self.requested != EffectiveProtocol::Auto || self.fallback {
            return;
        }
        if sample.quic_failures.saturating_sub(self.quic_failures_seen) == 0
            && sample.quic_failures < QUIC_FAILURES_BEFORE_HTTP2
        {
            return;
        }
        if sample.quic_failures >= QUIC_FAILURES_BEFORE_HTTP2 {
            self.fallback = true;
            self.effective = EffectiveProtocol::Http2;
            self.last_disconnect_reason = Some("quic_dial_failed".to_owned());
        }
    }

    pub(crate) fn snapshot(&self) -> DiagnosticsSnapshot {
        DiagnosticsSnapshot {
            configured_protocol: self.requested.as_str().to_owned(),
            active_protocol: self
                .active_protocol
                .map(|protocol| protocol.as_str().to_owned()),
            protocol_fallback: self.fallback,
            edge_connections: self.edge_connections,
            reconnect_count: self.reconnect_count,
            last_reconnect_unix_ms: self.last_reconnect_ms,
            last_start_failure: self.last_start_failure.clone(),
            last_disconnect_reason: self.last_disconnect_reason.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct DiagnosticsSnapshot {
    pub configured_protocol: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_protocol: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub protocol_fallback: bool,
    #[serde(default)]
    pub edge_connections: u32,
    #[serde(default)]
    pub reconnect_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_reconnect_unix_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_start_failure: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_disconnect_reason: Option<String>,
}

impl DiagnosticsSnapshot {
    pub(crate) fn sanitized(mut self) -> Option<Self> {
        self.configured_protocol = sanitize_protocol(&self.configured_protocol)?;
        if let Some(protocol) = self.active_protocol {
            self.active_protocol = sanitize_protocol(&protocol);
        }
        self.last_start_failure = self
            .last_start_failure
            .and_then(|value| safe_detail(&value));
        self.last_disconnect_reason = self
            .last_disconnect_reason
            .and_then(|value| safe_detail(&value));
        Some(self)
    }
}

fn sanitize_protocol(value: &str) -> Option<String> {
    matches!(value, "auto" | "quic" | "http2").then(|| value.to_owned())
}

fn safe_detail(value: &str) -> Option<String> {
    let redacted = redact_diagnostic(value, &[]);
    if redacted.is_empty() || redacted == "[redacted]" {
        return Some(redacted);
    }
    if contains_secret_marker(&redacted) {
        return None;
    }
    Some(redacted)
}

fn contains_secret_marker(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    lower.contains("bearer ")
        || lower.contains("authorization:")
        || lower.contains("cookie:")
        || lower.contains("set-cookie:")
        || lower.contains("token=")
        || value.contains("eyJ")
}

pub(crate) fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

pub(crate) fn bound_reason(value: &str) -> String {
    redact_diagnostic(value, &[])
}

/// Remove credentials before a line is stored or returned. Known secret values
/// are removed first; header, cookie, JWT, and long token shapes are removed
/// even when the caller does not have the original credential.
pub(crate) fn redact_diagnostic(input: &str, secrets: &[&str]) -> String {
    let mut text = input.replace(['\r', '\n', '\0'], " ");
    for secret in secrets {
        if secret.len() >= 6 {
            text = text.replace(secret, "[redacted]");
        }
    }
    text = replace_header_value(&text, "authorization");
    text = replace_header_value(&text, "cookie");
    text = replace_header_value(&text, "set-cookie");
    text = replace_prefix_token(&text, "bearer");
    text = replace_query_assignments(&text);
    text = replace_jwts(&text);
    text = replace_long_tokens(&text);
    let trimmed = text.split_whitespace().collect::<Vec<_>>().join(" ");
    truncate_chars(trimmed.trim(), REASON_MAX_CHARS)
}

fn replace_header_value(input: &str, name: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let needle = format!("{name}:");
    let mut output = String::with_capacity(input.len());
    let mut rest = input;
    let mut lower_rest = lower.as_str();
    while let Some(index) = lower_rest.find(&needle) {
        output.push_str(&rest[..index]);
        output.push_str(name);
        output.push_str(": [redacted]");
        let after = index + needle.len();
        let tail = &rest[after..];
        let skip = tail.find([',', ';']).unwrap_or(tail.len());
        rest = &tail[skip..];
        lower_rest = &lower_rest[after + skip..];
    }
    output.push_str(rest);
    output
}

fn replace_prefix_token(input: &str, prefix: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let mut output = String::with_capacity(input.len());
    let mut rest = input;
    let mut lower_rest = lower.as_str();
    while let Some(index) = lower_rest.find(prefix) {
        let after = index + prefix.len();
        let boundary_before = index == 0
            || lower_rest[..index]
                .chars()
                .next_back()
                .is_some_and(|ch| !ch.is_ascii_alphanumeric());
        let followed_by_space = lower_rest[after..].starts_with(|ch: char| ch.is_whitespace());
        if boundary_before && followed_by_space {
            output.push_str(&rest[..index]);
            output.push_str(prefix);
            output.push_str(" [redacted]");
            let tail = rest[after..].trim_start();
            let skip_lower = lower_rest[after..].len() - tail.len();
            let token_len = tail.find(char::is_whitespace).unwrap_or(tail.len());
            rest = &tail[token_len..];
            lower_rest = &lower_rest[after + skip_lower + token_len..];
        } else {
            output.push_str(&rest[..after]);
            rest = &rest[after..];
            lower_rest = &lower_rest[after..];
        }
    }
    output.push_str(rest);
    output
}

fn replace_one_assignment(input: &str, key: &str) -> String {
    let pattern = format!("{key}=");
    let lower = input.to_ascii_lowercase();
    let mut output = String::with_capacity(input.len());
    let mut cursor = input;
    let mut lower_cursor = lower.as_str();
    while let Some(index) = lower_cursor.find(&pattern) {
        output.push_str(&cursor[..index]);
        output.push_str(&pattern);
        output.push_str("[redacted]");
        let after = index + pattern.len();
        let tail = &cursor[after..];
        let skip = tail
            .find(|ch: char| ch.is_whitespace() || matches!(ch, '&' | ';' | '"' | '\''))
            .unwrap_or(tail.len());
        cursor = &tail[skip..];
        lower_cursor = &lower_cursor[after + skip..];
    }
    output.push_str(cursor);
    output
}

fn replace_query_assignments(input: &str) -> String {
    let mut current = input.to_owned();
    for key in [
        "token",
        "api_key",
        "apikey",
        "access_token",
        "refresh_token",
        "password",
    ] {
        current = replace_one_assignment(&current, key);
    }
    current
}

fn replace_jwts(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut output = String::with_capacity(input.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index..].starts_with(b"eyJ") {
            if let Some(end) = jwt_end(&bytes[index..]) {
                output.push_str("[redacted]");
                index += end;
                continue;
            }
        }
        let ch = input[index..].chars().next().unwrap_or('\u{FFFD}');
        output.push(ch);
        index += ch.len_utf8();
    }
    output
}

fn jwt_end(bytes: &[u8]) -> Option<usize> {
    let mut parts = 0;
    let mut cursor = 0;
    while cursor < bytes.len() && parts < 3 {
        let start = cursor;
        while cursor < bytes.len() && is_token_byte(bytes[cursor]) && bytes[cursor] != b'.' {
            cursor += 1;
        }
        if cursor == start {
            return None;
        }
        parts += 1;
        if parts < 3 {
            if cursor < bytes.len() && bytes[cursor] == b'.' {
                cursor += 1;
            } else {
                return None;
            }
        }
    }
    (parts == 3).then_some(cursor)
}

fn replace_long_tokens(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut output = String::with_capacity(input.len());
    let mut index = 0;
    while index < bytes.len() {
        if is_token_byte(bytes[index]) {
            let start = index;
            while index < bytes.len() && is_token_byte(bytes[index]) {
                index += 1;
            }
            if index - start >= 32 {
                output.push_str("[redacted]");
            } else {
                output.push_str(&input[start..index]);
            }
        } else {
            let ch = input[index..].chars().next().unwrap_or('\u{FFFD}');
            output.push(ch);
            index += ch.len_utf8();
        }
    }
    output
}

fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=' | b'_' | b'-')
}

fn truncate_chars(value: &str, max: usize) -> String {
    if value.chars().count() <= max {
        return value.to_owned();
    }
    value.chars().take(max).collect()
}

#[derive(Debug, Default, Clone)]
pub(crate) struct LogObserver {
    indexes: BTreeSet<u8>,
    unindexed: bool,
    pub quic_failures: u32,
    pub active_protocol: Option<EffectiveProtocol>,
    pub last_disconnect: Option<String>,
    pub last_failure: Option<String>,
}

impl LogObserver {
    pub(crate) fn edge_count(&self) -> u32 {
        let indexed = u32::try_from(self.indexes.len()).unwrap_or(u32::MAX);
        if indexed == 0 && self.unindexed {
            1
        } else {
            indexed
        }
    }

    pub(crate) fn observe(&mut self, line: &str, secrets: &[&str]) {
        if line.contains("Registered tunnel connection") {
            if let Some(protocol) = protocol_in(line) {
                self.active_protocol = Some(protocol);
            }
            match conn_index(line) {
                Some(index) => {
                    self.indexes.insert(index);
                }
                None => self.unindexed = true,
            }
            return;
        }
        if is_quic_failure(line) {
            self.quic_failures = self.quic_failures.saturating_add(1);
            self.last_disconnect = Some("quic_dial_failed".to_owned());
            self.last_failure = Some(redact_diagnostic(line, secrets));
            return;
        }
        if is_disconnect(line) {
            match conn_index(line) {
                Some(index) => {
                    self.indexes.remove(&index);
                }
                None => {
                    self.indexes.clear();
                    self.unindexed = false;
                }
            }
            self.last_disconnect = Some(disconnect_code(line).to_owned());
            self.last_failure = Some(redact_diagnostic(line, secrets));
            return;
        }
        if is_failure_line(line) {
            self.last_failure = Some(redact_diagnostic(line, secrets));
        }
    }
}

fn protocol_in(line: &str) -> Option<EffectiveProtocol> {
    if line.contains("protocol=http2") || line.contains("protocol=h2") {
        Some(EffectiveProtocol::Http2)
    } else if line.contains("protocol=quic") {
        Some(EffectiveProtocol::Quic)
    } else {
        None
    }
}

fn conn_index(line: &str) -> Option<u8> {
    let rest = line.split("connIndex=").nth(1)?;
    let digits: String = rest.chars().take_while(|ch| ch.is_ascii_digit()).collect();
    digits.parse().ok()
}

fn is_quic_failure(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    lower.contains("quic")
        && (lower.contains("fail")
            || lower.contains("error")
            || lower.contains("timeout")
            || lower.contains("unavailable"))
}

fn is_disconnect(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    lower.contains("connection terminated")
        || lower.contains("unregistered tunnel connection")
        || lower.contains("unregistering tunnel connection")
        || lower.contains("lost connection")
        || lower.contains("failed to serve tunnel connection")
}

fn disconnect_code(line: &str) -> &'static str {
    let lower = line.to_ascii_lowercase();
    if lower.contains("no recent network activity") || lower.contains("network is unreachable") {
        "network_idle"
    } else {
        "connection_terminated"
    }
}

fn is_failure_line(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    lower.contains(" err ")
        || lower.starts_with("err ")
        || lower.contains("error=")
        || lower.contains("failed")
}

pub(crate) fn parse_ha_connections(body: &str) -> Option<u32> {
    let mut sum = 0_u32;
    let mut found = false;
    for line in body.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (name, rest) = match line.split_once(char::is_whitespace) {
            Some(pair) => pair,
            None => continue,
        };
        if name.split('{').next() != Some("cloudflared_tunnel_ha_connections") {
            continue;
        }
        let Some(value) = rest.split_whitespace().next() else {
            continue;
        };
        if let Ok(parsed) = value.parse::<f64>() {
            if parsed.is_finite() && (0.0..1_000_000.0).contains(&parsed) {
                sum = sum.saturating_add(parsed as u32);
                found = true;
            }
        }
    }
    found.then_some(sum)
}

pub(crate) fn ready_status(response: &str) -> Option<u16> {
    let mut parts = response.lines().next()?.split_whitespace();
    let version = parts.next()?;
    if !version.starts_with("HTTP/") {
        return None;
    }
    parts.next()?.parse().ok()
}

pub(crate) fn append_diagnostic_log(
    directory: &Path,
    line: &str,
    max_bytes: u64,
) -> io::Result<()> {
    let line = redact_diagnostic(line, &[]);
    if line.is_empty() || contains_secret_marker(&line) {
        return Ok(());
    }
    fs::create_dir_all(directory)?;
    let path = directory.join("cloudflared.log");
    let backup = directory.join("cloudflared.log.1");
    let current = fs::metadata(&path)
        .map(|metadata| metadata.len())
        .unwrap_or(0);
    if current.saturating_add(line.len() as u64).saturating_add(1) > max_bytes {
        let _ = fs::remove_file(&backup);
        if path.exists() {
            fs::rename(&path, &backup)?;
        }
    }
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    writeln!(file, "{line}")?;
    Ok(())
}

pub(crate) fn write_diagnostics_snapshot(
    directory: &Path,
    snapshot: &DiagnosticsSnapshot,
) -> io::Result<()> {
    let snapshot = snapshot.clone().sanitized().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "diagnostic snapshot rejected")
    })?;
    let bytes = serde_json::to_vec(&snapshot)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    if bytes.len() > SNAPSHOT_MAX_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "diagnostic snapshot exceeds its bound",
        ));
    }
    fs::create_dir_all(directory)?;
    let destination = directory.join("cloudflared-diagnostics.json");
    let temporary = directory.join(format!(
        ".cloudflared-diagnostics-{}.tmp",
        std::process::id()
    ));
    fs::write(&temporary, &bytes)?;
    replace_file(&temporary, &destination)
}

pub(crate) fn read_diagnostics_snapshot(directory: &Path) -> Option<DiagnosticsSnapshot> {
    let path = directory.join("cloudflared-diagnostics.json");
    let bytes = fs::read(&path).ok()?;
    if bytes.len() > SNAPSHOT_MAX_BYTES {
        return None;
    }
    serde_json::from_slice::<DiagnosticsSnapshot>(&bytes)
        .ok()?
        .sanitized()
}

fn replace_file(temporary: &Path, destination: &Path) -> io::Result<()> {
    match fs::rename(temporary, destination) {
        Ok(()) => Ok(()),
        Err(_) => {
            let _ = fs::remove_file(destination);
            fs::rename(temporary, destination)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(now_ms: u64, alive: bool, edges: u32, ready_503: bool) -> HealthSample {
        HealthSample {
            now: std::time::Instant::now() + Duration::from_millis(now_ms),
            now_ms,
            process_alive: alive,
            ready_ok: !ready_503 && edges > 0,
            ready_unavailable: ready_503,
            metrics_edges: Some(edges),
            log_edges: edges,
            quic_failures: 0,
            active_protocol: None,
            disconnect_reason: None,
            start_failure: None,
        }
    }

    fn at(base: std::time::Instant, millis: u64, sample: HealthSample) -> HealthSample {
        HealthSample {
            now: base + Duration::from_millis(millis),
            ..sample
        }
    }

    #[test]
    fn brief_ready_503_does_not_restart_a_live_process() {
        let base = std::time::Instant::now();
        let mut controller =
            RecoveryController::new(webcodex_environment::CloudflareTransportProtocol::Auto);
        let healthy = at(base, 0, sample(0, true, 4, false));
        assert_eq!(controller.decide(&healthy), RecoveryAction::Continue);
        let blip = at(base, 1_000, sample(1_000, true, 0, true));
        assert_eq!(controller.decide(&blip), RecoveryAction::Continue);
        let still_brief = at(base, 10_000, sample(10_000, true, 0, true));
        assert_eq!(controller.decide(&still_brief), RecoveryAction::Continue);
        assert_eq!(controller.reconnect_count, 0);
    }

    #[test]
    fn sustained_zero_edges_restarts_once_with_backoff_and_blocks_a_second_spawn() {
        let base = std::time::Instant::now();
        let mut named =
            RecoveryController::new(webcodex_environment::CloudflareTransportProtocol::Http2);
        let other =
            RecoveryController::new(webcodex_environment::CloudflareTransportProtocol::Auto);
        assert_eq!(
            named.decide(&at(base, 0, sample(0, true, 2, false))),
            RecoveryAction::Continue
        );
        assert_eq!(
            named.decide(&at(base, 1_000, sample(1_000, true, 0, true))),
            RecoveryAction::Continue
        );
        let action = named.decide(&at(base, 22_000, sample(22_000, true, 0, true)));
        assert_eq!(
            action,
            RecoveryAction::Restart {
                delay: BACKOFF_BASE,
                protocol: EffectiveProtocol::Http2
            }
        );
        assert_eq!(
            named.decide(&at(base, 23_000, sample(23_000, true, 0, true))),
            RecoveryAction::Continue,
            "a restart already in progress must not spawn another connector"
        );
        assert_eq!(other.reconnect_count, 0);
        named.commit_restart(base + Duration::from_millis(24_000), 24_000);
        named.note_spawn_finished();
        assert_eq!(
            named.decide(&at(base, 25_000, sample(25_000, true, 0, true))),
            RecoveryAction::Continue,
            "a replacement process gets a fresh grace period"
        );
        let again = named.decide(&at(base, 46_000, sample(46_000, true, 0, true)));
        assert_eq!(
            again,
            RecoveryAction::Restart {
                delay: Duration::from_secs(4),
                protocol: EffectiveProtocol::Http2
            }
        );
    }

    #[test]
    fn silent_metrics_after_a_connection_are_unhealthy_but_startup_silence_is_not() {
        let base = std::time::Instant::now();
        let mut controller =
            RecoveryController::new(webcodex_environment::CloudflareTransportProtocol::Auto);
        let mut starting = sample(0, true, 0, false);
        starting.metrics_edges = None;
        starting.ready_ok = false;
        starting.ready_unavailable = false;
        starting.log_edges = 0;
        assert_eq!(
            controller.decide(&at(base, 0, starting.clone())),
            RecoveryAction::Continue
        );
        assert!(matches!(
            controller.decide(&at(base, 30_000, starting)),
            RecoveryAction::Continue
        ));
        controller.decide(&at(base, 31_000, sample(31_000, true, 2, false)));
        let mut silent = sample(32_000, true, 0, false);
        silent.metrics_edges = None;
        silent.ready_ok = false;
        silent.ready_unavailable = false;
        silent.log_edges = 0;
        assert_eq!(
            controller.decide(&at(base, 32_000, silent.clone())),
            RecoveryAction::Continue
        );
        assert!(matches!(
            controller.decide(&at(base, 60_000, silent)),
            RecoveryAction::Restart { .. }
        ));
    }

    #[test]
    fn restart_window_pauses_instead_of_looping() {
        let base = std::time::Instant::now();
        let mut controller =
            RecoveryController::new(webcodex_environment::CloudflareTransportProtocol::Quic);
        controller.ever_connected = true;
        controller.unhealthy_since = Some(base);
        for index in 0..MAX_RESTARTS_PER_WINDOW {
            controller
                .restart_times
                .push(base + Duration::from_secs(index as u64));
        }
        let action = controller.decide(&at(base, 30_000, sample(30_000, true, 0, true)));
        assert!(matches!(action, RecoveryAction::Wait { .. }));
        assert_eq!(controller.reconnect_count, 0);
    }

    #[test]
    fn auto_quic_failures_fall_back_to_http2_but_explicit_quic_does_not() {
        let base = std::time::Instant::now();
        let mut auto =
            RecoveryController::new(webcodex_environment::CloudflareTransportProtocol::Auto);
        let mut failed = sample(0, true, 0, true);
        failed.quic_failures = 3;
        failed.disconnect_reason = Some("quic_dial_failed".into());
        auto.decide(&at(base, 0, failed.clone()));
        assert!(auto.fallback());
        assert_eq!(auto.effective(), EffectiveProtocol::Http2);
        let restart = auto.decide(&at(base, 21_000, failed));
        assert_eq!(
            restart,
            RecoveryAction::Restart {
                delay: BACKOFF_BASE,
                protocol: EffectiveProtocol::Http2
            }
        );

        let mut explicit =
            RecoveryController::new(webcodex_environment::CloudflareTransportProtocol::Quic);
        let mut failed = sample(0, false, 0, true);
        failed.quic_failures = 8;
        explicit.decide(&at(base, 0, failed.clone()));
        let action = explicit.decide(&at(base, 5_000, failed));
        assert_eq!(
            action,
            RecoveryAction::Restart {
                delay: BACKOFF_BASE,
                protocol: EffectiveProtocol::Quic
            }
        );
        assert!(!explicit.fallback());
    }

    #[test]
    fn healthy_recovery_cancels_a_pending_restart() {
        let base = std::time::Instant::now();
        let mut controller =
            RecoveryController::new(webcodex_environment::CloudflareTransportProtocol::Auto);
        controller.decide(&at(base, 0, sample(0, true, 1, false)));
        controller.decide(&at(base, 1_000, sample(1_000, true, 0, true)));
        assert!(matches!(
            controller.decide(&at(base, 22_000, sample(22_000, true, 0, true))),
            RecoveryAction::Restart { .. }
        ));
        controller.cancel_pending();
        assert_eq!(
            controller.decide(&at(base, 23_000, sample(23_000, true, 3, false))),
            RecoveryAction::Continue
        );
        assert_eq!(controller.edge_connections, 3);
    }

    #[test]
    fn log_observer_tracks_edges_protocol_and_quic_loss() {
        let mut observer = LogObserver::default();
        observer.observe(
            "INF Registered tunnel connection connIndex=0 protocol=quic",
            &[],
        );
        observer.observe(
            "INF Registered tunnel connection connIndex=1 protocol=quic",
            &[],
        );
        assert_eq!(observer.edge_count(), 2);
        assert_eq!(observer.active_protocol, Some(EffectiveProtocol::Quic));
        observer.observe(
            "ERR failed to dial to edge with quic: timeout: no recent network activity",
            &[],
        );
        assert_eq!(observer.quic_failures, 1);
        assert_eq!(
            observer.last_disconnect.as_deref(),
            Some("quic_dial_failed")
        );
        observer.observe("ERR Connection terminated connIndex=0", &[]);
        observer.observe("ERR Connection terminated connIndex=1", &[]);
        assert_eq!(observer.edge_count(), 0);
        assert_eq!(
            observer.last_disconnect.as_deref(),
            Some("connection_terminated")
        );
    }

    #[test]
    fn metrics_parse_sums_labeled_ha_connections_and_ready_status() {
        let body = "\
# HELP cloudflared_tunnel_ha_connections Number of active ha connections
# TYPE cloudflared_tunnel_ha_connections gauge
cloudflared_tunnel_ha_connections{location=\"a\"} 1
cloudflared_tunnel_ha_connections{location=\"b\"} 1
cloudflared_tunnel_active_streams 9
";
        assert_eq!(parse_ha_connections(body), Some(2));
        assert_eq!(parse_ha_connections(""), None);
        assert_eq!(
            ready_status("HTTP/1.1 503 Service Unavailable\r\n\r\n"),
            Some(503)
        );
        assert_eq!(ready_status("HTTP/1.1 200 OK\r\n\r\n"), Some(200));
    }

    #[test]
    fn redaction_removes_tokens_headers_cookies_and_jwts() {
        let token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0dW5uZWwifQ.signaturevalue";
        let line = format!(
            "ERR Authorization: Bearer private-named-token Cookie: session=abc token={token} api_key=super-secret-value"
        );
        let redacted = redact_diagnostic(&line, &["private-named-token", "super-secret-value"]);
        assert!(!redacted.contains("private-named-token"));
        assert!(!redacted.contains("super-secret-value"));
        assert!(!redacted.contains("session=abc"));
        assert!(!redacted.contains("eyJ"));
        assert!(!redacted.to_ascii_lowercase().contains("bearer private"));
        assert!(redacted.contains("[redacted]"));

        let long = format!("failed token={}", "A".repeat(48));
        let redacted = redact_diagnostic(&long, &[]);
        assert!(!redacted.contains(&"A".repeat(48)));
    }

    #[test]
    fn diagnostic_log_rotates_and_snapshot_drops_secrets() {
        let directory = tempfile::tempdir().unwrap();
        append_diagnostic_log(directory.path(), "edge lost", 32).unwrap();
        append_diagnostic_log(
            directory.path(),
            "Authorization: Bearer private-named-token",
            32,
        )
        .unwrap();
        append_diagnostic_log(
            directory.path(),
            "second edge event that exceeds the tiny cap",
            32,
        )
        .unwrap();
        let backup =
            fs::read_to_string(directory.path().join("cloudflared.log.1")).unwrap_or_default();
        let current =
            fs::read_to_string(directory.path().join("cloudflared.log")).unwrap_or_default();
        let combined = format!("{backup}{current}");
        assert!(combined.contains("edge"));
        assert!(!combined.contains("private-named-token"));
        assert!(!combined.to_ascii_lowercase().contains("bearer private"));
        assert!(directory.path().join("cloudflared.log.1").exists());

        let mut snapshot = DiagnosticsSnapshot {
            configured_protocol: "http2".into(),
            active_protocol: Some("http2".into()),
            protocol_fallback: true,
            edge_connections: 0,
            reconnect_count: 2,
            last_reconnect_unix_ms: Some(10),
            last_start_failure: Some("Authorization: Bearer private-named-token".into()),
            last_disconnect_reason: Some("edge_connections_lost".into()),
        };
        write_diagnostics_snapshot(directory.path(), &snapshot).unwrap();
        let stored =
            fs::read_to_string(directory.path().join("cloudflared-diagnostics.json")).unwrap();
        assert!(!stored.contains("private-named-token"));
        assert!(!stored.to_ascii_lowercase().contains("bearer "));
        let loaded = read_diagnostics_snapshot(directory.path()).unwrap();
        snapshot.last_start_failure = Some("Authorization: [redacted]".into());
        assert_eq!(
            loaded.last_disconnect_reason.as_deref(),
            Some("edge_connections_lost")
        );
        assert_eq!(loaded.edge_connections, 0);
        assert_eq!(loaded.reconnect_count, 2);
        assert!(loaded.protocol_fallback);
        assert_ne!(
            loaded.last_start_failure.as_deref(),
            Some("Authorization: Bearer private-named-token")
        );
    }
}
