//! Cloudflared process transport, independent of temporary-share credentials.
//!
//! Connector output is untrusted and may contain tokens. Retain only bounded
//! parsed readiness facts; never retain or return its raw stdout or stderr.

use super::setup_service::{create_private_dir, read_private_value, write_new_private};
use super::ProductError;
use crate::cloudflare_recovery::{
    append_diagnostic_log, parse_ha_connections, ready_status, unix_ms, write_diagnostics_snapshot,
    HealthSample, LogObserver, RecoveryAction, RecoveryController, DIAGNOSTIC_LOG_MAX_BYTES,
};
use std::ffi::{OsStr, OsString};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Notify;
use webcodex_environment::CloudflareTransportProtocol;
use webcodex_process::ManagedChild;

const MAX_LINE_BYTES: usize = 4096;
const MAX_TOKEN_BYTES: u64 = 64 * 1024;
const PROCESS_POLL: Duration = Duration::from_millis(50);
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(2);
const VERSION_TIMEOUT: Duration = Duration::from_secs(10);
// --token-file was introduced in 2025.4.0. Use the same supported baseline
// for both modes so selecting Quick never silently changes binary policy.
const MIN_VERSION: (u32, u32, u32) = (2025, 4, 0);

#[derive(Default)]
struct Signals {
    quick_url: Option<String>,
    connected: bool,
    readers_finished: usize,
    version: Option<(u32, u32, u32)>,
    observer: LogObserver,
}

struct OutputState {
    facts: Mutex<Signals>,
    changed: Notify,
    secrets: Vec<String>,
}

impl Default for OutputState {
    fn default() -> Self {
        Self {
            facts: Mutex::new(Signals::default()),
            changed: Notify::new(),
            secrets: Vec::new(),
        }
    }
}

/// The handle always owns the complete process tree, including during startup
/// and cancellation. Its private directory outlives child shutdown.
pub(crate) struct CloudflareTransport {
    child: ManagedChild,
    output: Arc<OutputState>,
    _directory: tempfile::TempDir,
    binary: PathBuf,
    protocol_flag: Option<&'static str>,
    metrics_port: Option<u16>,
    recover: bool,
    requested: CloudflareTransportProtocol,
    diagnostics_dir: Option<PathBuf>,
}

pub(crate) async fn prepare_cloudflared() -> Result<PathBuf, ProductError> {
    super::cloudflared_service::installed_cloudflared().await
}

/// Interactive user-initiated connection start may download the pinned,
/// SHA256-verified managed cloudflared binary when no local binary is present.
/// Unattended boot autostart keeps using `prepare_cloudflared()`.
pub(crate) async fn prepare_cloudflared_interactive(
    progress: impl Fn(&'static str),
) -> Result<PathBuf, ProductError> {
    super::cloudflared_service::resolve_cloudflared(progress).await
}

/// Prepare the signed-in user's component for a separately hosted connection.
pub async fn prepare_user_cloudflare_component() -> Result<(), &'static str> {
    let binary = prepare_cloudflared_interactive(|_| {})
        .await
        .map_err(|error| error.code)?;
    verify_supported_binary(&binary, Instant::now() + VERSION_TIMEOUT)
        .await
        .map_err(|error| error.code)
}

pub(crate) fn valid_quick_origin(origin: &str) -> bool {
    super::share_service::parse_quick_tunnel_url(origin).as_deref() == Some(origin)
}

impl CloudflareTransport {
    /// A reported URL identifies the candidate endpoint; the caller must prove
    /// forwarding to its current Server instance before publishing readiness.
    pub(crate) async fn start_quick(
        binary: &Path,
        ingress: &str,
        deadline: Instant,
    ) -> Result<(String, Self), ProductError> {
        validate_ingress(ingress)?;
        verify_supported_binary(binary, deadline).await?;
        check_start_deadline(deadline)?;
        let mut transport = Self::spawn(binary, Some(ingress), None)?;
        transport.wait_ready(false, deadline).await?;
        let url = transport
            .output
            .facts
            .lock()
            .ok()
            .and_then(|facts| facts.quick_url.clone())
            .ok_or_else(|| transport_error("Cloudflare did not provide a Quick Tunnel URL"))?;
        Ok((url, transport))
    }

    /// Named routes remain remotely configured. `origin` identifies the public
    /// endpoint for the caller's forwarding probe; it never overrides ingress.
    /// Registration only proves connector startup, not Server forwarding.
    /// `auto` keeps cloudflared's default protocol. Explicit `http2` or `quic`
    /// is passed through. One HTTP/2 retry is allowed only for `auto` after
    /// repeated QUIC registration failures, still inside the caller's deadline.
    pub(crate) async fn start_named(
        binary: &Path,
        origin: &str,
        token_file: &Path,
        protocol: CloudflareTransportProtocol,
        diagnostics_dir: &Path,
        deadline: Instant,
    ) -> Result<Self, ProductError> {
        validate_origin(origin)?;
        verify_supported_binary(binary, deadline).await?;
        check_start_deadline(deadline)?;
        let metrics_port = reserve_metrics_port();
        let mut transport = Self::spawn_with_options(
            binary,
            None,
            Some(token_file),
            protocol.cloudflared_flag(),
            metrics_port,
            true,
            protocol,
            Some(diagnostics_dir.to_path_buf()),
        )?;
        let mut fallback_used = false;
        loop {
            match transport.wait_ready(true, deadline).await {
                Ok(()) => {
                    transport.publish(&RecoveryController::new(protocol));
                    return Ok(transport);
                }
                Err(error) if error.code == "cloudflare_quic_retry" && !fallback_used => {
                    fallback_used = true;
                    transport.protocol_flag = Some("http2");
                    transport
                        .restart_child()
                        .await
                        .map_err(|_| transport_error("Cloudflare HTTP/2 retry did not start"))?;
                    transport.note_fallback();
                }
                Err(error) => {
                    transport.capture_start_failure();
                    let _ = transport.stop().await;
                    return Err(error);
                }
            }
        }
    }

    fn spawn(
        binary: &Path,
        ingress: Option<&str>,
        token_file: Option<&Path>,
    ) -> Result<Self, ProductError> {
        Self::spawn_with_options(
            binary,
            ingress,
            token_file,
            Some("http2"),
            None,
            false,
            CloudflareTransportProtocol::Auto,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_with_options(
        binary: &Path,
        ingress: Option<&str>,
        token_file: Option<&Path>,
        protocol_flag: Option<&'static str>,
        metrics_port: Option<u16>,
        recover: bool,
        requested: CloudflareTransportProtocol,
        diagnostics_dir: Option<PathBuf>,
    ) -> Result<Self, ProductError> {
        let binary = std::fs::canonicalize(binary)
            .map_err(|_| transport_error("Cloudflare executable is unavailable"))?;
        let directory = private_directory()?;
        let config = directory.path().join("empty-config.yml");
        write_new_private(&config, b"{}\n")
            .map_err(|_| transport_error("Could not create isolated Cloudflare configuration"))?;
        let mut command = isolated_command(&binary, directory.path());
        let mut secrets = Vec::new();
        if ingress.is_some() {
            // Quick MCP onboarding uses TLS over TCP so networks that block
            // QUIC do not consume its startup window in UDP retry backoff.
            append_launch_args(
                &mut command,
                &config,
                metrics_port,
                protocol_flag,
                ingress,
                None,
            );
        } else {
            let token_file = token_file
                .ok_or_else(|| transport_error("Cloudflare tunnel token file is missing"))?;
            let metadata = std::fs::symlink_metadata(token_file).map_err(|_| token_error())?;
            if !metadata.file_type().is_file() || metadata.len() > MAX_TOKEN_BYTES {
                return Err(token_error());
            }
            let token = read_private_value(token_file).map_err(|_| token_error())?;
            if token.len() as u64 > MAX_TOKEN_BYTES || token.contains(['\r', '\n']) {
                return Err(token_error());
            }
            secrets.push(token.clone());
            let protected_copy = directory.path().join("tunnel-token");
            write_new_private(&protected_copy, token.as_bytes()).map_err(|_| token_error())?;
            append_launch_args(
                &mut command,
                &config,
                metrics_port,
                protocol_flag,
                None,
                Some(protected_copy.as_path()),
            );
        }
        let (child, output) = spawn_drained(&mut command, secrets)?;
        Ok(Self {
            child,
            output,
            binary,
            protocol_flag,
            metrics_port,
            recover,
            requested,
            diagnostics_dir,
            _directory: directory,
        })
    }

    async fn wait_ready(&mut self, named: bool, deadline: Instant) -> Result<(), ProductError> {
        loop {
            if Instant::now() >= deadline {
                self.stop().await?;
                return Err(transport_error("Cloudflare connector startup timed out"));
            }
            if !self.is_alive()? {
                self.stop().await?;
                return Err(transport_error(
                    "Cloudflare exited before connector readiness",
                ));
            }
            let (ready, quic_failures) = self.output.facts.lock().map_or((false, 0), |facts| {
                let ready = if named {
                    facts.connected
                } else {
                    facts.quick_url.is_some() && facts.connected
                };
                (ready, facts.observer.quic_failures)
            });
            if ready {
                return Ok(());
            }
            if named
                && !fallback_already_selected(self.protocol_flag)
                && self.requested.is_auto()
                && quic_failures >= 3
            {
                return Err(ProductError::new(
                    "cloudflare_quic_retry",
                    "Cloudflare QUIC did not register a tunnel connection",
                    Some("Retry the Named Tunnel with HTTP/2."),
                ));
            }
            tokio::select! {
                _ = self.output.changed.notified() => {},
                _ = tokio::time::sleep(PROCESS_POLL.min(deadline.saturating_duration_since(Instant::now()))) => {},
            }
        }
    }

    pub(crate) fn is_alive(&mut self) -> Result<bool, ProductError> {
        self.child
            .try_wait()
            .map(|status| status.is_none())
            .map_err(|_| transport_error("Could not inspect the Cloudflare connector"))
    }

    pub(crate) async fn wait_for_exit(&mut self) -> Result<(), ProductError> {
        if self.recover {
            return self.supervise().await;
        }
        while self.is_alive()? {
            tokio::time::sleep(PROCESS_POLL).await;
        }
        self.stop().await?;
        Err(transport_error("Cloudflare connector exited"))
    }

    pub(crate) async fn stop(&mut self) -> Result<(), ProductError> {
        cleanup_child(&mut self.child, &self.output).await
    }

    async fn restart_child(&mut self) -> Result<(), ProductError> {
        cleanup_child(&mut self.child, &self.output).await?;
        let config = self._directory.path().join("empty-config.yml");
        let token = self._directory.path().join("tunnel-token");
        let mut command = isolated_command(&self.binary, self._directory.path());
        append_launch_args(
            &mut command,
            &config,
            self.metrics_port,
            self.protocol_flag,
            None,
            Some(token.as_path()),
        );
        let secrets = self.output.secrets.clone();
        let (child, output) = spawn_drained(&mut command, secrets)?;
        self.child = child;
        self.output = output;
        Ok(())
    }

    fn note_fallback(&mut self) {
        if let Some(directory) = &self.diagnostics_dir {
            let _ = append_diagnostic_log(
                directory,
                "protocol fallback http2 after repeated quic registration failures",
                DIAGNOSTIC_LOG_MAX_BYTES,
            );
        }
    }

    fn capture_start_failure(&self) {
        let Some(directory) = &self.diagnostics_dir else {
            return;
        };
        let reason = self
            .output
            .facts
            .lock()
            .ok()
            .and_then(|facts| facts.observer.last_failure.clone())
            .unwrap_or_else(|| "cloudflared_start_failed".to_owned());
        let mut controller = RecoveryController::new(self.requested);
        controller.last_start_failure = Some(reason);
        let _ = write_diagnostics_snapshot(directory, &controller.snapshot());
    }

    fn publish(&self, controller: &RecoveryController) {
        let Some(directory) = &self.diagnostics_dir else {
            return;
        };
        let mut snapshot = controller.snapshot();
        if self.protocol_flag == Some("http2") && self.requested.is_auto() {
            snapshot.protocol_fallback = true;
        }
        let _ = write_diagnostics_snapshot(directory, &snapshot);
    }

    async fn supervise(&mut self) -> Result<(), ProductError> {
        let mut controller = RecoveryController::new(self.requested);
        if self.protocol_flag == Some("http2") && self.requested.is_auto() {
            controller.force_http2_fallback();
        }
        loop {
            let sample = self.health_sample().await;
            match controller.decide(&sample) {
                RecoveryAction::Continue => {
                    self.publish(&controller);
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
                RecoveryAction::Wait { delay } => {
                    self.publish(&controller);
                    tokio::time::sleep(delay.min(Duration::from_secs(5))).await;
                }
                RecoveryAction::Restart { delay, protocol } => {
                    let started = Instant::now();
                    let mut cancelled = false;
                    while started.elapsed() < delay {
                        let slice =
                            Duration::from_secs(1).min(delay.saturating_sub(started.elapsed()));
                        tokio::time::sleep(slice).await;
                        let sample = self.health_sample().await;
                        if controller.is_healthy(&sample) {
                            controller.cancel_pending();
                            cancelled = true;
                            break;
                        }
                    }
                    if cancelled {
                        self.publish(&controller);
                        continue;
                    }
                    controller.commit_restart(Instant::now(), unix_ms());
                    self.protocol_flag = protocol.cloudflared_flag();
                    if let Err(error) = self.restart_child().await {
                        controller.last_start_failure =
                            Some("cloudflared_restart_failed".to_owned());
                        controller.note_spawn_finished();
                        self.publish(&controller);
                        let _ = error;
                    } else {
                        controller.note_spawn_finished();
                        if let Some(directory) = &self.diagnostics_dir {
                            let _ = append_diagnostic_log(
                                directory,
                                &format!(
                                    "reconnect count={} protocol={}",
                                    controller.reconnect_count,
                                    protocol.as_str()
                                ),
                                DIAGNOSTIC_LOG_MAX_BYTES,
                            );
                        }
                        self.publish(&controller);
                    }
                }
            }
        }
    }

    async fn health_sample(&mut self) -> HealthSample {
        let process_alive = self.is_alive().unwrap_or(false);
        let port = self.metrics_port;
        let (ready_body, metrics_body) = if let Some(port) = port {
            tokio::task::spawn_blocking(move || {
                (http_get(port, "/ready"), http_get(port, "/metrics"))
            })
            .await
            .unwrap_or((None, None))
        } else {
            (None, None)
        };
        let ready_code = ready_body.as_deref().and_then(ready_status);
        let observed = self.output.facts.lock().ok().map(|facts| {
            (
                facts.observer.edge_count(),
                facts.observer.quic_failures,
                facts.observer.active_protocol,
                facts.observer.last_disconnect.clone(),
                facts.observer.last_failure.clone(),
            )
        });
        let (log_edges, quic_failures, active_protocol, disconnect_reason, start_failure) =
            observed.unwrap_or((0, 0, None, None, None));
        HealthSample {
            now: Instant::now(),
            now_ms: unix_ms(),
            process_alive,
            ready_ok: ready_code == Some(200),
            ready_unavailable: ready_code == Some(503),
            metrics_edges: metrics_body.as_deref().and_then(parse_ha_connections),
            log_edges,
            quic_failures,
            active_protocol,
            disconnect_reason,
            start_failure,
        }
    }
}

fn append_launch_args(
    command: &mut Command,
    config: &Path,
    metrics_port: Option<u16>,
    protocol_flag: Option<&str>,
    ingress: Option<&str>,
    token_file: Option<&Path>,
) {
    command.arg("tunnel").arg("--config").arg(config);
    if let Some(port) = metrics_port {
        command.arg("--metrics").arg(format!("127.0.0.1:{port}"));
    }
    command.arg("--no-autoupdate");
    if let Some(protocol) = protocol_flag {
        command.arg("--protocol").arg(protocol);
    }
    if let Some(ingress) = ingress {
        command.arg("--url").arg(ingress);
    } else if let Some(token_file) = token_file {
        command.arg("run").arg("--token-file").arg(token_file);
    }
}

fn fallback_already_selected(flag: Option<&str>) -> bool {
    matches!(flag, Some("http2" | "quic"))
}

fn reserve_metrics_port() -> Option<u16> {
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).ok()?;
    listener.local_addr().ok().map(|address| address.port())
}

fn http_get(port: u16, path: &str) -> Option<String> {
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpStream};
    let address = SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port));
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_millis(300)).ok()?;
    stream
        .set_read_timeout(Some(Duration::from_millis(300)))
        .ok()?;
    stream
        .set_write_timeout(Some(Duration::from_millis(300)))
        .ok()?;
    let request = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).ok()?;
    let mut buffer = Vec::new();
    let mut chunk = [0_u8; 2048];
    loop {
        if buffer.len() >= 64 * 1024 {
            break;
        }
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(count) => buffer.extend_from_slice(&chunk[..count]),
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock
                    || error.kind() == std::io::ErrorKind::TimedOut =>
            {
                break;
            }
            Err(_) => break,
        }
    }
    String::from_utf8(buffer).ok()
}

fn check_start_deadline(deadline: Instant) -> Result<(), ProductError> {
    if Instant::now() >= deadline {
        return Err(transport_error("Cloudflare connector startup timed out"));
    }
    Ok(())
}

fn private_directory() -> Result<tempfile::TempDir, ProductError> {
    let directory = tempfile::Builder::new()
        .prefix("webcodex-cloudflared-")
        .tempdir()
        .map_err(|_| transport_error("Could not create private Cloudflare runtime state"))?;
    create_private_dir(directory.path())
        .map_err(|_| transport_error("Could not protect private Cloudflare runtime state"))?;
    Ok(directory)
}

fn allowed_environment(name: &OsStr) -> bool {
    // Positive selection prevents new credential variables from leaking as
    // providers add them. HOME and all Cloudflare config inputs are replaced.
    matches!(
        name.to_str().map(str::to_ascii_uppercase).as_deref(),
        Some("PATH" | "SYSTEMROOT" | "WINDIR" | "TEMP" | "TMP" | "TMPDIR")
    )
}

fn isolated_command(binary: &Path, directory: &Path) -> Command {
    isolated_command_with(binary, directory, std::env::vars_os())
}

fn isolated_command_with(
    binary: &Path,
    directory: &Path,
    environment: impl IntoIterator<Item = (OsString, OsString)>,
) -> Command {
    let mut command = Command::new(binary);
    command.env_clear();
    command.envs(
        environment
            .into_iter()
            .filter(|(name, _)| allowed_environment(name)),
    );
    command
        .env("HOME", directory)
        .env("USERPROFILE", directory)
        .env("APPDATA", directory)
        .env("XDG_CONFIG_HOME", directory)
        .current_dir(directory)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

fn spawn_drained(
    command: &mut Command,
    secrets: Vec<String>,
) -> Result<(ManagedChild, Arc<OutputState>), ProductError> {
    let mut child = ManagedChild::spawn_with_options(
        command,
        webcodex_process::SpawnOptions {
            #[cfg(windows)]
            windows_creation_flags: windows_sys::Win32::System::Threading::CREATE_NO_WINDOW,
            ..Default::default()
        },
    )
    .map_err(|_| transport_error("Could not start the Cloudflare executable"))?;
    let stdout = child
        .child_mut()
        .stdout
        .take()
        .ok_or_else(|| transport_error("Could not capture Cloudflare output"))?;
    let stderr = child
        .child_mut()
        .stderr
        .take()
        .ok_or_else(|| transport_error("Could not capture Cloudflare output"))?;
    let output = Arc::new(OutputState {
        secrets,
        ..OutputState::default()
    });
    spawn_reader(stdout, output.clone())?;
    spawn_reader(stderr, output.clone())?;
    Ok((child, output))
}

fn spawn_reader<R: Read + Send + 'static>(
    reader: R,
    output: Arc<OutputState>,
) -> Result<(), ProductError> {
    std::thread::Builder::new()
        .name("webcodex-cloudflared-output".to_string())
        .spawn(move || {
            read_bounded_lines(reader, |line| {
                if let Ok(mut facts) = output.facts.lock() {
                    if facts.quick_url.is_none() {
                        facts.quick_url = super::share_service::parse_quick_tunnel_url(line);
                    }
                    facts.connected |= line.contains("Registered tunnel connection");
                    let secrets = output
                        .secrets
                        .iter()
                        .map(String::as_str)
                        .collect::<Vec<_>>();
                    facts.observer.observe(line, &secrets);
                    if facts.version.is_none() {
                        facts.version = parse_version(line);
                    }
                }
                output.changed.notify_one();
            });
            if let Ok(mut facts) = output.facts.lock() {
                facts.readers_finished += 1;
            }
            output.changed.notify_one();
        })
        .map(|_| ())
        .map_err(|_| transport_error("Could not drain Cloudflare output"))
}

/// Drain every byte, but discard oversized lines completely. In particular,
/// never accept a valid-looking URL hidden in an oversized log suffix.
fn read_bounded_lines(mut reader: impl Read, mut consume: impl FnMut(&str)) {
    let mut buffer = [0_u8; 4096];
    let mut line = Vec::with_capacity(MAX_LINE_BYTES);
    let mut oversized = false;
    loop {
        match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => {
                for byte in &buffer[..count] {
                    if *byte == b'\n' {
                        if !oversized {
                            if let Ok(text) = std::str::from_utf8(&line) {
                                consume(text);
                            }
                        }
                        line.clear();
                        oversized = false;
                    } else if !oversized {
                        if line.len() == MAX_LINE_BYTES {
                            line.clear();
                            oversized = true;
                        } else {
                            line.push(*byte);
                        }
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    if !oversized {
        if let Ok(text) = std::str::from_utf8(&line) {
            consume(text);
        }
    }
}

async fn cleanup_child(child: &mut ManagedChild, output: &OutputState) -> Result<(), ProductError> {
    child
        .terminate_tree()
        .map_err(|_| transport_error("Could not terminate the Cloudflare process tree"))?;
    let deadline = Instant::now() + CLEANUP_TIMEOUT;
    loop {
        let reaped = child
            .try_wait()
            .map_err(|_| transport_error("Could not reap the Cloudflare connector"))?
            .is_some();
        let tree_exited = child
            .try_tree_exit()
            .map_err(|_| transport_error("Could not inspect the Cloudflare process tree"))?;
        let drained = output
            .facts
            .lock()
            .is_ok_and(|facts| facts.readers_finished == 2);
        if reaped && tree_exited && drained {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(transport_error("Cloudflare process tree cleanup timed out"));
        }
        tokio::time::sleep(PROCESS_POLL).await;
    }
}

pub(super) async fn cloudflared_binary_version(
    binary: &Path,
) -> Result<(u32, u32, u32), ProductError> {
    cloudflared_binary_version_until(binary, Instant::now() + VERSION_TIMEOUT).await
}

async fn cloudflared_binary_version_until(
    binary: &Path,
    deadline: Instant,
) -> Result<(u32, u32, u32), ProductError> {
    if Instant::now() >= deadline {
        return Err(transport_error("Cloudflare version verification timed out"));
    }
    let binary = std::fs::canonicalize(binary)
        .map_err(|_| transport_error("Cloudflare executable is unavailable"))?;
    let directory = private_directory()?;
    let mut command = isolated_command(&binary, directory.path());
    command.arg("--version");
    let (mut child, output) = spawn_drained(&mut command, Vec::new())?;
    let success = loop {
        if let Some(status) = child
            .try_wait()
            .map_err(|_| transport_error("Cloudflare version verification failed"))?
        {
            break status.success();
        }
        if Instant::now() >= deadline {
            cleanup_child(&mut child, &output).await?;
            return Err(transport_error("Cloudflare version verification timed out"));
        }
        tokio::time::sleep(PROCESS_POLL.min(deadline.saturating_duration_since(Instant::now())))
            .await;
    };
    cleanup_child(&mut child, &output).await?;
    if !success {
        return Err(transport_error("Cloudflare version verification failed"));
    }
    output
        .facts
        .lock()
        .ok()
        .and_then(|facts| facts.version)
        .ok_or_else(|| {
            ProductError::new(
                "cloudflare_version_unsupported",
                "Cloudflare executable did not report a supported version",
                Some("Update cloudflared and reconnect."),
            )
        })
}

async fn verify_supported_binary(binary: &Path, deadline: Instant) -> Result<(), ProductError> {
    let deadline = deadline.min(Instant::now() + VERSION_TIMEOUT);
    if cloudflared_binary_version_until(binary, deadline).await? < MIN_VERSION {
        return Err(ProductError::new(
            "cloudflare_version_unsupported",
            "Cloudflare requires cloudflared 2025.4.0 or later",
            Some("Update cloudflared and reconnect."),
        ));
    }
    Ok(())
}

fn parse_version(line: &str) -> Option<(u32, u32, u32)> {
    let version = line
        .trim()
        .strip_prefix("cloudflared version ")?
        .split_whitespace()
        .next()?;
    let mut parts = version.split('.');
    let result = (
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
    );
    parts.next().is_none().then_some(result)
}

fn validate_origin(origin: &str) -> Result<(), ProductError> {
    let parsed = url::Url::parse(origin)
        .map_err(|_| transport_error("Cloudflare public origin is invalid"))?;
    if parsed.scheme() != "https"
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || !matches!(parsed.path(), "" | "/")
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(transport_error(
            "Cloudflare public origin must be an HTTPS origin",
        ));
    }
    Ok(())
}

fn validate_ingress(ingress: &str) -> Result<(), ProductError> {
    let parsed = url::Url::parse(ingress)
        .map_err(|_| transport_error("Cloudflare local ingress is invalid"))?;
    if parsed.scheme() != "http"
        || !matches!(
            parsed.host_str(),
            Some("127.0.0.1" | "localhost" | "[::1]" | "::1")
        )
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || !matches!(parsed.path(), "" | "/")
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(transport_error(
            "Cloudflare ingress must be a loopback HTTP origin",
        ));
    }
    Ok(())
}

fn token_error() -> ProductError {
    transport_error(
        "Cloudflare tunnel token file is missing or is not protected authentication material",
    )
}

fn transport_error(message: &str) -> ProductError {
    ProductError::new("tunnel_unavailable", message, Some("Check the protected Cloudflare token, trusted cloudflared binary, and tunnel configuration, then retry."))
}

#[cfg(test)]
#[path = "cloudflare_transport/tests.rs"]
mod tests;
