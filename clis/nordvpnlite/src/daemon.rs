use futures::pin_mut;
use futures::stream::StreamExt;
use nix::libc::{SIGHUP, SIGINT, SIGQUIT, SIGTERM};
use nix::sys::signal::Signal;
use serde::{Deserialize, Serialize};
use serde_json::error::Error as SerdeJsonError;
use signal_hook_tokio::Signals;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use telio_core::connection_config::VpnConnectionConfigBuilder;
use telio_core::crypto::PublicKey;
use telio_core::telio_model::mesh::Node;
use thiserror::Error as ThisError;
use tokio::sync::mpsc::Sender;
use tokio::task::JoinError;
use tokio::{
    sync::{mpsc, oneshot},
    time::Duration,
};
use tracing::level_filters::LevelFilter;
use tracing::{debug, error, info, trace, warn};
use tracing_appender::rolling::InitError;

use crate::interface::InterfaceConfigurationProvider;
use crate::logging;
use telio_core::telio_utils::select;

#[cfg(target_os = "linux")]
use telio_core::telio_utils::LIBTELIO_FWMARK;
use telio_core::{
    crypto::SecretKey,
    defaults_builder::FeaturesDefaultsBuilder,
    device::{Device, DeviceConfig, Error as DeviceError},
    telio_model::{
        constants::LOCAL_TUNNEL_IPV4,
        event::{ErrorLevel, Event},
        mesh::NodeState,
    },
};

use crate::command_listener::{ClientCmd, ExitNodeConfig, TelioTaskCmd, TIMEOUT_SEC};
use crate::core_api::get_server_endpoints_list;
use crate::{
    command_listener::CommandListener,
    comms::DaemonSocket,
    config::{NordVpnLiteConfig, RunningConfig},
    core_api::{request_nordlynx_key, Error as ApiError, DEFAULT_WIREGUARD_PORT},
    interface::ConfigureInterface,
};

#[derive(Debug, ThisError)]
pub enum NordVpnLiteError {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("Invalid command received: {0}")]
    InvalidCommand(String),
    #[error("Invalid response received: {0}")]
    InvalidResponse(String),
    #[error("Client failed to receive response in {TIMEOUT_SEC}s")]
    ClientTimeoutError,
    #[error("Broken signal stream")]
    BrokenSignalStream,
    #[error(transparent)]
    TelioTaskError(#[from] JoinError),
    #[error(transparent)]
    ParsingError(#[from] SerdeJsonError),
    #[error("Command failed to execute: {0:?}")]
    CommandFailed(ClientCmd),
    #[error("Failed executing system command: {0:?}")]
    SystemCommandFailed(String),
    #[error("Daemon is not running")]
    DaemonIsNotRunning,
    #[error("Daemon is running")]
    DaemonIsRunning,
    #[error(transparent)]
    CoreApiError(#[from] ApiError),
    #[error(transparent)]
    DeviceError(#[from] DeviceError),
    #[error("Invalid config option {key}: {msg} (value '{value}')")]
    InvalidConfigOption {
        key: String,
        msg: String,
        value: String,
    },
    #[error("Invalid token in config: {msg}")]
    InvalidConfigToken { msg: String },
    #[error(transparent)]
    LogAppenderError(#[from] InitError),
    #[error(transparent)]
    DaemonizeError(#[from] daemonize::Error),
    #[error("Failed to configure tracing subscriber: {0}")]
    TracingError(String),
    #[error("Could not configure IP rules")]
    IpRule,
    #[error("Could not configure IP routing")]
    IpRoute,
    #[error("Endpoint has no PublicKey")]
    EndpointNoPublicKey,
}

/// Libtelio and VPN status report
#[derive(Debug, Serialize, Deserialize, PartialEq, Default, Clone)]
pub struct TelioStatusReport {
    /// State of telio runner
    pub telio_is_running: bool,
    /// Assigned IP address
    pub ip_address: Option<IpAddr>,
    /// VPN server node
    pub exit_node: Option<ExitNodeStatus>,
    /// Whether routing has been set up for the exit node
    pub exit_routing: bool,
}

/// Description of the exit Node
#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExitNodeStatus {
    /// An identifier for a node
    pub identifier: String,
    /// The public key of the exit node
    pub public_key: PublicKey,
    /// Hostname of the node
    pub hostname: Option<String>,
    /// Socket address of the Exit Node
    pub endpoint: Option<SocketAddr>,
    /// State of the node (connecting, connected, or disconnected)
    pub state: NodeState,
}

impl ExitNodeStatus {
    fn from_node(value: &Node, hostname: Option<String>) -> Self {
        Self {
            identifier: value.identifier.to_owned(),
            public_key: value.public_key,
            state: value.state,
            endpoint: value.endpoint,
            hostname: hostname.or(value.hostname.to_owned()),
        }
    }
}

/// Outcome of executing a TelioTaskCmd, indicating whether TelioTask should keep listening
/// for commands or not
#[derive(Debug, PartialEq, Eq)]
pub enum TelioTaskOutcome {
    Continue,
    Exit,
}

struct TelioContext {
    telio: Device,
    interface_config_provider: Box<dyn ConfigureInterface>,
    config: NordVpnLiteConfig,
    exit_node: Option<ExitNodeStatus>,
    requested_exit_node: Option<ExitNodeConfig>,
    has_set_exit_routes: bool,
}

impl TelioContext {
    fn new(
        config: NordVpnLiteConfig,
        nordlynx_private_key: SecretKey,
        command_tx: Sender<TelioTaskCmd>,
    ) -> Result<Self, NordVpnLiteError> {
        debug!("Initializing telio device");

        // TODO: Make telio features configurable from nordvpnlite config: LLT-6587
        // Create default features with direct connections enabled
        let mut features = Arc::new(FeaturesDefaultsBuilder::new())
            .enable_direct()
            .build();

        if config.enable_firewall {
            features.firewall = Some(Default::default());
        }

        let killswitch = config.killswitch;
        let handle_event = move |event: Box<Event>| {
            if let Event::Node { body } = event.as_ref() {
                if !killswitch
                    && body.state == NodeState::Connected
                    && body.is_exit
                    && command_tx
                        .blocking_send(TelioTaskCmd::SetExitRoutes(body.public_key))
                        .is_err()
                {
                    warn!("Failed to set exit routes, daemon is already shutting down");
                }
            }
            handle_telio_event(event);
        };

        let mut telio = Device::new(features, handle_event, None)?;
        Self::start_telio(&mut telio, &config, nordlynx_private_key)?;

        let mut interface_config_provider = config.interface.get_config_provider();
        interface_config_provider.initialize()?;
        interface_config_provider
            .set_ip(&LOCAL_TUNNEL_IPV4.into())
            .inspect_err(|e| error!("Failed to set interface IP with error '{e:?}'"))?;

        Ok(Self {
            telio,
            interface_config_provider,
            config,
            exit_node: None,
            requested_exit_node: None,
            has_set_exit_routes: false,
        })
    }

    fn start_listening_commands(
        &mut self,
        mut rx_channel: mpsc::Receiver<TelioTaskCmd>,
    ) -> Result<(), NordVpnLiteError> {
        while let Some(cmd) = rx_channel.blocking_recv() {
            trace!("TelioTask got command {:?}", cmd);
            match cmd.execute(self)? {
                TelioTaskOutcome::Exit => break,
                TelioTaskOutcome::Continue => continue,
            }
        }
        Ok(())
    }

    fn start_telio(
        telio: &mut Device,
        config: &NordVpnLiteConfig,
        nordlynx_private_key: SecretKey,
    ) -> Result<(), DeviceError> {
        telio.start(DeviceConfig {
            private_key: nordlynx_private_key,
            name: Some(config.interface.name.to_owned()),
            adapter: config.adapter_type.to_owned(),
            ..Default::default()
        })?;

        #[cfg(target_os = "linux")]
        telio.set_fwmark(LIBTELIO_FWMARK)?;

        info!("started telio with {:?}...", config.adapter_type);
        Ok(())
    }

    fn update_exit_node(&mut self, mut updated_node: ExitNodeStatus) {
        if let Some(current_node) = self.exit_node.as_ref() {
            if updated_node != *current_node {
                debug!(
                    "Updating exit node {:?} -> {:?}",
                    current_node, updated_node
                );
                if updated_node.identifier == current_node.identifier
                    && updated_node.hostname.is_none()
                {
                    updated_node.hostname = current_node.hostname.to_owned()
                };
                self.exit_node = Some(updated_node);
            }
        } else {
            self.exit_node = Some(updated_node);
        }
    }

    fn fetch_exit_node(&mut self) -> Result<(), NordVpnLiteError> {
        let external_nodes = self.telio.external_nodes()?;
        let exit_node = external_nodes
            .iter()
            .find(|node| node.is_exit)
            .map(|node| ExitNodeStatus::from_node(node, None));
        if let Some(node) = exit_node {
            self.update_exit_node(node);
        }
        Ok(())
    }

    /// Set exit routes based on a pre-configured exit node. If interface configuration
    /// is set to manual, this function is essentially a no-op.
    ///
    /// # Parameters
    /// - `pubkey`: if provided, exit routes will only be set if it matches the public key of the
    ///   pre-configured exit node
    fn set_exit_routes(&mut self, pubkey: Option<PublicKey>) -> Result<(), NordVpnLiteError> {
        if let Some(ExitNodeConfig { endpoint, dns, .. }) = self.requested_exit_node.as_ref() {
            if pubkey.is_none_or(|pubkey| endpoint.public_key == pubkey) {
                self.interface_config_provider
                    .set_exit_routes(&endpoint.address, dns)
                    .inspect_err(|e| {
                        error!("Failed to set routes for exit routing with error '{e:?}'")
                    })?;
                self.requested_exit_node = None;
                self.has_set_exit_routes = true;
            }
        }
        Ok(())
    }
}

impl TelioTaskCmd {
    fn execute(self, ctx: &mut TelioContext) -> Result<TelioTaskOutcome, NordVpnLiteError> {
        match self {
            TelioTaskCmd::BlockDaemonTaskLoop => {
                // An malicious app on the same machine as nordvpnlite could
                // theoretically use this command to prevent a legitimate user
                // from running commands. Therefore, a simple safeguard is added
                // so that actually blocking the task loop should practically only
                // be available during testing
                const NATLAB_DNS_SERVER: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 80, 82));
                let has_only_natlab_dns_server = ctx.config.dns.as_slice() == [NATLAB_DNS_SERVER];
                let manual_interface_setup =
                    ctx.config.interface.config_provider == InterfaceConfigurationProvider::Manual;
                let log_level_is_debug = ctx.config.log_level == LevelFilter::DEBUG;
                if has_only_natlab_dns_server && manual_interface_setup && log_level_is_debug {
                    // Sleep for one second longer than the nordvpnlite
                    // frontend waits for a command to finish, to allow
                    // testing how other commands handle being blocked
                    std::thread::sleep(Duration::from_secs(TIMEOUT_SEC + 1));
                }
                Ok(TelioTaskOutcome::Continue)
            }
            TelioTaskCmd::GetStatus(response_tx_channel) => {
                ctx.fetch_exit_node()?;
                let exit_routing = ctx.has_set_exit_routes
                    || ctx.config.interface.config_provider
                        == InterfaceConfigurationProvider::Manual;
                let status_report = TelioStatusReport {
                    telio_is_running: ctx.telio.is_running(),
                    ip_address: ctx.interface_config_provider.get_ip(),
                    exit_node: ctx.exit_node.clone(),
                    exit_routing,
                };
                debug!("Telio status: {:#?}", status_report);
                if response_tx_channel.send(status_report).is_err() {
                    error!("Telio task failed sending status report: receiver dropped")
                }
                Ok(TelioTaskOutcome::Continue)
            }
            TelioTaskCmd::SetExitRoutes(pubkey) => ctx
                .set_exit_routes(Some(pubkey))
                .map(|_| TelioTaskOutcome::Continue),
            TelioTaskCmd::ConnectToExitNode(exit_node) => {
                ctx.has_set_exit_routes = false;

                let endpoint = SocketAddr::new(
                    exit_node.endpoint.address,
                    ctx.config
                        .override_default_wg_port
                        .unwrap_or(DEFAULT_WIREGUARD_PORT),
                );
                let builder = Arc::new(VpnConnectionConfigBuilder::new(
                    exit_node.endpoint.public_key,
                    endpoint,
                ));

                let (config, kind) = if exit_node.post_quantum {
                    (builder.force_pq().build(), "post quantum ")
                } else {
                    (builder.build(), "")
                };

                let connect_result = if config.post_quantum {
                    ctx.telio.connect_vpn_post_quantum(config)
                } else {
                    ctx.telio.connect_exit_node(config)
                };

                if ctx.config.killswitch {
                    ctx.requested_exit_node = Some(exit_node.clone());
                    ctx.set_exit_routes(None)?;
                }

                match connect_result {
                    Ok(_) => {
                        info!(
                            "Connected to {kind}exit node: {} ({:?}) [{}]",
                            exit_node.endpoint.address,
                            exit_node.endpoint.public_key,
                            exit_node.endpoint.hostname.as_deref().unwrap_or_default()
                        );
                        if !ctx.config.killswitch {
                            ctx.requested_exit_node = Some(exit_node.clone());
                        }
                        let external_nodes = ctx.telio.external_nodes()?;
                        let exit_node =
                            external_nodes.iter().find(|node| node.is_exit).map(|node| {
                                ExitNodeStatus::from_node(node, exit_node.endpoint.hostname)
                            });
                        ctx.exit_node = exit_node;
                    }
                    Err(e) => {
                        error!("Failed to connect to VPN with error: {e:?}");
                    }
                }
                Ok(TelioTaskOutcome::Continue)
            }
            TelioTaskCmd::Quit(response_tx_channel) => {
                ctx.telio.stop();
                _ = ctx.interface_config_provider.cleanup().inspect_err(|e| {
                    error!("Failed to cleanup interface and routes with error '{e:?}'")
                });

                if response_tx_channel.send(()).is_err() {
                    error!("Telio task failed sending quit response: receiver dropped")
                }
                Ok(TelioTaskOutcome::Exit)
            }
        }
    }
}

/// Handles establishing a connection to a VPN exit node based on the given configuration.
///
/// If the config contains a specific server, it uses that directly, otherwise if
/// a country is provided, it queries the API to find a recommended server.
/// Sends a `ConnectToExitNode` command via the provided channel on success.
/// Sends a `Quit` command via the provided channel on failure.
async fn handle_exit_node_connection(config: &NordVpnLiteConfig, tx: mpsc::Sender<TelioTaskCmd>) {
    let (response_tx, _) = oneshot::channel();
    let command = match get_server_endpoints_list(config).await {
        Ok(endpoints) => {
            // TODO: LLT-6460 - We can store the recommended server list, just in case
            // one server fails to connect, try the next one.
            if let Some(endpoint) = endpoints.first() {
                debug!("Selected exit node: {:#?}", endpoint);
                // initiate the VPN connection
                TelioTaskCmd::ConnectToExitNode(ExitNodeConfig {
                    endpoint: endpoint.to_owned(),
                    dns: config.dns.clone(),
                    post_quantum: config.post_quantum,
                })
            } else {
                error!("Getting exit node endpoint failed: empty list");
                TelioTaskCmd::Quit(response_tx)
            }
        }
        Err(e) => {
            error!("Getting exit node endpoint failed: {e}");
            TelioTaskCmd::Quit(response_tx)
        }
    };

    // Send the command to the telio task
    #[allow(mpsc_blocking_send)]
    if let Err(e) = tx.send(command).await {
        error!("Failed to send exit node command to telio task: {e}");
    }
}

/// Outcome of a single daemon run
enum LoopOutcome {
    Exit,
    /// Carries new configuration
    Reload(Box<RunningConfig>),
}

pub async fn daemon_event_loop(
    mut config: RunningConfig,
    logging_handle: &mut logging::LoggingHandle,
) -> Result<(), NordVpnLiteError> {
    loop {
        match run_daemon(config.clone()).await? {
            LoopOutcome::Exit => break,
            LoopOutcome::Reload(new_config) => {
                info!("Reloading config from {}", config.path.display());

                let logging_configuration_changed =
                    config.parsed.logging_params_changed(&new_config.parsed);

                config = *new_config;

                if logging_configuration_changed {
                    if let Err(e) = logging::reload_logging(
                        logging_handle,
                        &config.parsed.log_file_path,
                        config.parsed.log_level,
                        config.parsed.log_file_count,
                    ) {
                        error!("Failed to reload logging configuration: {e}, continue with previous logging configuration");
                    } else {
                        info!("Logging reconfigured successfully");
                    }
                } else {
                    info!("Logging configuration unchanged");
                }

                info!("Config reloaded, restarting daemon");
                // loop continues and run_daemon called again with new config
            }
        }
    }
    Ok(())
}

async fn run_daemon(config: RunningConfig) -> Result<LoopOutcome, NordVpnLiteError> {
    debug!("started with config: {:?}", config.parsed);

    let mut signals = Signals::new([SIGHUP, SIGTERM, SIGINT, SIGQUIT])?;

    let (telio_tx, telio_rx) = mpsc::channel(10);

    let socket = DaemonSocket::new(&DaemonSocket::get_ipc_socket_path()?)?;
    let mut cmd_listener = CommandListener::new(socket, telio_tx.clone(), config.clone());

    let nordlynx_private_key = {
        let auth_token =
            config
                .parsed
                .get_auth_token()
                .map_err(|e| NordVpnLiteError::InvalidConfigToken {
                    msg: format!("Failed to get authentication token: {e}"),
                })?;
        let api_request_future = request_nordlynx_key(
            &auth_token,
            config.parsed.http_certificate_file_path.as_deref(),
        );
        pin_mut!(api_request_future);
        loop {
            select! {
                nordlynx_private_key = &mut api_request_future => break nordlynx_private_key?,
                connection_result = cmd_listener.accept_client_connection() => {
                    match connection_result {
                        Ok(connection) => {
                            match cmd_listener.handle_client_command(false, connection).await {
                                Ok(ClientCmd::QuitDaemon) => {
                                    info!("Received quit command, exiting");
                                    return Ok(LoopOutcome::Exit)
                                },
                                Ok(command) => {
                                    debug!("Received command {command:?} while obtaining service credentials, ignoring");
                                },
                                Err(err) => {
                                    debug!("Received invalid command while obtaining service credentials: {err:?}");
                                },
                            }
                        },
                        Err(err) => {
                            error!("Failed accepting client connection: {err}");
                        }
                    }
                },
                _ = signals.next() => {
                    warn!("Interrupted while obtaining service credentials - stopping");
                    return Ok(LoopOutcome::Exit);
                }
            };
        }
    };

    let config_clone = config.parsed.clone();
    let (init_done_tx, init_done_rx) = oneshot::channel::<()>();
    let tx = telio_tx.clone();
    let mut telio_task_handle = tokio::task::spawn_blocking(move || {
        let mut context = TelioContext::new(config_clone, nordlynx_private_key, tx)?;
        let _ = init_done_tx.send(());
        context.start_listening_commands(telio_rx)
    });

    // Wait for interface setup to complete before making API calls.
    if init_done_rx.await.is_ok() {
        // TODO: This can be triggered through nordvpnlite command to allow the user to stop/restart.
        let config_clone = config.parsed.clone();
        let tx_clone = telio_tx.clone();
        tokio::spawn(async move {
            handle_exit_node_connection(&config_clone, tx_clone).await;
            debug!("Exit node connection task completed");
        });
    }

    info!("Entering event loop");
    loop {
        select! {
            // Check if telio_task completes and exit if it fails
            join_result = &mut telio_task_handle => {
                match join_result {
                    Ok(Ok(_)) => {
                        if let Some(new_config) = cmd_listener.take_pending_config() {
                            trace!("Telio task thread completed after reload request, restarting");
                            break Ok(LoopOutcome::Reload(Box::new(new_config)))
                        } else {
                            trace!("Telio task thread completed, exiting");
                            break Ok(LoopOutcome::Exit)
                        }
                    }
                    Ok(Err(err)) => {
                        error!("Telio task failed with error: {:?}", err);
                        break Err(err);
                    }
                    Err(err) => {
                        error!("Failed to join telio task: {:?}", err);
                        break Err(err.into());
                    }
                }
            },
            // Handle commands from the client side
            connection_result = cmd_listener.accept_client_connection() => {
                match connection_result {
                    Ok(connection) => {
                        match cmd_listener.handle_client_command(true, connection).await {
                            Ok(command) => {
                                debug!("Client command {:?} executed successfully", command);
                            },
                            Err(err) => {
                                error!("Received invalid command from client: {}", err);
                            }
                        }
                    },
                    Err(err) => {
                        error!("Failed accepting client connection: {err}");
                    }
                }
            },
            // Handle interrupt signals for clean shutdown or reload
            signal = signals.next() => {
                match signal {
                    Some(SIGHUP) => {
                        info!("Received signal SIGHUP, reloading");
                        match RunningConfig::from_file(&config.path) {
                            Err(e) => {
                                error!("Config file changed but failed to parse: {e}. Ignoring reload.");
                            }
                            Ok(new_config) if new_config.hash == config.hash => {
                                info!("Config file unchanged, ignoring reload request");
                            }
                            Ok(new_config) => {
                                let (response_tx, response_rx) = oneshot::channel();
                                if let Err(e) = telio_tx.send_timeout(TelioTaskCmd::Quit(response_tx), Duration::from_secs(2)).await {
                                    error!("Unable to send QUIT due to {e} during reload");
                                };
                                if let Err(e) = response_rx.await {
                                    error!("Error receiving quit response from telio task: {e}");
                                }
                                break Ok(LoopOutcome::Reload(Box::new(new_config)));
                            }
                        }
                    }
                    Some(s @ SIGTERM | s @ SIGINT | s @ SIGQUIT) => {
                        info!("Received signal {:?}, exiting", Signal::try_from(s));
                        let (response_tx, response_rx) = oneshot::channel();
                        if let Err(e) = telio_tx.send_timeout(TelioTaskCmd::Quit(response_tx), Duration::from_secs(2)).await {
                            error!("Unable to send QUIT due to {e}");
                        };
                        if let Err(e) = response_rx.await {
                            error!("Error receiving quit response from telio task: {e}");
                        }

                        break Ok(LoopOutcome::Exit);
                    }
                    Some(s) => {
                        info!("Received unexpected signal {s:?}, ignoring");
                    }
                    None => {
                        break Err(NordVpnLiteError::BrokenSignalStream);
                    }
                }
            }
        }
    }
}

/// Handle events from telio_core::device
fn handle_telio_event(event: Box<Event>) {
    match event.as_ref() {
        Event::Node { body } => {
            match body.state {
                NodeState::Connected => {
                    info!(
                        "Node connected: {} ({:?})",
                        body.hostname.as_deref().unwrap_or(&body.identifier),
                        body.public_key
                    );
                    if body.is_exit {
                        info!("Exit node connection established");
                    }
                }
                NodeState::Connecting => {
                    info!(
                        "Node connecting: {} ({:?})",
                        body.hostname.as_deref().unwrap_or(&body.identifier),
                        body.public_key
                    );
                }
                NodeState::Disconnected => {
                    info!(
                        "Node disconnected: {} ({:?})",
                        body.hostname.as_deref().unwrap_or(&body.identifier),
                        body.public_key
                    );
                    if body.is_exit {
                        info!(
                            "Exit node connection lost: {} ({:?})",
                            body.hostname.as_deref().unwrap_or(&body.identifier),
                            body.public_key
                        );
                    }
                }
            }
            if let Some(endpoint) = &body.endpoint {
                info!("Node endpoint: {}", endpoint);
            }
            if let Some(link_state) = &body.link_state {
                info!("Link state: {:?}", link_state);
            }
        }
        Event::Error { body } => match body.level {
            ErrorLevel::Critical => {
                error!("Critical error: {} (code: {:?})", body.msg, body.code);
            }
            ErrorLevel::Severe => {
                error!("Severe error: {} (code: {:?})", body.msg, body.code);
            }
            ErrorLevel::Warning => {
                warn!("Warning: {} (code: {:?})", body.msg, body.code);
            }
            ErrorLevel::Notice => {
                info!("Notice: {} (code: {:?})", body.msg, body.code);
            }
        },
        Event::Relay { body } => {
            warn!("Received unsupported relay event: {:?}", body);
        }
    }
}
