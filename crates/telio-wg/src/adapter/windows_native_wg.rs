use super::{
    Adapter, Error as AdapterError, ErrorVariant as AdapterErrorVariant, IsMeshnetEnabledCb,
    Tun as NativeTun,
};
use crate::{
    uapi::{Cmd, Cmd::Get, Cmd::Set, Interface, Peer, Response},
    windows::{
        service,
        tunnel::{interfacewatcher::InterfaceWatcher, mtumonitor::set_interface_mtu},
    },
};
use async_trait::async_trait;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    ffi::c_void,
    future::Future,
    io::Error as IOError,
    mem,
    ops::ControlFlow,
    option,
    ptr::{self, null},
    result,
    slice::Windows,
    sync::{
        atomic::{AtomicI32, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use telio_utils::{
    telio_log_debug, telio_log_error, telio_log_info, telio_log_trace, telio_log_warn,
};
use tokio::sync::Notify;
use tokio::time::{sleep, timeout};
use utf16_lit::utf16_null;
use uuid::Uuid;
use winapi::shared::ws2def::{ADDRESS_FAMILY, AF_INET, AF_INET6};
use windows::core::GUID;
use windows::core::PCWSTR;
use windows::Win32::Devices::DeviceAndDriverInstallation::GUID_DEVCLASS_NET;
use windows::Win32::Devices::DeviceAndDriverInstallation::{
    CM_Get_DevNode_Status, CM_Register_Notification, CM_Unregister_Notification,
    SetupDiCallClassInstaller, SetupDiEnumDeviceInfo, SetupDiGetDeviceInstanceIdW,
    SetupDiGetDeviceRegistryPropertyW, SetupDiSetClassInstallParamsW, CM_DEVNODE_STATUS_FLAGS,
    CM_NOTIFY_ACTION, CM_NOTIFY_ACTION_DEVICEINTERFACEARRIVAL, CM_NOTIFY_EVENT_DATA,
    CM_NOTIFY_FILTER, CM_NOTIFY_FILTER_0, CM_NOTIFY_FILTER_0_0,
    CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE, CM_PROB, CONFIGRET, CR_SUCCESS, DIF_REMOVE,
    DI_REMOVEDEVICE_GLOBAL, DN_HAS_PROBLEM, HCMNOTIFICATION, HDEVINFO, MAX_DEVICE_ID_LEN,
    SPDRP_FRIENDLYNAME, SP_CLASSINSTALL_HEADER, SP_DEVINFO_DATA, SP_REMOVEDEVICE_PARAMS,
};
use windows::Win32::Foundation::ERROR_SUCCESS;
use windows::Win32::NetworkManagement::Ndis::GUID_DEVINTERFACE_NET;
use winreg::{enums::*, RegKey, HKEY};
use wireguard_nt::{
    self, default_logger, set_logger, Error as WireGuardNTError, SetInterface, SetPeer,
    WIREGUARD_STATE_UP,
};
use wireguard_uapi::xplatform;

const REMOVAL_SLEEP_SECS: u64 = 2;
const ADAPTER_GUID_POOL_SIZE: usize = 8;
const PRIMARY_GUID_SLOT: usize = 0;
const CREATE_ADAPTER_MAX_ATTEMPTS: usize = ADAPTER_GUID_POOL_SIZE;
const CREATE_ADAPTER_INITIAL_BACKOFF_SECS: u64 = 2;
const CREATE_ADAPTER_MAX_BACKOFF_SECS: u64 = 14;
const SET_STATE_MAX_ATTEMPTS: usize = 10;
const SET_STATE_INITIAL_BACKOFF: Duration = Duration::from_millis(200);
const SET_STATE_MAX_BACKOFF: Duration = Duration::from_secs(2);

/// Wakes `ensure_adapter_state` retries as soon as a network device interface
/// (re)arrives instead of sleeping through the whole backoff.
///
/// Filters on the interface class only: a false wakeup from an unrelated
/// adapter just costs one extra state check.
struct DeviceInterfaceArrivalWatcher {
    handle: HCMNOTIFICATION,
    arrival: Arc<Notify>,
    // The callback context's own reference into `arrival`, released in Drop
    context: *const Notify,
}

// SAFETY: `handle` is only used by `CM_Unregister_Notification` in `Drop`, which is thread-safe,
// and `context` only by the callback and Drop
unsafe impl Send for DeviceInterfaceArrivalWatcher {}
unsafe impl Sync for DeviceInterfaceArrivalWatcher {}

impl DeviceInterfaceArrivalWatcher {
    fn register() -> Result<Self, CONFIGRET> {
        let arrival = Arc::new(Notify::new());
        let filter = CM_NOTIFY_FILTER {
            cbSize: std::mem::size_of::<CM_NOTIFY_FILTER>() as u32,
            Flags: 0,
            FilterType: CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE,
            Reserved: 0,
            u: CM_NOTIFY_FILTER_0 {
                DeviceInterface: CM_NOTIFY_FILTER_0_0 {
                    ClassGuid: GUID_DEVINTERFACE_NET,
                },
            },
        };
        let mut handle = HCMNOTIFICATION(std::ptr::null_mut());
        let context = Arc::into_raw(arrival.clone());
        let result = unsafe {
            CM_Register_Notification(
                &filter,
                Some(context.cast()),
                Some(device_interface_arrival_callback),
                &mut handle,
            )
        };
        if result != CR_SUCCESS {
            // Registration failed, so no callback can ever see the context
            drop(unsafe { Arc::from_raw(context) });
            return Err(result);
        }

        Ok(Self {
            handle,
            arrival,
            context,
        })
    }

    async fn wait_arrival(&self, timeout_after: Duration) {
        let _ = timeout(timeout_after, self.arrival.notified()).await;
    }
}

impl Drop for DeviceInterfaceArrivalWatcher {
    fn drop(&mut self) {
        // Blocks until in-flight callbacks return; there is no separate completion
        // signal after a failed call, so on failure the context stays leaked
        let result = unsafe { CM_Unregister_Notification(self.handle) };
        if result == CR_SUCCESS {
            drop(unsafe { Arc::from_raw(self.context) });
        } else {
            telio_log_warn!(
                "Failed to unregister device interface arrival notification: config manager error {}",
                result.0
            );
        }
    }
}

unsafe extern "system" fn device_interface_arrival_callback(
    _notification: HCMNOTIFICATION,
    context: *const c_void,
    action: CM_NOTIFY_ACTION,
    _event_data: *const CM_NOTIFY_EVENT_DATA,
    _event_data_size: u32,
) -> u32 {
    if action == CM_NOTIFY_ACTION_DEVICEINTERFACEARRIVAL && !context.is_null() {
        unsafe { &*context.cast::<Notify>() }.notify_one();
    }
    ERROR_SUCCESS.0
}

/// Runs `attempt` until it breaks, waiting with exponentially growing backoff
/// before every retry - including retries after a failed state read (LLT-5443).
async fn retry_with_backoff<A, W, F>(mut attempt: A, mut wait: W) -> bool
where
    A: FnMut() -> ControlFlow<()>,
    W: FnMut(Duration) -> F,
    F: Future<Output = ()>,
{
    let mut backoff = SET_STATE_INITIAL_BACKOFF;
    for attempt_index in 0..SET_STATE_MAX_ATTEMPTS {
        if attempt_index > 0 {
            wait(backoff).await;
            backoff = (backoff * 2).min(SET_STATE_MAX_BACKOFF);
        }
        if attempt().is_break() {
            return true;
        }
    }
    false
}

/// The OS error of a failed wireguard-nt call. rustguard.dll returns its error codes instead of
/// setting the last error, so `IOError::last_os_error()` does not hold them.
fn os_error(err: &WireGuardNTError) -> IOError {
    match err {
        WireGuardNTError::Driver(e) | WireGuardNTError::Windows(_, e) => {
            IOError::from_raw_os_error(e.raw_os_error().unwrap_or(-1))
        }
        _ => IOError::from_raw_os_error(-1),
    }
}

/// Telio wrapper around wireguard-nt
pub struct WindowsNativeWg {
    // Object holding the adapter handle and associated wireguard functionality
    adapter: Arc<wireguard_nt::Adapter>,

    // Required for calling winipcfg API. Cannot be retrieved from the driver once the vNIC has failed / was removed.
    luid: u64,

    // Indicates whether the network configuration was cleaned up regularly
    // during Adapter::stop(), or needs to be done in drop()
    cleaned_up: Arc<Mutex<bool>>,
    watcher: Arc<Mutex<InterfaceWatcher>>,

    // None when notification registration failed; retries then fall back to plain sleeps
    iface_arrival: Option<DeviceInterfaceArrivalWatcher>,

    /// Optional callback for dynamic WireGuard-NT behavior.
    enable_dynamic_wg_nt_control: IsMeshnetEnabledCb,

    /// Detaches the adapter's firewall from telio's, once attached
    #[cfg(feature = "rustguard_firewall")]
    firewall_offload_host: super::FirewallOffloadHostCb,

    /// Whether connections are reset when the exit node changes (`neptun_reset_conns`, as for
    /// NepTUN), by the adapter's firewall
    #[cfg(feature = "rustguard_firewall")]
    firewall_reset_conns: bool,
}

/// The adapter's firewall (libfirewall, run in rustguard-nt's driver), which telio's firewall
/// hands its chain and TP-Lite collection over to
#[cfg(feature = "rustguard_firewall")]
struct RustguardFirewall(Arc<wireguard_nt::Adapter>);

#[cfg(feature = "rustguard_firewall")]
impl telio_firewall::firewall::FirewallOffload for RustguardFirewall {
    unsafe fn set_chain(&self, chain: *const c_void) -> std::io::Result<()> {
        // SAFETY: as the caller promises, a LibfwChainV2 valid for the call
        unsafe { self.0.firewall_set_chain(chain) }.map_err(|e| os_error(&e))
    }

    unsafe fn tp_lite_start(
        &self,
        config: &std::ffi::CStr,
        callback: *const c_void,
        data: *mut c_void,
    ) -> std::io::Result<()> {
        // SAFETY: as the caller promises, a LibfwCollectTpLiteStatsCallback: the C function type
        // wireguard_nt::LibfwCollectTpLiteStatsCallback describes
        let callback = unsafe {
            mem::transmute::<*const c_void, wireguard_nt::LibfwCollectTpLiteStatsCallback>(callback)
        };
        // SAFETY: as the caller promises, callable with `data` until stopped
        unsafe { self.0.tp_lite_start(config, callback, data) }.map_err(|e| os_error(&e))
    }

    fn tp_lite_stop(&self) -> std::io::Result<()> {
        self.0.tp_lite_stop().map_err(|e| os_error(&e))
    }
}

/// Error type implementation for wg-nt
#[cfg_attr(docsrs, doc(cfg(windows)))]
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("wireguard-nt: {0}")]
    Fail(String),
}

#[derive(Debug, PartialEq)]
enum AdapterState {
    Up,
    Down,
}

// Windows native associated functions
impl WindowsNativeWg {
    pub fn new(
        adapter: &Arc<wireguard_nt::Adapter>,
        luid: u64,
        watcher: &Arc<Mutex<InterfaceWatcher>>,
        enable_dynamic_wg_nt_control: IsMeshnetEnabledCb,
    ) -> Self {
        Self {
            adapter: adapter.clone(),
            luid,
            cleaned_up: Arc::new(Mutex::new(false)),
            watcher: watcher.clone(),
            iface_arrival: None,
            enable_dynamic_wg_nt_control,
            #[cfg(feature = "rustguard_firewall")]
            firewall_offload_host: None,
            #[cfg(feature = "rustguard_firewall")]
            firewall_reset_conns: false,
        }
    }

    /// Enables the adapter's firewall and attaches it to telio's firewall through `host`
    #[cfg(feature = "rustguard_firewall")]
    fn attach_firewall_offload(&mut self, host: super::FirewallOffloadHostCb) {
        let Some(host) = host else {
            return;
        };
        if !self.adapter.has_firewall() {
            telio_log_warn!("rustguard.dll has no firewall, so the adapter filters nothing");
            return;
        }
        if let Err(e) = self.adapter.firewall_set_enabled(true, None) {
            telio_log_warn!("Failed to enable the adapter's firewall: {e}");
            return;
        }
        telio_log_info!("Adapter's firewall enabled, attaching it to telio's firewall");
        host(Some(Arc::new(RustguardFirewall(self.adapter.clone()))));
        self.firewall_offload_host = Some(host);
    }

    /// Detaches the adapter's firewall from telio's firewall
    #[cfg(feature = "rustguard_firewall")]
    fn detach_firewall_offload(&self) {
        if let Some(host) = self.firewall_offload_host.as_ref() {
            host(None);
        }
    }

    /// Generate a deterministic GUID from the adapter name for a given attempt.
    ///
    /// `attempt == 0` is byte-identical to the plain `sha256(name)` derivation, so the
    /// primary adapter keeps its identity - and with it the persistent firewall, DNS and
    /// network profile state keyed on the interface GUID.
    ///
    /// Retries walk a small fixed pool instead of a random GUID, which keeps the amount of
    /// per-GUID state Windows accumulates bounded at `ADAPTER_GUID_POOL_SIZE` per name.
    fn get_adapter_guid_from_name_hash(name: &str, attempt: usize) -> u128 {
        let mut hasher = Sha256::new();
        hasher.update(name);
        if attempt > 0 {
            hasher.update((attempt as u64).to_le_bytes());
        }
        let hash = hasher.finalize();
        let mut guid_bytes: [u8; 16] = [0u8; 16];
        #[allow(clippy::indexing_slicing)]
        {
            guid_bytes[..16].copy_from_slice(&hash[..16]);
        }
        let guid: u128 = u128::from_ne_bytes(guid_bytes);
        guid
    }

    /// Render a GUID the way Windows does in `SWD\WireGuard\{...}`.
    fn guid_to_windows_string(guid: u128) -> String {
        format!(
            "{{{}}}",
            Uuid::from_bytes_le(guid.to_ne_bytes())
                .hyphenated()
                .to_string()
                .to_uppercase()
        )
    }

    /// Device instance ID WireGuard-NT assigns to the adapter created for `adapter_name`
    /// on GUID `slot`, e.g. `SWD\WireGuard\{FC01FCD5-2B9D-2FD8-78D8-CB78B313E2B2}`.
    fn own_instance_id(adapter_name: &str, slot: usize) -> String {
        let guid = Self::get_adapter_guid_from_name_hash(adapter_name, slot);
        format!(
            r"{}\{}",
            service::WIREGUARD_ENUMERATOR,
            Self::guid_to_windows_string(guid)
        )
    }

    /// Returns a wireguard adapter with name `name`, loading dll from path 'path'
    ///
    /// # Errors
    /// Returns a wg-nt error if dll file couldn't be loaded or adapter couldn't be  created
    ///
    fn create(
        name: &str,
        adapter_guid: u128,
        path: &str,
        enable_dynamic_wg_nt_control: IsMeshnetEnabledCb,
    ) -> std::result::Result<Self, AdapterError> {
        // try to load dll
        match unsafe { wireguard_nt::load_from_path(path) } {
            Ok(wg_dll) => {
                set_logger(&wg_dll, Some(default_logger));

                // Someone to watch over me while I sleep
                let watcher = Arc::new(Mutex::new(InterfaceWatcher::new(
                    enable_dynamic_wg_nt_control.clone(),
                )));
                if let Ok(mut watcher) = watcher.lock() {
                    if let Err(monitoring_err) = watcher.start_monitoring() {
                        return Err(AdapterError::from(Error::Fail(format!(
                            "Failed to start watcher with err {monitoring_err}",
                        ))));
                    }
                } else {
                    return Err(AdapterError::from(Error::Fail(
                        "error obtaining lock".into(),
                    )));
                }

                // Try to create a new adapter
                telio_log_debug!(
                    "Try to create adapter for name: {:#?} with guid: {}",
                    name,
                    Self::guid_to_windows_string(adapter_guid)
                );

                // Adapter name and pool name must be the same, because netsh
                // identifies interfaces by their pool name and not the adapter or device name.
                // This replicates the behavior of Wireguard-Go adapter which relies on WinTun.sys.
                // If the pool name does not match the passed adapter name, then netsh in the nat-lab
                // tests won't be able to find this adapter and the tests will fail.
                match wireguard_nt::Adapter::create(&wg_dll, name, name, Some(adapter_guid)) {
                    Ok(raw_adapter) => {
                        let adapter = Arc::new(raw_adapter);
                        let luid = adapter.get_luid();
                        let wgnt = WindowsNativeWg::new(
                            &adapter,
                            luid,
                            &watcher,
                            enable_dynamic_wg_nt_control,
                        );
                        if let Ok(mut watcher) = watcher.lock() {
                            watcher.configure(wgnt.adapter.clone(), luid);
                            Ok(wgnt)
                        } else {
                            Err(AdapterError::from(Error::Fail(
                                "error obtaining lock".into(),
                            )))
                        }
                    }
                    Err(e) => Err(AdapterError::from(Error::Fail(format!(
                        "Failed to create adapter: {e:?}",
                    )))),
                }
            }
            Err(e) => Err(AdapterError::from(Error::Fail(format!(
                "Failed to load wireguard dll: {e:?}",
            )))),
        }
    }

    /// Remove orphaned WireGuard-NT devices from the system device list.
    ///
    /// This is a partial Rust port of `AdapterCleanupOrphanedDevices` from
    /// WireGuard-NT's `api/adapter.c`. It enumerates all `GUID_DEVCLASS_NET`
    /// devices created by the WireGuard software enumerator and removes those
    /// whose devnode has `DN_HAS_PROBLEM` set.
    ///
    /// Unlike upstream, only adapters owned by us are considered - see
    /// [`Self::own_adapter_slot`]. Other WireGuard-NT users (e.g. the official
    /// WireGuard client) share the same enumerator, and their adapters must never
    /// be removed by us, even if they report a problem.
    ///
    /// Afterwards it also drops the per-GUID network configuration that `DIF_REMOVE`
    /// leaves behind for the retry GUIDs derived from `name` - see
    /// [`Self::cleanup_pool_guid_netcfg`].
    ///
    /// Returns the GUID slots orphaned adapters were removed from.
    async fn cleanup_orphaned_devices(adapter_name: &str) -> Vec<usize> {
        unsafe {
            // Get list of all WireGuard network adapters.
            let enumerator_utf16 = utf16_null!(service::WIREGUARD_ENUMERATOR);

            let mut dev_info_set = match service::ScopedDeviceInfoSet::from_class_devs_ex(
                Some(&GUID_DEVCLASS_NET),
                PCWSTR(enumerator_utf16.as_ptr()),
                Default::default(),
                None,
            ) {
                Ok(dev_info_set) => dev_info_set,
                Err(e) => {
                    telio_log_warn!("Failed to get adapters for orphaned device cleanup: {e:?}");
                    return Vec::new();
                }
            };

            let dev_info_handle = match dev_info_set.handle {
                Some(h) => h,
                None => {
                    telio_log_warn!("Device info set handle is None");
                    return Vec::new();
                }
            };

            let mut removed_slots: Vec<usize> = Vec::new();
            let own_instance_ids = Self::own_instance_ids(adapter_name);

            for index in 0u32.. {
                if SetupDiEnumDeviceInfo(dev_info_handle, index, &mut dev_info_set.dev_info_data)
                    .is_err()
                {
                    break;
                }

                let instance_id =
                    Self::read_device_instance_id(dev_info_handle, &dev_info_set.dev_info_data);
                let friendly_name =
                    Self::read_device_friendly_name(dev_info_handle, &dev_info_set.dev_info_data);

                // Skip devices that do not belong to us.
                let Some(slot) = Self::own_adapter_slot(&own_instance_ids, instance_id.as_deref())
                else {
                    telio_log_debug!(
                        "Skipping foreign WireGuard adapter {:?} ({:?}) during orphaned device cleanup",
                        friendly_name,
                        instance_id
                    );
                    continue;
                };

                // Skip devices that are not marked as having problems.
                let mut status = CM_DEVNODE_STATUS_FLAGS(0);
                let mut code = CM_PROB(0);
                if CM_Get_DevNode_Status(
                    &mut status,
                    &mut code,
                    dev_info_set.dev_info_data.DevInst,
                    0,
                ) == CR_SUCCESS
                    && (status.0 & DN_HAS_PROBLEM.0) == 0
                {
                    continue;
                }

                let name = friendly_name
                    .unwrap_or_else(|| format!("devinst {}", dev_info_set.dev_info_data.DevInst));

                let remove_params = SP_REMOVEDEVICE_PARAMS {
                    ClassInstallHeader: SP_CLASSINSTALL_HEADER {
                        cbSize: std::mem::size_of::<SP_CLASSINSTALL_HEADER>() as u32,
                        InstallFunction: DIF_REMOVE,
                    },
                    Scope: DI_REMOVEDEVICE_GLOBAL,
                    HwProfile: 0,
                };

                let set_ok = SetupDiSetClassInstallParamsW(
                    dev_info_handle,
                    Some(&dev_info_set.dev_info_data),
                    Some(&remove_params.ClassInstallHeader),
                    std::mem::size_of::<SP_REMOVEDEVICE_PARAMS>() as u32,
                )
                .is_ok();

                let call_ok = set_ok
                    && SetupDiCallClassInstaller(
                        DIF_REMOVE,
                        dev_info_handle,
                        Some(&dev_info_set.dev_info_data),
                    )
                    .is_ok();

                if !call_ok {
                    telio_log_warn!(
                        "Failed to remove orphaned WireGuard adapter \"{}\": {:?}",
                        name,
                        IOError::last_os_error()
                    );
                    continue;
                }
                removed_slots.push(slot);

                telio_log_info!(
                    "Removed orphaned WireGuard adapter \"{}\" from GUID slot {}",
                    name,
                    slot
                );
            }

            // The devnodes are gone by now, but `DIF_REMOVE` deliberately preserves each
            // adapter's network configuration so it can be restored on reinstall. Drop the
            // leftovers belonging to our retry GUIDs, so a retry slot always starts clean.
            let removed_pool = Self::cleanup_pool_guid_netcfg(adapter_name);

            if !removed_slots.is_empty() || removed_pool {
                // TODO: Remove this sleep once we have a better way to track device removal/insertion
                // Note: windows messages (e.g. WM_DEVICECHANGE) cannot be used to track removal,
                // since those  messages does not arrive,
                // when we trigger removal and wait for messages on same thread
                std::thread::sleep(Duration::from_secs(REMOVAL_SLEEP_SECS));
            }

            removed_slots
        }
    }

    /// Device instance IDs of all `ADAPTER_GUID_POOL_SIZE` adapters we may create for
    /// `adapter_name`, see [`Self::own_instance_id`].
    fn own_instance_ids(adapter_name: &str) -> Vec<String> {
        (0..ADAPTER_GUID_POOL_SIZE)
            .map(|slot| Self::own_instance_id(adapter_name, slot))
            .collect()
    }

    /// Find the GUID slot of a WireGuard-NT device, `None` if the device is not ours.
    ///
    /// WireGuard-NT uses the requested GUID as the device instance ID, so ours are
    /// exactly `own_instance_ids` (from [`Self::own_instance_ids`]), indexed by slot.
    /// Anything else, e.g. the official client's `WireGuard Tunnel`, is not ours.
    fn own_adapter_slot(own_instance_ids: &[String], instance_id: Option<&str>) -> Option<usize> {
        let instance_id = instance_id?;
        own_instance_ids
            .iter()
            .position(|own_id| instance_id.eq_ignore_ascii_case(own_id))
    }

    /// GUID slot the first adapter creation attempt uses.
    ///
    /// Walking the pool as a ring from right after the highest slot an orphaned
    /// adapter was just removed from, it is the first slot that was not itself
    /// removed - e.g. removed `{7, 0}` gives `1`. Falls back to the slot right after
    /// the highest one if every slot was removed, and to the primary slot if none was.
    fn first_guid_slot(removed_slots: &[usize]) -> usize {
        let Some(&highest) = removed_slots.iter().max() else {
            return PRIMARY_GUID_SLOT;
        };
        (1..=ADAPTER_GUID_POOL_SIZE)
            .map(|offset| (highest + offset) % ADAPTER_GUID_POOL_SIZE)
            .find(|slot| !removed_slots.contains(slot))
            .unwrap_or((highest + 1) % ADAPTER_GUID_POOL_SIZE)
    }

    /// Read the device instance ID, e.g. `SWD\WireGuard\{GUID}`.
    unsafe fn read_device_instance_id(
        dev_info: HDEVINFO,
        dev_info_data: &SP_DEVINFO_DATA,
    ) -> Option<String> {
        let mut buf = [0u16; MAX_DEVICE_ID_LEN as usize];
        SetupDiGetDeviceInstanceIdW(dev_info, dev_info_data, Some(&mut buf), None).ok()?;
        Self::utf16_buf_to_string(&buf)
    }

    /// Read the device friendly name, e.g. `NordLynx`.
    unsafe fn read_device_friendly_name(
        dev_info: HDEVINFO,
        dev_info_data: &SP_DEVINFO_DATA,
    ) -> Option<String> {
        const FRIENDLY_NAME_BUF_WCHARS: usize = 260;
        let mut buf = [0u16; FRIENDLY_NAME_BUF_WCHARS];
        SetupDiGetDeviceRegistryPropertyW(
            dev_info,
            dev_info_data,
            SPDRP_FRIENDLYNAME,
            None,
            Some(std::slice::from_raw_parts_mut(
                buf.as_mut_ptr() as *mut u8,
                std::mem::size_of_val(&buf),
            )),
            None,
        )
        .ok()?;
        Self::utf16_buf_to_string(&buf)
    }

    /// Convert a NUL-terminated UTF-16 buffer to a trimmed string, `None` if empty.
    fn utf16_buf_to_string(buf: &[u16]) -> Option<String> {
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        let s = String::from_utf16_lossy(buf.get(..end)?).trim().to_string();
        (!s.is_empty()).then_some(s)
    }

    /// Delete the persistent per-GUID network configuration left behind by adapters
    /// created on one of our retry GUIDs.
    ///
    /// Deliberately bounded and targeted: only the `ADAPTER_GUID_POOL_SIZE` GUIDs we derive
    /// ourselves, only slots `1..` (slot 0 is the primary adapter, whose settings we want to
    /// keep), and only when the `Connection\PnpInstanceID` confirms the entry really was ours.
    ///
    /// Runs regardless of the GUID rotation feature flag, so turning rotation off still
    /// clears whatever earlier runs left in the pool.
    ///
    /// `Control\NetworkSetup2\Interfaces\{GUID}` is intentionally *not* touched - it is
    /// SYSTEM-owned on Windows 10 and later, and a stale entry there is inert.
    fn cleanup_pool_guid_netcfg(name: &str) -> bool {
        const NET_CLASS_KEY: &str =
            r"SYSTEM\CurrentControlSet\Control\Network\{4d36e972-e325-11ce-bfc1-08002be10318}";

        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        let mut removed: bool = false;

        for attempt in 1..ADAPTER_GUID_POOL_SIZE {
            let guid = Self::get_adapter_guid_from_name_hash(name, attempt);
            let guid_str = Self::guid_to_windows_string(guid);
            let interface_key = format!(r"{NET_CLASS_KEY}\{guid_str}");

            // Only delete entries we know we created.
            let owned_by_us = hklm
                .open_subkey(format!(r"{interface_key}\Connection"))
                .and_then(|key| key.get_value::<String, _>("PnpInstanceID"))
                .map(|id| id.eq_ignore_ascii_case(&Self::own_instance_id(name, attempt)))
                .unwrap_or(false);
            if !owned_by_us {
                continue;
            }

            for key in [
                interface_key,
                format!(
                    r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{guid_str}"
                ),
                format!(
                    r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\{guid_str}"
                ),
                format!(
                    r"SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces\Tcpip_{guid_str}"
                ),
            ] {
                match hklm.delete_subkey_all(&key) {
                    Ok(()) => {
                        removed = true;
                        telio_log_info!("Removed stale adapter config {key}")
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => telio_log_warn!("Failed to remove stale adapter config {key}: {e:?}"),
                }
            }
        }

        removed
    }

    /// Start adapter with name `name`
    ///
    ///
    /// # Errors
    /// Returns a wg-nt error if adapter couldn't be created or started
    ///
    pub async fn start(
        name: &str,
        enable_dynamic_wg_nt_control: IsMeshnetEnabledCb,
        enable_guid_rotation: bool,
        mtu: Option<u32>,
        #[cfg(feature = "rustguard_firewall")] firewall_offload_host: super::FirewallOffloadHostCb,
        #[cfg(feature = "rustguard_firewall")] firewall_reset_conns: bool,
    ) -> std::result::Result<Self, AdapterError> {
        const SWD_WIREGUARD: &str = r"SYSTEM\CurrentControlSet\Enum\SWD\RustGuard";
        telio_log_debug!("Print registry before adapter creation!");
        Self::print_registry_key_contents(HKEY_LOCAL_MACHINE, service::GUID_DEVINTERFACE_NET_STR);
        Self::print_registry_key_contents(HKEY_LOCAL_MACHINE, SWD_WIREGUARD);

        // Cleaning orphaned WireGuard-NT adapters inside the driver can be racey,
        // so we do it in a separate step, before creating a new adapter
        let removed_slots = Self::cleanup_orphaned_devices(name).await;

        // With rotation, don't reuse a GUID an orphan was just removed from - start
        // right after them, so the new adapter gets a slot Windows has no fresh state for.
        let first_slot = if enable_guid_rotation {
            Self::first_guid_slot(&removed_slots)
        } else {
            PRIMARY_GUID_SLOT
        };
        telio_log_debug!("Starting adapter creation from GUID slot {}", first_slot);

        let dll_path = "rustguard.dll";
        let mut backoff_secs = CREATE_ADAPTER_INITIAL_BACKOFF_SECS;
        let mut attempt = 0;
        let mut wg_dev = loop {
            // The adapter name stays fixed across attempts - only the GUID rotates, so the
            // interface keeps the name the rest of the system (netsh, nat-lab) expects.
            // Retries walk the pool round-robin from `first_slot`. With rotation disabled
            // every attempt reuses the primary GUID, which is the behaviour from before
            // the pool was introduced.
            let guid_slot = if enable_guid_rotation {
                (first_slot + attempt) % ADAPTER_GUID_POOL_SIZE
            } else {
                PRIMARY_GUID_SLOT
            };
            let adapter_guid = Self::get_adapter_guid_from_name_hash(name, guid_slot);
            let tmp_wg_dev = Self::create(
                name,
                adapter_guid,
                dll_path,
                enable_dynamic_wg_nt_control.clone(),
            );

            telio_log_debug!("Print registry after adapter creation!");
            Self::print_registry_key_contents(
                HKEY_LOCAL_MACHINE,
                service::GUID_DEVINTERFACE_NET_STR,
            );
            Self::print_registry_key_contents(HKEY_LOCAL_MACHINE, SWD_WIREGUARD);

            match tmp_wg_dev {
                Ok(wg_dev) => break wg_dev,
                Err(err) if attempt + 1 < CREATE_ADAPTER_MAX_ATTEMPTS => {
                    telio_log_warn!(
                        "Failed to create adapter '{}' with guid {} with err: {err}. Attempt {}/{}. Retrying in {backoff_secs}s",
                        name,
                        Self::guid_to_windows_string(adapter_guid),
                        attempt + 1,
                        CREATE_ADAPTER_MAX_ATTEMPTS
                    );
                    sleep(Duration::from_secs(backoff_secs)).await;
                    backoff_secs = (backoff_secs * 2).min(CREATE_ADAPTER_MAX_BACKOFF_SECS);
                    attempt += 1;
                }
                Err(err) => return Err(err),
            }
        };
        wg_dev.iface_arrival = DeviceInterfaceArrivalWatcher::register()
            .inspect_err(|error| {
                telio_log_warn!(
                    "Failed to register device interface arrival notification: config manager error {}",
                    error.0
                )
            })
            .ok();
        telio_log_info!(
            "Adapter '{}' using created successfully. enable_dynamic_wg_nt_control: {}",
            name,
            enable_dynamic_wg_nt_control.is_some()
        );
        if !service::wait_for_service("RustGuard", service::DEFAULT_SERVICE_WAIT_TIMEOUT) {
            return Err(AdapterError::from(Error::Fail(
                "RustGuard service not running".to_string(),
            )));
        }
        if !wg_dev
            .adapter
            .set_logging(wireguard_nt::AdapterLoggingLevel::OnWithPrefix)
        {
            let os_error = IOError::last_os_error();
            return Err(AdapterError::from(Error::Fail(format!(
                "Failed to set logging for adapter, last error: {os_error:?}",
            ))));
        }

        if !service::wait_for_adapter_interface_ready(
            wg_dev.get_adapter_luid(),
            service::DEFAULT_SERVICE_WAIT_TIMEOUT,
        )
        .await
        {
            // TODO: Should we fail here if adapter interface is not ready?
            return Err(AdapterError::from(Error::Fail(
                "Adapter interface not ready".to_string(),
            )));
        }

        if mtu.is_some() {
            wg_dev.set_adapter_mtu_inner(mtu)?;
        }

        if wg_dev.enable_dynamic_wg_nt_control.is_none() {
            wg_dev.ensure_adapter_state(AdapterState::Up).await?;
        }

        #[cfg(feature = "rustguard_firewall")]
        {
            wg_dev.firewall_reset_conns = firewall_reset_conns;
            wg_dev.attach_firewall_offload(firewall_offload_host);
        }

        Ok(wg_dev)
    }

    fn get_config_uapi(&self) -> Response {
        match self.adapter.get_config_uapi_with_ciphers() {
            Ok((device, ciphers)) => {
                // get::Peer has no field for the session's cipher: rustguard-nt reports it aside
                let selected_ciphers: Vec<_> = device
                    .peers
                    .iter()
                    .map(|peer| telio_crypto::PublicKey(*peer.public_key))
                    .zip(ciphers)
                    .collect();
                let mut interface = Interface::from(device);
                for (public_key, cipher) in selected_ciphers {
                    if let Some(peer) = interface.peers.get_mut(&public_key) {
                        peer.selected_cipher = cipher.map(crate::uapi::cipher_from_uapi);
                    }
                }
                Response {
                    errno: 0,
                    interface: Some(interface),
                }
            }
            Err(win32_error) => {
                // get_config_uapi returns os errors so this should be okay
                let errno = match win32_error {
                    WireGuardNTError::Driver(e) => e.raw_os_error().unwrap_or_else(|| {
                        telio_log_warn!("Failed to get raw OS error, using default -1");
                        -1
                    }),
                    _ => -1,
                };
                Response {
                    errno,
                    interface: None,
                }
            }
        }
    }

    /// Ensure adapter state (up/down)
    ///
    /// `ensure_adapter_state` attempts to bring interface up (requested_state == true) if
    /// it is requested to be up and is not already up. Or bring it down if it is requested
    /// to be down, but adapter is not yet down.
    ///
    /// As one may expect - this function is idempotent.
    async fn ensure_adapter_state(
        &self,
        want_adapter_state: AdapterState,
    ) -> std::result::Result<(), AdapterError> {
        // We have seen a few cases where single attempt to bring
        // The adapter up caused some issues. Especially if performed
        // Early after driver installation.
        // Exact root cause is not yet found, therefore lets attempt to bring
        // The interface up for slightly longer before declaring error.
        //
        // See LLT-5443 for more details
        // Raw os error code only: the future must stay Send, so no RefCell here
        let os_error_code = AtomicI32::new(0);
        let succeeded = retry_with_backoff(
            || {
                // Retrieve up/down state of the adapter
                let have_adapter_state = match self.adapter.get_adapter_state() {
                    Ok(state) => {
                        if state == WIREGUARD_STATE_UP {
                            AdapterState::Up
                        } else {
                            AdapterState::Down
                        }
                    }
                    Err(e) => {
                        let err = os_error(&e);
                        telio_log_warn!("Failed to get adapter state, last error: {err:?}");
                        os_error_code.store(err.raw_os_error().unwrap_or(-1), Ordering::Relaxed);
                        return ControlFlow::Continue(());
                    }
                };

                // Make this function idempotent
                if want_adapter_state == have_adapter_state {
                    return ControlFlow::Break(());
                }

                telio_log_debug!(
                    "Attempting to bring interface {:?}, currently it is: {:?}, enable_dynamic_wg_nt_control: {:?}",
                    want_adapter_state,
                    have_adapter_state,
                    self.enable_dynamic_wg_nt_control.is_some()
                );

                // The wireguard-nt-rust-wrapper here indicates success using
                // bool for `.up()` or `.down()` functions
                let success = match want_adapter_state {
                    AdapterState::Up => self.adapter.up(),
                    AdapterState::Down => self.adapter.down(),
                };

                let err = match success {
                    Ok(()) => return ControlFlow::Break(()),
                    Err(e) => os_error(&e),
                };
                telio_log_warn!(
                    "Failed to set adapter state to {want_adapter_state:?}, last error: {err:?}"
                );
                os_error_code.store(err.raw_os_error().unwrap_or(-1), Ordering::Relaxed);
                ControlFlow::Continue(())
            },
            |backoff| async move {
                match &self.iface_arrival {
                    Some(watcher) => watcher.wait_arrival(backoff).await,
                    None => sleep(backoff).await,
                }
            },
        )
        .await;

        if succeeded {
            return Ok(());
        }
        telio_log_error!(
            "Failed to set adapter state for {SET_STATE_MAX_ATTEMPTS} times. Giving up!"
        );
        Err(AdapterError::from(Error::Fail(format!(
            "Failed to set adapter's state to {want_adapter_state:?}, last error: {:?}",
            IOError::from_raw_os_error(os_error_code.load(Ordering::Relaxed))
        ))))
    }

    fn cleanup(&self) {
        // Clean up like in InterfaceWatcher::Destroy() in /3rd-party/wireguard-go/interfacewatcher_windows.go
        if let Ok(mut cleaned_up) = self.cleaned_up.clone().lock() {
            if !*cleaned_up {
                telio_log_info!("wg-nt: net cfg cleanup start");
                crate::windows::cleanup::cleanup_network_config(self.luid);
                *cleaned_up = true;
                telio_log_info!("wg-nt: net cfg cleanup done");
            } else {
                telio_log_info!("wg-nt: net cfg already cleaned up");
            }
        }
    }

    fn hive_to_str(hive: HKEY) -> &'static str {
        match hive {
            HKEY_LOCAL_MACHINE => "HKEY_LOCAL_MACHINE",
            HKEY_CURRENT_USER => "HKEY_CURRENT_USER",
            HKEY_CLASSES_ROOT => "HKEY_CLASSES_ROOT",
            HKEY_USERS => "HKEY_USERS",
            HKEY_CURRENT_CONFIG => "HKEY_CURRENT_CONFIG",
            _ => "UNKNOWN_HIVE",
        }
    }

    fn print_registry_key_contents(hive: HKEY, path: &str) {
        let root = RegKey::predef(hive);
        let key = match root.open_subkey(path) {
            Err(e) => {
                telio_log_debug!("Failed to open subkey {}! Err: {}", path, e);
                return;
            }
            Ok(key) => key,
        };

        telio_log_debug!("Path: {}\\{}", Self::hive_to_str(hive), path);

        for name_result in key.enum_keys() {
            let name = match name_result {
                Ok(n) => n,
                Err(e) => {
                    telio_log_error!("Failed to enumerate subkey: {}", e);
                    continue;
                }
            };

            telio_log_debug!("Subkey: {}", name);

            let subkey = match key.open_subkey(&name) {
                Ok(sk) => sk,
                Err(e) => {
                    telio_log_error!("   Failed to open subkey '{}': {}", name, e);
                    continue;
                }
            };

            for value_result in subkey.enum_values() {
                match value_result {
                    Ok((val_name, val_data)) => {
                        telio_log_debug!("   {} = {:?}", val_name, val_data);
                    }
                    Err(e) => telio_log_error!("   Failed to read value: {}", e),
                }
            }
        }
    }

    fn set_adapter_mtu_inner(&self, mtu: Option<u32>) -> std::result::Result<(), AdapterError> {
        // The watcher stops the MTU monitors first, so they cannot overwrite the
        // value set below, or restarts them when the forced MTU is cleared
        let previous = self.set_forced_mtu(mtu)?;
        let Some(mtu) = mtu else {
            return Ok(());
        };

        // An address family whose interface is not up yet gets the MTU from the
        // interface watcher once it appears, so fail only when both fail
        let mut failed = false;
        for family in [AF_INET as ADDRESS_FAMILY, AF_INET6 as ADDRESS_FAMILY] {
            match set_interface_mtu(self.luid, family, mtu) {
                Ok(()) => telio_log_info!("Set adapter MTU {} for family {}", mtu, family),
                Err(err) => {
                    telio_log_warn!(
                        "Failed to set adapter MTU {} for family {}: {}",
                        mtu,
                        family,
                        err
                    );
                    if failed {
                        // Neither interface changed, so put the watcher back the way it
                        // was: the previous forced value, or the default route monitors
                        if let Err(restore_err) = self.set_forced_mtu(previous) {
                            telio_log_warn!(
                                "Failed to restore forced MTU {previous:?}: {restore_err}"
                            );
                        }
                        return Err(AdapterError::from(Error::Fail(format!(
                            "Failed to set adapter MTU {mtu}, last error: {err}",
                        ))));
                    }
                    failed = true;
                }
            }
        }

        Ok(())
    }

    /// Forward the forced MTU to the interface watcher, returning the previous value
    fn set_forced_mtu(&self, mtu: Option<u32>) -> std::result::Result<Option<u32>, AdapterError> {
        match self.watcher.clone().lock() {
            Ok(mut interface_watcher) => Ok(interface_watcher.set_forced_mtu(mtu)),
            Err(_) => Err(AdapterError::from(Error::Fail(
                "error obtaining lock".into(),
            ))),
        }
    }
}

#[async_trait::async_trait]
impl Adapter for WindowsNativeWg {
    async fn send_uapi_cmd(&self, cmd: &Cmd) -> std::result::Result<Response, AdapterError> {
        match cmd {
            Get => Ok(self.get_config_uapi()),
            Set(set_cfg) => {
                // If we have any peers added OR have meshnet enabled -> bring the adapter up
                self.ensure_expected_adapter_state(
                    set_cfg.peers.len(),
                    self.enable_dynamic_wg_nt_control.clone(),
                )
                .await?;

                let (resp, peer_cnt) = match self.adapter.set_config_uapi(set_cfg) {
                    Ok(()) => {
                        // Remember last successfully set configuration
                        if let Ok(mut interface_watcher) =
                            (self as &WindowsNativeWg).watcher.clone().lock()
                        {
                            interface_watcher.set_last_known_configuration(set_cfg);
                        }

                        let resp = self.get_config_uapi();
                        let peer_cnt = resp.interface.as_ref().map(|i| i.peers.len());
                        (Ok(resp), peer_cnt)
                    }
                    Err(_err) => (
                        Ok(Response {
                            errno: 1,
                            interface: None,
                        }),
                        None,
                    ),
                };

                // If all of the peers has been removed and meshnet is disabled -> bring the adapter down
                self.ensure_expected_adapter_state(
                    peer_cnt.unwrap_or(0),
                    self.enable_dynamic_wg_nt_control.clone(),
                )
                .await?;

                resp
            }
        }
    }

    fn get_adapter_luid(&self) -> u64 {
        self.luid
    }

    /// Resets the connections of the exit node `exit_pubkey` left (TCP resets, and ICMP port
    /// unreachables for UDP, to this device's stack): the adapter's firewall does it, as
    /// libfirewall does for NepTUN
    #[cfg(feature = "rustguard_firewall")]
    async fn inject_reset_packets(&self, exit_pubkey: &telio_crypto::PublicKey) {
        if !self.firewall_reset_conns || self.firewall_offload_host.is_none() {
            return;
        }
        telio_log_debug!("Resetting existing connections in the adapter's firewall");
        if let Err(e) = self.adapter.firewall_reset_peer(&exit_pubkey.0) {
            telio_log_warn!("Failed to reset the connections in the adapter's firewall: {e}");
        }
    }

    async fn stop(&self) {
        telio_log_info!("wg-nt: stopping adapter");
        #[cfg(feature = "rustguard_firewall")]
        self.detach_firewall_offload();
        // Clear last known configuration and stop watcher
        if let Ok(mut interface_watcher) = self.watcher.clone().lock() {
            interface_watcher.clear_last_known_configuration();
            interface_watcher.stop();
        }
        if let Err(e) = self.adapter.down() {
            telio_log_warn!("Failure to turn off adapter {e}");
        }
        self.cleanup();
    }

    async fn set_tun(&self, _tun: super::Tun) -> std::result::Result<(), AdapterError> {
        Err(AdapterErrorVariant::UnsupportedAdapter.into())
    }

    async fn set_adapter_mtu(&self, mtu: Option<u32>) -> std::result::Result<(), AdapterError> {
        self.set_adapter_mtu_inner(mtu)
    }

    fn clone_box(&self) -> Option<Box<dyn Adapter>> {
        None
    }

    async fn ensure_expected_adapter_state(
        &self,
        peers_cnt: usize,
        is_meshnet_on: IsMeshnetEnabledCb,
    ) -> std::result::Result<(), AdapterError> {
        let meshnet_on = is_meshnet_on
            .as_ref()
            .is_some_and(|is_meshnet_on_cb| is_meshnet_on_cb());
        let has_peers = peers_cnt > 0;

        // We have dynamic control on, so let's take some control decision
        if is_meshnet_on.is_some() {
            if !meshnet_on && !has_peers {
                self.ensure_adapter_state(AdapterState::Down).await?;

                let reset_port = xplatform::set::Device {
                    listen_port: Some(0),
                    ..Default::default()
                };
                if let Err(err) = self.adapter.set_config_uapi(&reset_port) {
                    telio_log_warn!("Failed to reset listen port after adapter down: {err}");
                }
            } else {
                self.ensure_adapter_state(AdapterState::Up).await?;
            }
        }

        Ok(())
    }
}

impl Drop for WindowsNativeWg {
    fn drop(&mut self) {
        #[cfg(feature = "rustguard_firewall")]
        self.detach_firewall_offload();
        self.cleanup();
        telio_log_info!("wg-nt: deleting adapter: done");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    fn recording_wait(
        waits: &RefCell<Vec<Duration>>,
    ) -> impl FnMut(Duration) -> std::future::Ready<()> + '_ {
        move |backoff| {
            waits.borrow_mut().push(backoff);
            std::future::ready(())
        }
    }

    // Regression for the LLT-5443 loop: a failing state read must still wait
    // before retrying, and the backoff must double up to the cap
    #[tokio::test]
    async fn failing_attempts_wait_with_capped_exponential_backoff() {
        let waits = RefCell::new(Vec::new());

        let succeeded =
            retry_with_backoff(|| ControlFlow::Continue(()), recording_wait(&waits)).await;

        assert!(!succeeded);
        let expected: Vec<Duration> = [200, 400, 800, 1600, 2000, 2000, 2000, 2000, 2000]
            .iter()
            .map(|ms| Duration::from_millis(*ms))
            .collect();
        assert_eq!(*waits.borrow(), expected);
    }

    #[tokio::test]
    async fn immediate_success_does_not_wait() {
        let waits = RefCell::new(Vec::new());

        let succeeded = retry_with_backoff(|| ControlFlow::Break(()), recording_wait(&waits)).await;

        assert!(succeeded);
        assert!(waits.borrow().is_empty());
    }

    #[tokio::test]
    async fn stops_retrying_once_attempt_succeeds() {
        let waits = RefCell::new(Vec::new());
        let attempts = RefCell::new(0);

        let succeeded = retry_with_backoff(
            || {
                *attempts.borrow_mut() += 1;
                if *attempts.borrow() < 3 {
                    ControlFlow::Continue(())
                } else {
                    ControlFlow::Break(())
                }
            },
            recording_wait(&waits),
        )
        .await;

        assert!(succeeded);
        assert_eq!(*attempts.borrow(), 3);
        assert_eq!(
            *waits.borrow(),
            vec![Duration::from_millis(200), Duration::from_millis(400)]
        );
    }

    /// Slot 0 must keep producing the GUID that shipped before the pool was introduced,
    /// otherwise every existing installation loses its adapter identity on upgrade.
    /// The expected value is the one observed in `SWD\WireGuard\{...}` on a live machine;
    /// rustguard-nt keeps it, under its own enumerator `SWD\RustGuard`.
    #[test]
    fn primary_slot_guid_is_unchanged() {
        assert_eq!(
            WindowsNativeWg::guid_to_windows_string(
                WindowsNativeWg::get_adapter_guid_from_name_hash("NordLynx", 0)
            ),
            "{FC01FCD5-2B9D-2FD8-78D8-CB78B313E2B2}"
        );
        assert_eq!(
            WindowsNativeWg::own_instance_id("NordLynx", PRIMARY_GUID_SLOT),
            r"SWD\RustGuard\{FC01FCD5-2B9D-2FD8-78D8-CB78B313E2B2}"
        );
    }

    #[test]
    fn own_adapter_slot_requires_our_guid() {
        let own_id = |slot| WindowsNativeWg::own_instance_id("NordLynx", slot);
        let own_ids = WindowsNativeWg::own_instance_ids("NordLynx");
        let primary = own_id(PRIMARY_GUID_SLOT);
        let retry = own_id(ADAPTER_GUID_POOL_SIZE - 1);

        // Ours: any pool GUID, matched case-insensitively, reported with its slot
        for (id, slot) in [
            (primary.clone(), PRIMARY_GUID_SLOT),
            (retry, ADAPTER_GUID_POOL_SIZE - 1),
            (primary.to_lowercase(), PRIMARY_GUID_SLOT),
        ] {
            assert_eq!(
                WindowsNativeWg::own_adapter_slot(&own_ids, Some(&id)),
                Some(slot),
                "{id} should be ours"
            );
        }

        // Not ours: foreign GUID, GUID outside the pool, unreadable ID or a different adapter name
        let outside_pool = own_id(ADAPTER_GUID_POOL_SIZE);
        let other_name_ids = WindowsNativeWg::own_instance_ids("wg0");
        for (ids, id) in [
            (
                &own_ids,
                Some(r"SWD\WireGuard\{CAC88484-7515-4C03-82E6-71A87ABAC361}"),
            ),
            (&own_ids, Some(outside_pool.as_str())),
            (&own_ids, None),
            (&other_name_ids, Some(primary.as_str())),
        ] {
            assert_eq!(
                WindowsNativeWg::own_adapter_slot(ids, id),
                None,
                "{id:?} should not be ours"
            );
        }
    }

    #[test]
    fn first_guid_slot_follows_removed_slots() {
        let all_slots: Vec<usize> = (0..ADAPTER_GUID_POOL_SIZE).collect();
        let cases: [(&[usize], usize); 8] = [
            (&[], PRIMARY_GUID_SLOT),
            (&[0], 1),
            (&[2, 1], 3),
            (&[7], 0),
            // Wrapping around: skip slots that were removed too
            (&[7, 0], 1),
            (&[6, 7, 0, 1], 2),
            // Not one contiguous run: first free slot after the highest removed one
            (&[0, 4], 5),
            // Everything removed: right after the highest one
            (&all_slots, 0),
        ];
        for (removed_slots, expected) in cases {
            assert_eq!(
                WindowsNativeWg::first_guid_slot(removed_slots),
                expected,
                "removed slots {removed_slots:?}"
            );
        }
    }

    #[test]
    fn retry_slots_are_distinct_and_stable() {
        let guids: Vec<u128> = (0..ADAPTER_GUID_POOL_SIZE)
            .map(|attempt| WindowsNativeWg::get_adapter_guid_from_name_hash("NordLynx", attempt))
            .collect();

        for (i, guid) in guids.iter().enumerate() {
            assert!(
                !guids[..i].contains(guid),
                "slot {} collides with an earlier slot",
                i
            );
            assert_eq!(
                *guid,
                WindowsNativeWg::get_adapter_guid_from_name_hash("NordLynx", i),
                "slot {} is not deterministic",
                i
            );
        }
    }
}
