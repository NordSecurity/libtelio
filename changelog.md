<!-- Note: this file is auto-generated. See CONTRIBUTING.md for details. -->

### v8.1.3
### ****
---
* LLT-7991: Make connect_to_exit_node_postquantum idempotent when called repeatedly with the same parameters and rate-limit re-key events on bursts of network change notifications
* LLT-7995: Do not restart PQ key rotation task on network change, as bursts of network change notifications caused multiple PQ handshakes to be sent to the VPN server in a short time window
* LLT-7996: Request overdue PQ rekey before restarting PQ session, as rekey timer may overshoot after wake up from suspension

<br>

### v8.0.4
### ****
---
* LLT-7991: Make connect_to_exit_node_postquantum idempotent when called repeatedly with the same parameters and rate-limit re-key events on bursts of network change notifications
* LLT-7995: Do not restart PQ key rotation task on network change, as bursts of network change notifications caused multiple PQ handshakes to be sent to the VPN server in a short time window
* LLT-7996: Request overdue PQ rekey before restarting PQ session, as rekey timer may overshoot after wake up from suspension

<br>

### v8.1.2
### ****
---
* Address RUSTSEC-2026-0582 RUSTSEC-2026-0592 RUSTSEC-2026-0620 RUSTSEC-2026-0491 RUSTSEC-2026-0119 vulnerabilities

<br>

### v8.0.3
### ****
---
* Address RUSTSEC-2026-0414 RUSTSEC-2026-0433 RUSTSEC-2026-0486 RUSTSEC-2026-0592 RUSTSEC-2026-0620 RUSTSEC-2026-0491 RUSTSEC-2026-0119 vulnerabilities

<br>

### v8.1.1
### ****
---
* LLT-7892: Fix version tag padded with NULs after version insertion, which broke meshnet connections

<br>

### v8.0.2
### ****
---
* Address RUSTSEC-2026-0381 RUSTSEC-2026-0383 RUSTSEC-2026-0382 vulnerabilities

<br>

### v8.1.0
### ****
---
* Dynamic WG-NT does not teardown adapter, when setting meshnet off and still connected to VPN
* LLT-4837: Fix a data race between the route change and interface change callbacks in the WG-NT MTU monitor, which could concurrently mutate the cached MTU state.
* LLT-6287: Fix WG-NT re-binding the previously used listen port after a dynamic down transition, which could clash with a port taken by another process in the meantime.
* LLT-6304: Check, whether the meshnet is enabled, before making control decision in wg-nt dynamic mode.
* LLT-6756: Updated `nordvpnlite` to store authentication token in a separate file.
* LLT-6756: Added `login` and `logout` cli commands to store and clear the credentials.
* LLT-7057: nordvpnlite: OpenWRT UI improvements: Added service control
* LLT-7068: Added the `mtu` start option and `set_adapter_mtu`, for setting the adapter interface MTU. Supported on Windows only.
* LLT-7521: Fix NepTUN roaming on Apple platforms
* LLT-7539: LLT-7539: Censor logged domains
* LLT-7558: Flush DNS resolver cache when whitelist is modified.
* LLT-7562: Fix nonet after Apple device wake-up
* LLT-7581: Add client side keepalives to the ENS connections
* LLT-7636: Use ubuntu 22.04 image to build for linux (glibc 2.35)
* LLT-7636: Bump rust toolchain version to 1.98.1
* LLT-7684: Add support for new UnsupportedCipher ENS error kind
* LLT-7746: NepTUN retries to bind to listening socket, in case it gets "AddressInUse" error
* Make session keeper and PQ restarts suspend-aware, and restart more things on network change
* Reduce the size of release library
* wireguard-nt adapter creation has retries, with exp. backoff and GUID mixing
* Fix Windows wg-nt adapter start failing with ERROR_NO_SUCH_DEVICE: retry adapter state changes with backoff instead of giving up within milliseconds
* Fix Windows WG-NT adapter randomly coming up unable to receive tunnel traffic when its route setup raced concurrent route-table changes.

<br>

### v8.0.1
### ****
---
* wireguard-nt adapter creation has retries, with exp. backoff and GUID mixing

<br>

### v8.0.0
### ****
---
* Dynamic WG-NT does not teardown adapter, when setting meshnet off and still connected to VPN
* LLT-4837: Fix a data race between the route change and interface change callbacks in the WG-NT MTU monitor, which could concurrently mutate the cached MTU state.
* LLT-6287: Fix WG-NT re-binding the previously used listen port after a dynamic down transition, which could clash with a port taken by another process in the meantime.
* LLT-6304: Check, whether the meshnet is enabled, before making control decision in wg-nt dynamic mode.
* LLT-6756: Updated `nordvpnlite` to store authentication token in a separate file.
* LLT-6756: Added `login` and `logout` cli commands to store and clear the credentials.
* LLT-7521: Fix NepTUN roaming on Apple platforms
* LLT-7539: LLT-7539: Censor logged domains
* LLT-7558: Flush DNS resolver cache when whitelist is modified.
* LLT-7562: Fix nonet after Apple device wake-up
* LLT-7581: Add client side keepalives to the ENS connections
* Make session keeper and PQ restarts suspend-aware, and restart more things on network change
* Reduce the size of release library
* Fix Windows wg-nt adapter start failing with ERROR_NO_SUCH_DEVICE: retry adapter state changes with backoff instead of giving up within milliseconds
* Fix Windows WG-NT adapter randomly coming up unable to receive tunnel traffic when its route setup raced concurrent route-table changes.

<br>

### v8.0.0-rc3
### ****
---
* Dynamic WG-NT does not teardown adapter, when setting meshnet off and still connected to VPN
* LLT-4837: Fix a data race between the route change and interface change callbacks in the WG-NT MTU monitor, which could concurrently mutate the cached MTU state.
* LLT-6287: Fix WG-NT re-binding the previously used listen port after a dynamic down transition, which could clash with a port taken by another process in the meantime.
* LLT-6304: Check, whether the meshnet is enabled, before making control decision in wg-nt dynamic mode.
* LLT-6756: Updated `nordvpnlite` to store authentication token in a separate file.
* LLT-6756: Added `login` and `logout` cli commands to store and clear the credentials.
* LLT-7521: Fix NepTUN roaming on Apple platforms
* LLT-7539: LLT-7539: Censor logged domains
* LLT-7558: Flush DNS resolver cache when whitelist is modified.
* LLT-7562: Fix nonet after Apple device wake-up
* LLT-7581: Add client side keepalives to the ENS connections
* Make session keeper and PQ restarts suspend-aware, and restart more things on network change
* Reduce the size of release library
* Fix Windows wg-nt adapter start failing with ERROR_NO_SUCH_DEVICE: retry adapter state changes with backoff instead of giving up within milliseconds
* Fix Windows WG-NT adapter randomly coming up unable to receive tunnel traffic when its route setup raced concurrent route-table changes.

<br>

### v6.2.4
### ****
---
* LLT-7581: Add client side keepalives to the ENS connections

<br>

### v7.0.8
### ****
---
* LLT-7581: Add client side keepalives to the ENS connections

<br>

### v7.0.7
### ****
---
* Dynamic WG-NT does not teardown adapter, when setting meshnet off and still connected to VPN

<br>

### v8.0.0-rc2
### ****
---
* LLT-6821: nordvpnlite: Zeroize authentication token after its last use
* LLT-7041: Update moose tracker to v24.0.1
* LLT-7053: Add `use_raw_forwarder` feature flag to `FeatureDns` to opt-in to the new raw DNS forwarder (default: off, uses hickory-server)
* LLT-7073: Bump NepTUN to v2.3.1 to fix speed degradation on Apple platforms
* LLT-7230: TP-Lite DNS whitelisting
* LLT-7361: Add option to force plaintext DNS for TP-Lite DNS servers when stats collection is enabled
* LLT-7441: Fix crashes on dns packet parsing
* LLT-7389: Close established incomming connections after meshnet remote access permission is stripped
* LLT-6822: Add support for post-quantum to nordvpnlite
* LLT-6852: Nordvpnlite: Advertise vpn mtu via dhcp option 26
* LLT-7321: Reject outbound packets whose source IP does not match the tunnel interface's configured source IP(s)
            Add new `set_tunnel_src_ip(src_ips)` API: apps pass the tunnel interface source IP(s) so the firewall can enforce 
            the source-IP check. Pass an empty list to disable the check.
            Apps should set it once and re-call only if the IP changes.
* LLT-7381: Replace unmaintained pqcrypto-kyber/-traits/-internals with safe_pqc_kyber (wire-compatible Round-3 Kyber768).
* LLT-7470: Increase nordvpnlite client command timeout to 60 seconds

<br>

### v8.0.0-rc1
### ****
---
* LLT-6821: nordvpnlite: Zeroize authentication token after its last use
* LLT-7041: Update moose tracker to v24.0.1
* LLT-7053: Add `use_raw_forwarder` feature flag to `FeatureDns` to opt-in to the new raw DNS forwarder (default: off, uses hickory-server)
* LLT-7073: Bump NepTUN to v2.3.1 to fix speed degradation on Apple platforms
* LLT-7230: TP-Lite DNS whitelisting
* LLT-7321: Block outgoing packets with wrong source IP
* LLT-7361: Add option to force plaintext DNS for TP-Lite DNS servers when stats collection is enabled

<br>

### v8.0.0-rc0
### ****
---
* LLT-6821: nordvpnlite: Zeroize authentication token after its last use
* LLT-7041: Update moose tracker to v24.0.1
* LLT-7053: Add `use_raw_forwarder` feature flag to `FeatureDns` to opt-in to the new raw DNS forwarder (default: off, uses hickory-server)
* LLT-7073: Bump NepTUN to v2.3.1 to fix speed degradation on Apple platforms
* LLT-7230: TP-Lite DNS whitelisting
* LLT-7321: Block outgoing packets with wrong source IP
* LLT-7361: Add option to force plaintext DNS for TP-Lite DNS servers when stats collection is enabled

<br>

### v7.0.6
### ****
---
* LLT-7321: Reject outbound packets whose source IP does not match the tunnel interface's configured source IP(s)
* LLT-7321: Add new `set_tunnel_src_ip(src_ips)` API: apps pass the tunnel interface source IP(s) so the firewall can enforce the source-IP check. Pass an empty list to disable the check. Apps should call it once and re-call only if the IP changes.
* LLT-6304: Check whether the meshnet is enabled before making control decision in wg-nt dynamic mode.
* Make session keeper and PQ restarts suspend-aware, and restart more things on network change

<br>

### v7.0.5
### ****
---
* Fix issue where force_plaintext_dns for TP-Lite stats collection would be disabled 5 seconds after enabling it

<br>

### v7.0.4
### ****
---
* LLT-7389: Close established incoming connections after meshnet remote access permission is stripped

<br>

### v7.0.3
### ****
---
* LLT-7361: Add option to force plaintext DNS for TP-Lite DNS servers when stats collection is enabled
* ENS starts only, when routing through VPN sever (and not through meshnet peer).

<br>

### v7.0.2
### ****
---
* LLT-7073: Bump NepTUN to v2.3.1 to fix speed degradation on Apple platforms

<br>

### v7.0.1
### ****
---
* Fix incorrect version in binary

<br>

### v7.0.0
### ****
---
* LLT-6728: Detect additional types of changes to the network interfaces on Windows, macOS and Linux
* LLT-7169: Fix: Incorrect certificate validation in ENS service
* LLT-6308: Add libfirewall API to telio-firewall and use it
* LLT-6230: Fix possible DoS triggered by failed SSDP Search request
* LLT-6880: Introduce endpoint provider preference order. Prefer Local endpoints more than others.
* LLT-5073: BREAKING CHANGE: Remove enhanced detection mode from link detection
* LLT-5073:
* LLT-5073: Since every WG implementation libtelio uses, issues a handshake after
* LLT-5073: a missed keepalive, "enhanced detection" becomes trivial.
* LLT-5073:
* LLT-5073: However WireGuardNT tx counters are not increased when the internet connected
* LLT-5073: interface is disabled, which leads to incorrect link state
* LLT-5073: detection.
* LLT-5073:
* LLT-5073: This PR removes enhanced detection mode from link detection while keeping
* LLT-5073: a Windows mod that on network change monitoring trigger, it will
* LLT-5073: issue a ICMP to every peer in order to improve reliability of link detection
* LLT-5073: on WireguardNT adapters. When that happens it'll also trigger the
* LLT-5073: link detection countdown by artificially setting first_tx_after_rx variable.
* LLT-6769: Add ability to collect TP-Lite stats
* Updated Rust workspace dependencies via `cargo update`, bringing in the latest transitive updates and manual major bumps (including `rand` 0.10.0, `if-addrs` 0.15.0, `windows` 0.62.2, `strum` 0.28.0, `libloading` 0.9.0, `nix` 0.31.1, `proptest-derive` 0.8.0, `rustls-platform-verifier` 0.6.2, and `winreg` 0.55.0). `uniffi` was not updated.
* LLT-6655: Suppress logging DNS details
* LLT-6972: Fix `tcli` tool auth to follow basic authorization standard
* NAPPCORE-2747: Broadcast only primary interface events.
* LLT-6968: BREAKING CHANGE: Remove unused and untested FeatureBatching.
* LLT-6523: Preventing unauthorized PQ upgrades by binding to static keypair to the handshake
* LLT-7075: Use `@rpath/firewallFFI.framework/firewallFFI` default path for firewall module on apple platforms
* LLT-6720: OpenWrt UI MVP
* LLT-6450: Implement pytest-split to balance nat-lab test load
* LLT-6859: Increase max UAPI fail count to reduce the chance of critical errors triggered by transient wireguard-nt errors
* LLT-6935: Fix StatefulFirewall::set_ip_addresses method, so the internal IP address vector (and thus firewall chain) won't grow indefinitely
* LLT-7035: Make libfirewall loading failure fatal and FeatureFirewall optional
* LLT-7105: Fixed telio crash, when unloading libfirewall
* LLT-6827: Expose new API for custom WG adapter implementation
* LLT-6774: Update TP-Lite metrics to remove some unnecessary data

<br>

### v6.2.3
### **Pink Soup**
---
* meshnet_peer_ens_fix: ENS starts only, when routing through VPN sever (and not through meshnet peer).

<br>

### v6.2.2
### ****
---
* LLT-7169: Fix incorrect certificate validation in ENS service

<br>

### v6.2.1
### ****
---
* LLT-6935: Fix StatefulFirewall::set_ip_addresses method, so the internal IP address vector (and thus firewall chain) won't grow indefinitely

<br>

### v6.2.0
### **Pink Soup**
---
* LLT-6308: Add C-compatible layer to telio-firewall
* LLT-6524: Rename teliod to NordVPN Lite
* LLT-6058: Fix state reporting for Android TV
* LLT-6571: Fix bug where setting feature config boringtun_reset_conns did nothing
* LLT-6489: Implement backoff strategy for ENS
* LLT-6598: Bump uniffi-generators to v0.28.3-4 to fix windows issue where GC might relocate callbacks, causing segfaults
* LLT-6689: Verification of certificate use by TLS/gRPC/ENS server
* LLT-6361: Compute and print the SHA-256 fingerprint of the TLS certificate used in gRPC
* LLT-6469: Implement post-quantum TLS for ENS
* LLT-6528: Add control-flow-guard to windows build
* LLT-6080: Ability to pass an interface list in windows, for them to be excluded, when binding to "default interface"
* Fix: UPNP provider renew interval

<br>

### v6.2.0-rc1
### **Pink Soup**
---
* LLT-6080: Ability to pass an interface list in windows, for them to be excluded, when binding to "default interface"
* Fix: UPNP provider renew interval

<br>

### v6.2.0-rc0
### **Pink Soup**
---
* LLT-6308: Add C-compatible layer to telio-firewall
* LLT-6524: Rename teliod to NordVPN Lite
* LLT-6058: Fix state reporting for Android TV
* LLT-6571: Fix bug where setting feature config boringtun_reset_conns did nothing
* LLT-6489: Implement backoff strategy for ENS
* LLT-6598: Bump uniffi-generators to v0.28.3-4 to fix windows issue where GC might relocate callbacks, causing segfaults
* LLT-6689: Verification of certificate use by TLS/gRPC/ENS server
* LLT-6361: Compute and print the SHA-256 fingerprint of the TLS certificate used in gRPC
* LLT-6469: Implement post-quantum TLS for ENS
* LLT-6528: Add control-flow-guard to windows build
* Bump rust to 1.88.0 and tonic to 0.14

<br>

### v6.1.2
### ****
---
* LLT-6517: Prevent deadlocks in firewall
* LLT-6058: Fix state reporting for Android TV

<br>

### v6.1.1
### ****
---
* LLT-6528: Add control flow guard for Windows
* LLT-6598: Bump uniffi generators to fix segfault for Windows

<br>

### v6.1.0
### ****
---
* LLT-6467: Implement (unauthenticated and unencrypted) grpc client for the ENS service
* LLT-6468: Added authentication via Login endpoint to the ENS client
* LLT-6429: Remove telio nat-detect crate as it isnt used
* LLT-6284: Reject IPv6 connections from firewall's blacklist
* android_memory_page_size: Set Android memory page size to 16KiB
* update_neptun_tag: Update Neptun to v2.2.3

<br>

### v6.0.4
### **Pink Soup**
---
* LLT-6528: Add control flow guard for Windows
* LLT-6598: Bump uniffi generators to fix segfault for Windows
* Bump rust to 1.89

<br>

### v6.0.3
### **Pink Soup**
---
* LLT-6528: Add control flow guard for Windows
* LLT-6598: Bump uniffi generators to fix segfault for Windows

<br>

### v6.0.2
### **Pink Soup**
---
* Fix `Access violation at 0x...` crash on Windows

<br>

### v6.0.1
### **Pink Soup**
---
* LLT-6456: Handle panics in NepTUN to prevent runtime crashes
* LLT-6382: Make new internal NepTUN channel sizes configurable

<br>

### v6.0.0
### **Pink Soup**
---
* LLT-6394: Emit debug log when deserializing meshnet or feature config fails
* LLT-6007: When the fetch keys fails with inner icmp, print it to logs
* update_neptun_tag: Update Neptun to v2.1.0
* LLT-6244: Implemented RFC LLT-0101: DoS prevention for the PQ rekey
* LLT-6284-ipv6-firewall-blacklist: LLT-6284 Reject IPv6 connections from firewall's blacklist

<br>

### v6.0.0-rc0
### **Pink Soup**
---
* LLT-6095: skt_buffer_size parameter added in FeaturesWirguard to configure NepTUN socket buffer size
* LLT-6249: Bump UniFFI generator to v0.28.3
* LLT-6057: Change the way time is measured to include the time spent sleeping
* LLT-6122: Add blacklist feature to libtelio firewall and reject blacklisted connections
* Never report a link state UP before the first packet is received
* LLT-6115: Update moose from v16.0.1 to v16.0.2
* LLT-6168-serialize-features: Added a new function do serialize Feature to a json string
* LLT-5790: Decrease wireguard-nt log spaming
* LLT-6195-optional-thread-id-in-logs: Thread IDs are (by default) disabled in the logs
* LLT-3424: Expose api to change TUN interface at runtime
* LLT-6365: Update moose from v16.0.2 to v17.0.0
* LLT-6229: Zeroize memory used to store sensitive data
* NMACOS-8047: Improve socket rebinding on Apple platforms to fix no-net in some cases

<br>

### v5.4.3
### ****
---
* LLT-6456_handle_panics: Bump neptun version to v1.0.8

<br>

### v5.4.2
### **Tomato**
---
* LLT-6394: Emit debug log when deserializing meshnet or feature config fails

<br>

### v5.4.1
### **Tomato**
---
* LLT-6095: skt_buffer_size parameter added in FeaturesWirguard to configure NepTUN socket buffer size
* is_link_up_is_always_false_before_first_received_packet: Never report a link state UP before the first packet is received
* LLT-6115: Update moose from v16.0.1 to v16.0.2
* LLT-5790: Decrease wireguard-nt log spaming
* NMACOS-8047: Improve socket rebinding on Apple platforms to fix no-net in some cases
* NMACOS-8047: Add workarounds for no-nets when AKS is enabled on macOS

<br>

### v5.3.1
### **Tomato**
---
* is_link_up_is_always_false_before_first_received_packet: Never report a link state UP before the first packet is received
* LLT-6115: Update moose from v16.0.1 to v16.0.2
* NMACOS-8047: Improve socket rebinding on Apple platforms to fix no-net in some cases
* NMACOS-8047: AKS workaround

<br>

### v5.3.0-rc2
### **Tomato**
---
* LLT-6041: Use SystemTime in PQ restart logic to avoid problems when OS is asleep
* LLT-6086: Add feature flag for dynamic WireGuard-NT control
* LLT-5972: Configure_windows_adapter_according_to_needs: Bring WG-NT interface up and down according to peer list as per RFC LLT-0089

<br>

### v5.3.0-rc1
### **Tomato**
---
* LLT-5457: Clear memory for sensitive key material on destructor
* LLT-5609: Prevents possible IP spoofing in the rust-igd (upnp) crate.
* LLT-4749: Modify incoming firewall handler
* LLT-5605: Fix libtelio panic when epty Direct config is passed, now a proper error is returned instead
* LLT-5814: Emit 'CONNECTING' node event when starting the PQ handshake
* LLT-5639: Add DERP userspace keepalives
* LLT-5913: Update XCFramework structure
* LLT-5884: Restart postquantum if the last handshake has passed the wireguard reject timeout
* LLT-5815: PQ: validate handshake response packet origin
* LLT-5789: Impose a timeout on all PQ socket recv() calls
* LLT-5968: Remove fortification suppression
* LLT-5886: Use the SocketPool component in order to bind the Pinger raw socket to the tunnel interface on macOS.
            For iOS and tvOS use DGRAM socket instead, and re-bind to the tunnel interface before every write.
* LLT-5801: Make sure apple socket protector respects nw_path_monitor interface preference order
* LLT-5892: Add faster WireGuard polling after update
* LLT-5780: Use neptun instead of boringtun. Rename boringtun_reset_conns feature flag to neptun_reset_conns.
            boringtun_reset_conns stays as an alias for backwards compatibility and will be removed in the next major release.

<br>

### v5.2.2
### **Pork Kibin**
---
* LLT-6115: Update moose from v16.0.1 to v16.0.2

<br>

### v5.2.1
### **Pork Kibin**
---
* LLT-6071: Suppress DuplicateCounter error logs until a proper fix has been implemented
* LLT-6041: Use SystemTime in PQ restart logic to avoid problems when OS is asleep
* Remove codesign for macos

<br>

### v5.2.0
### **Pork Kibin**
---
* LLT-6016: Update moose tracker v15.0.1 -> v16.0.1

<br>

### v5.1.11
### **Pork Kibin**
---
* LLT-6041: Use SystemTime in PQ restart logic to avoid problems when OS is asleep
* Remove codesign for macos

<br>

### v5.1.10
### **Pork Kibin**
---
* LLT-6071: Suppress DuplicateCounter error logs until a proper fix has been implemented

<br>

### v5.1.9
### **Pork Kibin**
---
* LLT-5836: Initiate NepTUN handshakes after nonet
* LLT-5987: Parse PQ server errors
* LLT-5989: Fix PQ restart for Non-NepTUN adapters
* LLT-5935: Only restart PQ if there was a previous handshake
* LLT-5996: Restart PQ handshake timestamp on successful rekey

<br>

### v5.1.8
### ****
---
* LLT-5886_protected_pinger: Use the SocketPool component in order to bind the Pinger raw socket to the tunnel interface on macOS.
* LLT-5886_protected_pinger: LinkDetection component was also updated to use the new Pinger.

<br>

### v5.1.7
### **Pork Kibin**
---
* LLT-5913: Update XCFramework structure

<br>

### v5.1.6
### **Pork Kibin**
---
* LLT-5884: Restart postquantum if the last handshake has passed the wireguard reject timeout

<br>

### v5.1.5
### **Pork Kibin**
---
* LLT-5814: Emit 'CONNECTING' node event when starting the PQ handshake
* LLT-5815: PQ: validate handshake response packet origin

<br>

### v5.1.4
### **Pork Kibin**
---
* LLT-5457: clear memory for sensitive key material on destructor
* VCP-2431: Make sure that the crypto material from Secret and Preshared keys is not printed in logs

<br>

### v5.1.2
### **Pork Kibin**
---
* LLT-5801: Make sure apple socket protector respects nw_path_monitor interface preference order
* Sec: Update rustls to 0.23.18 which fixes RUSTSEC-2024-0399

<br>

### v5.1.1
### **Pork Kibin**
---
* LLT-5789: Impose a timeout on all PQ socket recv() calls

<br>

### v5.1.0
### **Pork Kibin**
---
* LLT-5710: Fix magic DNS not working under the Post-Quantum VPN
* LLT-5770: Fix rustls crash on derp TLS connection
* LLT-5653: Fix reset connections feature panic on MacOS
* async-logs: Logging callback is now called only from a dedicated thread
* LLT-5660: Fix possible PQ fetch_keys()/rekey() method hanging
* LLT-5593: Domain names in the logs are now hashed in the same way as IPs
* LLT-5574: Fix rustls-platform-verifer init procedure for Android
* LLT-5675: Fix link detection fluctuation
* LLT-5552: Add Teliod daemon skeleton
* LLT-5108: Add allow_multicast flags from meshnet config to Starcast implementation.
* LLT-5663: Fix time to connect delay for wg peers
* LLT-5721: Do not bundle rustls-platform-verifer classes, use AAR packet instead
* LLT-5554: Add Mqtt / Notification Center support in teliod
* LLT-5553: Meshnet API support for teliod
* LLT-4963: Make STUN and UPnP providers optimization enabled by default
* LLT-5402: Use batcher for stun, vpn and proxied peers persistent keepalives
* LLT-5681: Enable stack canary on non-Windows platforms
* LLT-5183: Network monitoring mondule
* LLT-5638: Move ep control at the begining of consolidation

<br>

### v5.0.3
### **Chicken Salad**
---
* LLT-5675: Fix link detection fluctuation
* LLT-5663: Fix time to connect delay for wg peers

<br>

### v5.0.2
### **Chicken Salad**
---
* LLT-5654: Fix rpath in apple dynamic libraries

<br>

### v5.0.1
### **Chicken Salad**
---
* LLT-5593: Domain names in the logs are now hashed in the same way as IPs

<br>

### v5.0.0
### **Chicken Salad**
---
* LLT-5351: Fix Boringtun issues resulting in ~50 times slower network speeds.
* LLT-5515-fix-meshnet-connection-monitoring: Fix incorrect entries in nat_traversal_conn_info
* LLT-5349: 
* LLT-5310: Add feature config option for nurse state duration cap
* LLT-5452: Removed fingerprint from nurse feature config and made nurse enabled by default
* LLT-5430: Additional information fields are now shown in logs
* LLT-5324: Use single performance core on boringtun on Apple's devices
* LLT-5124: Remove unneeded rupnp crate
* LLT-5498: Pinger should not ping the address class, if the ip stack does not match
* LLT-5072: Implement binary full stripping
* LLT-5447: 
* LLT-5384: Handle non-UDP packets more gracefully in telio-dns (UDP is still the only protocol we actually support for DNS)
* LLT-5197: 
* lock_android_cores: Lock boringtun to 4 threads on Android
* LLT-5222: Add downgrade logic using link detection
* LLT-5319: Bump crypto_box and thus curve25519-dalek to get rid of RUSTSEC-2024-0344
* LLT-5473: Collect derp logs in Nat-lab
* LLT-5507: Make it possible to control using the `hide_ips` if the IP addresses are hidden in logs
* LLT-4928: Hide IP addresses in release version logs by replacing them with some hashes
* LLT-5450: Improved boringtun speeds ~20% compared in v4.x telio
* LLT-4935: Do not rotate wg-stun peers, when stun ep is paused
* LLT-5494: Added a builder for feature config
* LLT-5309: Add starcast to Libtelio for multicast support
* LLT-5493: Assume libmoose initialized after moose::init has successfully returned
* LLT-5519: Fixed a low-probability race-condition which may cause unnecessary path transitions

<br>

### v5.0.0-rc
### **Chicken Salad**
---
* LLT-5145: Add init_cert_store method to FFI layer (only relevant for integrating on android)
* LLT-4351: Fix when shutting down meshnet, in the disconnect event, path is sometimes incorrectly reported as direct
* LLT-2515: Implement PMTU discovery for VPN connection paths on Linux/Android
* LLT-5141: Add section about feature config to integration docs
* LLT-5033: LibtelioSwift uses dylibs instead of static libraries
* LLT-5038: Add doc rs as in-repo documentation system skeleton
* LLT-4873: Remove old SWIG FFI bindings
* LLT-5036: Remove unused dependency features
* LLT-5039: Make connection reporting unaffected by system time changes
* LLT-4954: Handle system sleep/wakeup in nat/derp monitoring
* LLT-4856: Enable aggregator timed events
* LLT-5139: Change the interval missed tick behaviour to Delay in RepeatedActions::add_action
* LLT-4996: nurse: Stop adding virtual peers to qos
* LLT-4154: Optimize Upnp/Stun providers
* LLT-4168: Fix telio-dns assert panics in debug mode
* LLT-5034: Upgrade rust toolchain to v1.77.2
* LLT-4924: Enable size reduction compiler flags
* LLT-3474: Add bindings to windows and android artifacts
* LLT-5102: Add integration docs to rustdoc
* LLT-5088: Update moose to v5.0.0-libtelioApp
* LLT-5140: Change FeatureNurse and FeatureQoS to use u64 instead of duration
* LLT-4981: Add upgrade decision message
* LLT-4858: NAT state analytics reporting

<br>

### v5.0.0-rc2
### **Chicken Salad**
---
* LLT-5211: Wait for windows services before starting adapters
* LLT-5278: Make separate feature config for firewall
* LLT-4641: Make SessionKeeper startup failures non-fatal and improve error handling
* LLT-4901: Download bins for release from latest nightly pipeline
* LLT-5103: Add feature flag for multicast
* LLT-5293: Fix connected state event being thrown after peer is actually disconnected
* LLT-5248: Use image built for both amd64 and arm64
* LLT-5294: Add FFI function to get default feature config
* LLT-5291: Make the body of events non-optional
* LLT-5285: Fix AnalyticsEvent::is_from_virtual_peer matching non virtual peers
* LLT-5252: build: Check LLT-Secrets leads on build scripts
* LLT-5292: Change underlying FFI type for keys to be string
* LLT-5024: Add link enhanced detection mod
* LLT-5247: Don't compile tclid by default when building tcli package
* LLT-5077: Add multicast flags `allow_multicast` and `peer_allows_multicast` to meshnet config
* LLT-5279: Rename telio::destroy and telio::destroy_hard for them not collide with go generated methods.
* LLT-5212: Use structured events in FFI event callback
* LLT-5196: Verify that all non management interfaces in nat-lab have no 'Router' property
* LLT-5359: Expand logging to help catch DNS failures on Android

<br>

### v5.0.0-rc1
### **Chicken Salad**
---
* LLT-3475: Migrate natlab to UniFFI-generated python bindings
* LLT-5208: Fix boringtun ignoring preshared key change
* LLT-5215: Change the underlying UniFFI type for PublicKey and SecretKey
* LLT-5082: Update boringtun to version v0.6.0
* LLT-5148: Rebind sockets when network path changes on Apple
* LLT-5188: Fix interface with static IP may be skipped for socket binding
* LLT-5136: Apply PQ protocol changes after the security review
* LLT-5212: Use structured events in FFI event callback

<br>

### v4.3.5
### **Bravas**
---
* LLT-5325: Add openwrt aarch64 and x86_64 linkers
* LLT-5324: Boringtun uses single performance core on Apple

<br>

### v4.3.4
### **Bravas**
---
* LLT-5359: Expand logging to help catch DNS failures on Android

<br>

### v4.3.3
### **Bravas**
---
* LLT-5017: Fix interface with static IP may be skipped for socket binding
* LLT-5148: Rebind sockets when network path changes on Apple
* LLT-5136: Apply PQ protocol changes after the security review

<br>

### v4.3.2
### **Bravas**
---
* LLT-5078: Fix telio-proxy panic

<br>

### v4.3.1
### **Bravas**
---
* LLT-5068: Bump MOOSE to v4.0.1

<br>

### v4.3.0
### **Bravas**
---
New tracker confirmed stable

<br>

### v4.3.0-rc1
### **Bravas**
---
* LLT-5002: Fix preshared key parsing logic
* LLT-5004: Wireguard go oscillation
* LLT-4983: Expose telio_generate_stack_panic method
* LLT-1113: Add no-link detection mechanism
* LLT-5007: Bump moose tracker to v3.0.0-libtelioApp
* LLT-4509: Enable windows arm64 build.
* LLT-5009: Enable QoS feature by default
* LLT-4980: Add exponential backoff for socket updates on error

<br>

### v4.3.0-rc0
### **Bravas**
---
* LLT-4915: Update the moose tracker to v1.0.0-libtelioApp
* LLT-4978: Bump moose tracker to v2.0.0-libtelioApp
* LLT-4970: PQ VPN is enabled by calling `telio_connect_to_exit_node_postquantum()`
* LLT-5002: Fix preshared key parsing logic

<br>

### v4.2.9
### ****
---
* LLT-5095: Send critical event to app when adapter is dead
* LLT-5097: Update wireguard wrapper to use wireguard-go fork and fix uapi get to throw error when device dead
* LLT-5096: Fix uapi get/set to throw error when device dead
* LLT-5017: Fix interface with static IP may be skipped for socket binding
* LLT-5148: Rebind sockets when network path changes on Apple

<br>

### v4.2.8
### **Space-cakes**
---
* LLT-4644: Fix wintun adapter creation

<br>

### v4.2.7
### **Space-cakes**
---
* LLT-5078: Fix telio-proxy panic

<br>

### v4.2.6
### **Space-cakes**
---
* LLT-5002: Fix preshared key parsing logic
* LLT-5004: Wireguard go oscillation
* LLT-1113: Add no-link detection mechanism
* LLT-4983: Expose telio_generate_stack_panic method
* LLT-4509: Enable windows arm64 build.
* LLT-5007: Bump moose tracker to v3.0.0-libtelioApp
* LLT-5009: Enable QoS feature by default
* LLT-4980: Add exponential backoff for socket updates on error

<br>

### v4.2.5
### **Space-cakes**
---
* LLT-4908: Lowered DNS TTL time for nicknames and NXDomain responses
* LLT-4916: Allow any case nicknames
* LLT-4948: Change missed tick behavior from burst to delay
* LLT-4967: Clear leftover STUN peer after meshnet is turned off
* LLT-4913: Skip qos analytics ping for unconnected peers
* LLT-4968: Make the default nurse initial_heartbeat_interval to be 5 minutes
* LLT-4850: Add missing VPN meshnet address to analytics
* LLT-4917: Fix the issue with wireguard-go failing to bind to a port on some devices
* LLT-4870: Bring back PQ
* LLT-4406: Implement error handling for proxy egress
* LLT-4980: Introduce synchronization for the endpoint map in telio-proxy

<br>

### v4.2.4
### **Space-cakes**
---
* LLT-4878: Fix FFI layer which forbids NULL for `telio_connect_to_exit_node()` calls

<br>

### v4.2.3
### **Space-cakes**
---
* LLT-4869: Fix maven upload
* LLT-4870: Revert post quantum

<br>

### v4.2.2
### **Space-cakes**
---
----
* LLT-4662: Update rustix dependency
* LLT-4667: Fix panic in boringtun
* LLT-4663: Update zerocopy dependency
* LLT-4543: Log ffi calls
* LLT-4310: Change stun client/server to the one, which supports IPv6
* LLT-4381: Use OS certificates instead of hardcoded mozilla list
* LLT-4667: Fix libtelio panicking on linux + boringtun
* LLT-4633: Bind to interfaces which has router property only on apple
* LLT-4688: Add detailed logs on boringtun socket failures
* LLT-4598: Introduce IPv6 -> IPv4 fallback in WG-STUN
* LLT-4698: Fix exp. backoff in WG-STUN
* LLT-4490: Ensure that meshnet entities are started only when meshnet is started
* LLT-4335: Make blocking upnp gw search async
* LLT-4620: Implement the post quantum key rotation mechanism
* LLT-4616: Make nurse qos ping asynchronous
* LLT-4652: Bump boringtun version to v1.1.10
* LLT-4557: Document functions from helpers.py
* LLT-4661: Update wireguard-go and related Go dependencies
* LLT-4528: Mute peers in proxy when upgrading to direct connection
* LLT-4729: Fix maven upload
* LLT-4562: Dont notify socket waiter in MacOS during cleanup

<br>

### v4.2.1
### **Space-cakes**
---
----
* LLT-4006: Restrict nat-lab containers capabilities
* LLT-4586: Fix wireguard-go initialization crash
* LLT-4634: Add wildcarded domains to DNS records
* LLT-4225: Migrate Telio to use the tracing crate instead of log crate
* LLT-4594: Fix session keeper's bug, to enable ICMP6 packets
* LLT-4597: Fix QoS' IPv6 pinging
* LLT-4614: Implement the post quantum VPN handshake

<br>

### v4.2.0
### **Space-cakes**
---
* LLT-4008: Add support for AAAA records in telio-dns
* LLT-4012: Fix firewall being stuck on LAST_ACK after FIN
* LLT-4023: Add validation that meshnet and device keys match
* LLT-4056: Add git commit requirements
* LLT-3948: Add IPv6 functionality and fallback to session_keeper module
* LLT-3629: Add IPv6 support to nat-lab
* LLT-3913: Deduplicate IPs of external wireguard peers
* LLT-3869: Turn off relayed traffic to offline peers
* LLT-3775: Add test for lana validators
* LLT-4050: Add support for IPv6 packet handling in telio-dns
* LLT-3875: Don't reconnect to Derp when Multiplexer channel is closed.
* LLT-4128: Add integration tests for IPv6 MagicDNS service
* LLT-3316: Improve usage of peer-reflexive endpoints
* LLT-4246: Add self nordname as well as self IP address to the DNS records
* LLT-4136: Migrate Natlab VMs to use libvirt
* LLT-4159: Clarify purpose of hardcoded secrets in repo
* LLT-3451: Use workspace dependencies
* LLT-3628: Enable IPv6 and add tests for it (unit and nat-lab).
* LLT-4042: IPv6 firewall nat-lab tests.
* LLT-4013: Add conntrack rules for icmp
* LLT-4152: Suspend SessionKeeper and CrossPingCheck for unresponsive peers
* LLT-4286: Add icmp error packet handling to firewall
* LLT-3951: IPv6 analytics.
* LLT-4409: Wait for listen port only if meshnet is enabled
* LLT-4375: Add meshmap config support for custom peer names
* LLT-4376: Add magicdns support for two dns bindings
* LLT-3923: Change DERP and STUN identifiers
* LLT-4202: Do not answer DNS request if forward lookup fails
* LLT-4427: Fix issue with malformed disconnect event
* LLT-4280: Implement TCP and UDP connection reset upon VPN server change for boringtun adapter
* LLT-4124: Add IPv6 feature flag
* LLT-3950: Enable IPv6 for wg-stun.
* LLT-4502: Implement ICMP, UDP and TCP conntrack tracking for each peer separately
* LLT-4508: Fetch windows dependencies from local gitlab registry
* LLT-4552: Add way to flush events when stopping
* LLT-4583: Don't add IPv6 addresses to wireguard when IPv6 feature is disabled
* LLT-4613: Fix boringtun performs spurious rekeying

<br>

### v4.1.6
### **Bruschetta**
---
### Changelog
* LLT-4827: Release builds v4.1.4 and v4.1.5 contain wrong version of wireguard-go. This release fixes that.

<br>

### v4.1.5
### **Bruschetta**
---
### Changelog
* LLT-4633: Bind to interfaces which has router property only on apple

<br>

### v4.1.4
### **Bruschetta**
---
### Changelog
* LLT-4586: Fix wireguard-go initialization crash

<br>

### v4.1.3
### **Bruschetta**
---
### Changelog
* LLT-4515: Add nordvpn app version to moose context

<br>

### v4.1.2
### ****
---
* LLT-4432: Use forked system-configuration crate to prevent iOS linking errors
* LLT-4433: Bump moose version to v0.8.2

<br>

### v4.1.1
### **Bruschetta**
---
### Changelog
* LLT-3777: Apply rebinding logic to all Apple platforms

<br>

### v4.1.0
### **Bruschetta**
---
### Changelog
* LLT-3914: Add apple tvOS support
* LLT-4360: Bump rust version to 1.72

<br>

### v4.0.9
### **Bruschetta**
---
### Changelog
* LLT-4179: Fix an issue where first STUN request would always fail
* LLT-4233: Add moose init callback validation
* LLT-4266: Add exit node clearing when disabling meshnet
* LLT-4306: Prevent infinite loop in STUN handler on socket error

<br>

### v4.0.8
### **Bruschetta**
---
### Changelog
* LLT-3990: BACKPORT Add initial heartbeat interval to feature config
* LLT-4166: BACKPORT Bump tokio-rustls version
* LLT-4204: BACKPORT Add `meshnet_enabled` field

<br>

### v4.0.7
### **Bruschetta**
---
### Changelog
* LLT-4119: Fix multiple bugs in telio-firewall. Mainly whitelist vpn server
* LLT-4002: Review log-levels of spammy log messages
* LLT-3990: Add initial heartbeat interval to feature config

<br>

### v4.0.6
### ****
---


<br>

### v4.0.5
### ****
---
* LLT-3832: Upgrade python cryptography to 41.0.1
* LLT-3855: Add "release.py" helper script, for easier release preparation
* LLT-3813: Update trust-dns to 0.22.1
* LLT-3901: Don't log warn for optional analytics fix.
* LLT-3878: Reduce "cross_ping_check" log output
* LLT-3791: Remove telio-wg as telio-model dependency
* LLT-3010: Fix telio unit-tests
* LLT-3651: Integration test for NAT type
* LLT-3943: Fix secret key clamping issue causing instabilities.
* LLT-3909: Fix stun poll intervals on happy path
* LLT-3849: Fix and adjust test for `telio-task` drop
* LLT-3592: Bind Ipv6 sockets on macOs
* LLT-3626: Implement IPv6 support in telio-firewall

<br>

### v4.0.4
### **Bruschetta**
---
* LLT-3524: Replace [] operator with .get
* LLT-3554: Add version in FileInfo for windows binary.
* LLT-3764: Upgrade moose to 0.6.0
* LLT-3740: Add endpoint gone notification for endpoint providers
* LLT-3754: Fix Android getifaddrs permission error
* LLT-3506: Add ip field to node events
* LLT-3638: Store fingerprints persistently
* LLT-3771: Fix derp server list loop
* LLT-3497: Don't bind ICMP session_keeper socket on Android
* LLT-3772: Fix derp infinite loop

<br>

### v4.0.3
### **Bruschetta**
---
* LLT-3113: Add upnp endpoint provider
* LLT-3634: `stun_plaintext_port` defaults to 0 when not provided in config
* LLT-3603: Add support for `allow_peer_send_files` to meshconfig
* LLT-3668: Stop Nurse before Derp
* LLT-3665: Fix missing forward zone after DNS zones clone
* LLT-3715: Fix incorrect send data length in derpcli manual mode
* LLT-3710: Fix infinite loop in STUN provider in case of nonet

<br>

### v4.0.2
### **Bruschetta**
---
* LLT-3619: Update crypto box
* LLT-3636: Add derp server side keepalives configuration to feature config
* LLT-3654: Fix infinite loop in STUN endpoint provider when meshnet is off
* LLT-3619: Update crypto box
* LLT-3636: Add derp server side keepalives configuration to feature config
* LLT-3649: Remove slog mentions from README.md
* LLT-3654: Fix infinite loop in STUN endpoint provider when meshnet is off

<br>

### v4.0.1
### **Bruschetta**
---
### Changelog
* LLT-3423: Add identifier to `Node` and `ExitNode`, and telio function to supply an identifier when connecting to an exit node
* LLT-3404: Add github PR template
* LLT-3468: Separate Heartbeat collection from QoS so heartbeat collection can be alone enabled.
* LLT-3502: Refactor telio-nurse. Fix meshnet members list, conectivity matrix, external links data.
* LLT-3504: Enable nurse component. Its start has been accidentally removed during merges.
* LLT-3562: Add offline external nodes in analytics events.
* LLT-2948: Improve derpcli for large scale stress-testing
* LLT-3420: Box large futures
* NVA-3705: Configure Android SONAME
* LLT-3496: Fix is_exit flag when disconnecting from exit node
* LLT-3499: Fix missing libtelio tag version
* LLT-897: Enable sending self and member NAT type to moose
* LLT-3596: Do not fail to start whole meshnet if single peer config is invalid within meshmap
* LLT-3520: Add missing verification of sideload feature on macOS
* LLT-3477: Change absolute file path to module path in logger
* LLT-3472: Make feature `direct.providers` accept arbitrary strings with warning instead of error.
* Release build contains debug logs from now
* LLT-3616: Upgrade bindings for moose
* LLT-3647: Remove dependency on the outdated time crate
* LLT-3530: Log features at telio startup

<br>

### v4.0.0
### **Bruschetta**
---
### Changelog
* LLT-2732: Support direct connections for meshnet.
* LLT-3305: Skip firewall for VPN nodes
* LLT-3004: JNI FindClass calls from callbacks
* LLT-2968: Add contributor guidelines
* NVA-3645: Fix Nurse execution.
* LLT-3324: Fix magic dns being stuck for several seconds
* NVA-3634: Fix broken JNI_OnLoad binding
* LLT-3174: Allow apps to control PersistentKeepalive parameter of libtelio
* LLT-3340: Hide reflexive IPs from logs
* LLT-2893: Expose ffi version and tag
* Breaking changes 3.x -> 4.x:
  * Feature paths field is deprecated and has no influence in libtelio.
  * Feature "direct" was added egz:
    1. `{"direct": {}}`: Will enable all direct connection logic.
    2. `{"direct": { "providers": ["local", "stun"], "endpoint_interval_secs": 10 }`: equivalent to 1..
      Providers can be removed to limit nat traversal strategies, `endpoint_interval_secs` - specifies how often telio will try to look for endpoint changes.
  * Supported providers:
    * `local`: Retrieves endpoint by local interfaces
    * `stun`: Uses stun and wg-stun on derp servers to resolve public ip address for node.

  * Node's `endpoints` field was replaced by `endpoint` field reporting singular endpoint wireguard is actually using.
  * Node's `path_type` field now will either be `"relay"` or `"direct"`, vpn nodes `path_type` is always `"direct"`.
  * Communication between versions:
    * 4.x <-> 3.x can communicate only using `relay` path.
    * 3.x <-> 3.x can aditionaly communicate using `udp-hole-puch` path.
    * 4.x <-> 4.x can also communicate using `direct` path

<br>

### v3.4.2
### **Pastel de nata**
---
### Changelog
* Remove log_nat to avoid race in DerpRelay

<br>

### v3.4.1
### **Pastel de nata**
---
### Changelog
* LLT-3075: Fix moosevents bump.

<br>

### v3.4.0
### **Pastel de nata**
---
### Changelog
* LLT-909 Core: exit_dns feature - automatic dns forwarding through exit
* LLT-2892 MacOS: bind dns forward socket only when connected to vpn/exit
* LLT-2922: Log NAT type
* LLT-2890: QoS analytics (RTT, Throughput, Connection duration)
* LLT-2849: Telio as cargo usable lib
* LLT-3045: Add heartbeat interval field to analytics event
* LLT-3008: Stunner.fetch_endpoints should always at least return local endpoints

<br>

### v3.3.0
### **Chicken salad**
---
### Changelog
* LLT-131: Stateful firewall
* NVA-3180: Fix Android Java bindings on Rust versions at and above 1.61.
* LLT-2949: Add plaintext fallback to stunner.

<br>

### v3.2.1
### **Sauerkraut**
---
### Changelog
* LLT-2927: Bump tokio version to ">=1.22".

<br>

### v3.2.0
### **Sauerkraut**
---
### Changelog
* LLT-2908: Bump tokio version to ">=1.21.2".
* WVPN-4272: Windows: Add WireGuard-NT

<br>

### v3.1.8
### **Cheese Sticks**
---
### Changelog
* LLT-962: Add RTT analytics component in telio-nurse.
* LLT-2839: Populate moose device context info with data from nordvpnapp tracker.

<br>

### v3.1.7
### **Cheese Sticks**
---
### Changelog
* LLT-2836: Fix telio panic, while decrypting DERP. Fix `telio-router` connection reset.

<br>

### v3.1.6
### **Cheese Sticks**
---
### Changelog
* LLT-2754: DERPCLI: Add certificaton authority dangerous validation

<br>

### v3.1.5
### **Cheese Sticks**
---
### Changelog
* LLT-2754: DERPCLI: Add certification authority

<br>

### v3.1.4
### **Cheese Sticks**
---
### Changelog
* NVA-2888: Fix Android Java bindings.

<br>

### v3.1.3
### **Cheese Sticks**
---
### Changelog
* NVA-2875: Use libnduler ifaddrs implementation for Android
* LLT-2753: Removing panic from telio-task `Drop` in debug build.
* LLT-2760: Do not disconnect connected/unaffected nodes, when setting meshnet config.
* LLT-2334: Add checksum and port validation in MagicDNS.

<br>

### v3.1.2
### **Cheese Sticks**
---
### Changelog
* LLT-2696: Fixing windows socket binding during construction. Fixing socket's connect with timeout.

<br>

### v3.1.1
### **Cheese Sticks**
---
### Changelog
* NVA-2516: Stop libtelio tasks which are reported as unstopped
* LLT-2362: Relay config set fix
* LLT-1202: CMM responder test
* LLT-1368: Socket pool, protect udp_hole_punch
* NVA-2578: Skip unnecessary reconnect on network change notifications
* LLT-2319: Fix magic dns nxdomain responses
* LLT-2271: implementing ping and metrics mechanism on `udp_hole_punch`
* LLT-2391: `Stunner` call rate reduced to 1 call/min
* LLT-2159: fix `udp_hole_punch` route flicker, by introducing persistent pings on path level
* LLT-2498: introducing connection upgrade timeout on `telio-router`
* LLT-200, WVPN-4418: Improved handling of bindings exports

<br>

### v3.1.0
### **Cheese Sticks**
---
### Changelog
* LLT-862: Nat Traversal.
* LLT-1719: Dynamic configuration.
* LLT-1339: Path change events.
* LLT-1278: UHP Unit tests.

<br>

### v3.0.4
### **Protein Philadelphia**
---
### Changelog
* LLT-1963: Core: Fix nurse stop
* LLT-2252: Fix FFI constructor returning null inappropriately
* LLT-1338: Natlab: Add udp blocking gw

<br>

### v3.0.3
### **Protein Philadelphia**
---
### Changelog
* LLT-1505: CI: Add `glass` utility for managing Docker images
* LLT-1448: CORE: Revert 25s keepalive for android/ios
* LLT-1664: Fix nat-lab `./run_local.py` error
* LLT-1702: Share binary files via /libtelio volume
* LLT-1166: Migrate Natlab python utilities to `ci-helper-scripts` repo
* LLT-1759: Pin natlab wireguard go version
* LLT-1981: Core: Fix "server list exhausted" errors
* LLT-1344: Core: Fix ffi crashing on telio constructor

<br>

### v3.0.2
### **Protein Philadelphia**
---
### Changelog
* LLT-1372: Paralelize client creation
* LLT-1373: Expose derpcli client stats via http
* LLT-1412: Natlab: remove unused pip dependency
* LLT-1137: Core: Generate meshnet ID
* LLT-1221: Reuse test coverage reporting from ci-helper-scripts
* LLT-1065: CI: reuse build script utilities from ci-helper-scripts
* LLT-1537: Fix local builds not working
* LLT-1447: Core: Fix meshnet disconnect/reconnect

<br>

### v3.0.1
### **Protein Philadelphia**
---
### Changelog
* LLT-1135: Add stunner integrational tests
* LLT-1097 Ensure that all messages transmitted over DERP relay are encrypted
* WVPN 3869: Return specific error for telio library when adapter is already started
* LLT-1028 Core: Fix double keepalive on session init for BoringTun
* WVPN 3869 (2): Updated interface files to reflect the new status
* LLT-832 Core: Add Lana feature
* LLT-1128 Windows: Enable MagicDNS
* LLT-1333 CI: Fix Pages job
* LLT-1201 CI: Added lint to warn about mpsc send() usages
* LLT-1225 Core: add `Stunner` component to `telio-route`
* LLT-1136: Add pinger integrational tests
* LLT-1393: Update libtelio documentation

<br>

### v3.0.0
### **Protein Philadelphia**
---
### Changelog
* LLT-1173 Derpcli: Update derpcli with stress testing mode
* LLT-1257 Core: Extend`telio_new` with`feature_config`

<br>

