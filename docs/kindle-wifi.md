# Kindle Scribe 5.20.3 hardware acceptance

On 2026-12-10 the PM tested a physical Kindle Scribe against a Windows peer on an existing 5 GHz infrastructure WLAN. Both endpoints used the V5 SDK. The Kindle ran the ARMv7 hard-float QUIC build with the compact profile. The following timings and resource readings are observations from that run. The device addresses, network name, peer IDs, invitation, and credentials are omitted.

## Windows ↔ Scribe over the existing WLAN

| Operation or reading | Observed on the physical Scribe |
| --- | --- |
| UDP discovery | Windows and Kindle found the LAN endpoint. |
| Initial trust | SPAKE2 pairing completed in 2.37 s. |
| Restart | The daemon reloaded the stored pin and reconnected in 620 ms. |
| Authenticated TCP | Four concurrent 256 KiB Pipes passed over TLS. |
| TCP → QUIC | The authenticated session attached the QUIC path in 587 ms. Linux 4.9.77 used the single-datagram UDP implementation. |
| QUIC payload integrity | All 40 × 256 KiB exchanges matched. This accounts for 10 MiB sent and 10 MiB returned. |
| Idle memory | RSS 3.48 MiB, idle high-water mark 3.50 MiB. |
| After the QUIC workload | Process high-water mark (`VmHWM`) 4.66 MiB, 6 threads and 17 open file descriptors. The PM observed no descriptor leak during this run. |
| Teardown | Revocation blocked reconnection, diagnostics passed redaction checks, the daemon exited gracefully, and `powerd` showed no remaining screen-saver inhibit. |

Both memory readings were within the RFC goals of 24 MiB idle and 64 MiB during transfer. The run did not measure sustained throughput or battery life. The ARMv7 release used for WP6 came from the WP5 build. Its QUIC daemon was approximately 4.48 MB and its CLI 690 kB. The separate TCP-only build was approximately 3.14 MB and 691 kB respectively (decimal file sizes). Rebuild instructions also cover ELF verification. [ARMv7 build guide](kindle-build.md)

## Hardware and storage

| Component | Probe result on this unit |
| --- | --- |
| Firmware and kernel | Kindle Scribe 5.20.3, Linux 4.9.77-lab126, ARMv7 little-endian, two cores. |
| CPU and ABI | NEON, VFPv4, hardware division, AES, PMULL, SHA-1/SHA-2 and CRC32 were reported. The system supplies `/lib/ld-linux-armhf.so.3` and glibc 2.35. The shipped daemon and CLI are static musl hard-float ELF files. |
| Memory | About 987.5 MiB total, 342 MiB available at probe time. |
| Network | Managed `wlan0`, 5 GHz channel 44. SSH shared this uplink. The observed IPv4 INPUT policy was ACCEPT. |
| System services | Stock `wpa_supplicant` v2.11 with a control socket for `wlan0`, LIPC `com.lab126.wifid`, `com.lab126.powerd` and `com.lab126.btfd`. Bluetooth uses Amazon ACE and `btmanagerd`. |
| Persistent private state | `/pdata` is a writable ext3 mount, owned by root:root, mode 0755, with about 168 MiB available. WP7 uses `/pdata/peer-connection` (0700) for the Kindle profile. |
| Other storage | `/var/local` is writable ext4 with about 848 MiB available, owned by framework:javauser (9000:150), mode 02775. `/var/run` is tmpfs, root:javauser, mode 03777. `/mnt/us` is user-visible shared storage. |

WP6 reproduced `cannot secure state directory` under the old default, `/var/local/peer-connection`. A group member can replace an entry in its writable parent, which lacks the sticky bit. Making the final directory 0700 alone cannot protect that name. WP7 places the private directory under the root-owned persistent mount and keeps the Unix ancestor and ownership checks. Run the daemon and CLI under the same device account with permission to create and own that directory. Existing installations that selected a secure custom path can keep using `--state-dir`. A fresh state directory creates a new identity and requires pairing again. [Kindle package and lifecycle commands](../packaging/kindle/)

## Wi-Fi Direct with the original WLAN active

The tested Scribe 2024 joined both an Android group and a Windows group with the owner's WPA credentials. Driver mode 0 created a second interface with its own ifindex. A dedicated supplicant joined on `p2p0`, which reported type `managed` after association. DHCP supplied the group address. A host route to the group owner carried V5 traffic while `wlan0` retained its original configuration.

| Group owner | Group channel / original channel | Result on firmware 5.20.3 |
| --- | --- | --- |
| Android | 44 / 44 | KS initiated authenticated TCP and attached QUIC in 59.5 ms. One QUIC Pipe carried distinct 8 MiB streams simultaneously in each direction. Both receivers verified length and SHA-256. Aggregate payload throughput was 21.88 Mbit/s. The same SSH connection delivered 377 heartbeats through group release. |
| Android, explicit group frequency | 6 / 44 | TCP passed and QUIC attached in 157.4 ms. One Pipe carried 8 MiB each way over `p2p0` in 19.68 s (6.82 Mbit/s aggregate). Both digests matched. The original Wi-Fi SSH delivered 90 heartbeats. [Trial details](kindle-wifi-driver-investigation.md#android-group-on-channel-6) |
| Windows (Realtek 8922AE) | Requested 44 / 44 | Two independently created groups appeared on 149. The KS join restricted to 44 timed out during scanning. |
| Windows (same adapter) | 149 / 44 | The KS joined and obtained an address. Windows initiated TCP, verified 32 bytes each way and attached QUIC in 195.7 ms. During the single-Pipe bulk trial, SSH heartbeat 501 missed its three-second deadline. The secondary link also returned to associating. The trial stopped before either bulk checksum or throughput could be verified. |
| Windows (same adapter), diagnostic repeat | 149 / 44 | TCP passed and QUIC attached in 27.5 ms. The Kindle received 12,863 payload bytes, Windows received zero, and Windows reported a QUIC idle timeout at 30.01 s. Two subsequent joins completed WPA association without a group IPv4 lease. The original SSH connection stayed up through cleanup. |
| Windows native GO with supervised channel scans | 149 / 44 | One QUIC Pipe carried 8 MiB each way. The production group entry point passed in 20.85 s (6.44 Mbit/s aggregate) with uninterrupted original SSH. |
| Windows native GO with automatic frequency discovery and updated SDK | 149 / 44 | Two sessions on the group carried 8 MiB each way in 10.44 and 9.88 s (12.86 and 13.58 Mbit/s aggregate). [Direct and LAN comparisons](kindle-wifi-driver-investigation.md#automatic-group-frequency-and-windows-throughput) |

The group owner chooses the frequency. The Kindle reads the current association and its own PHY channel table before enabling the secondary role. On the tested unit, channels 1–11, 13, 36, 40, 44, 48 and 149 met the supervisor's eligibility rule. It skips entries marked disabled, no IR, passive scan or radar. These candidates depend on the current radio and regulatory settings. The table above records actual transfers. For a cross-channel group the supervisor periodically requests a passive scan on the group frequency while the lease is active. Release the lease after transfer. Its long-session battery cost is unmeasured. [Interface evidence and heartbeat records](kindle-wifi-driver-investigation.md#supervised-channel-149-transfer)

## Connect a Kindle to a group

1. **Start the owner.** On Android, start the Wi-Fi Direct demo while connected to the original Wi-Fi. Read the group frequency and TCP endpoint, then tap **Show Kindle group credentials**. For an explicitly selected Windows GO, use the same DLL and adapter settings as the Windows client procedure, set `$env:PEER_WFD_VERIFIED_ROLE = 'go'`, and start `peer-connectiond --state-dir $state` with a private state directory. The Windows daemon writes the two-line credential handoff to `$state/group.wifi` and removes it on orderly shutdown. Use `peerctl --state-dir $state status` to read its group listener. Windows chooses its group channel. On the measured adapter it chose 149 on both attempts. [Windows adapter setup](windows-android-wifi-direct.md#start-the-endpoints)
2. **Start the Kindle listener.** With the packaged daemon stopped, provide the group SSID and password as two newline-terminated lines on private stdin. The foreground supervisor checks the firmware, driver and original WLAN association, obtains the secondary address through DHCP and installs one host route to the group owner. The compact V5 daemon uses that address for discovery, TCP and QUIC. Use `same` when the owner's frequency matches the original WLAN.

   ```sh
   /pdata/.peer-connection-package/peer-connectiond kindle-group "$GO_IPV4" same < "$PRIVATE_HANDOFF"
   ```

   Use a private pipe or a mode-0600 file on private storage. Remove a temporary handoff after startup. For a guarded run over the original SSH connection, append `--heartbeat` and keep that channel's stdin open after the two credential lines. Send `beat\n`, wait for `beat\n` on stdout, and repeat once per second. EOF or three seconds without the next pulse stops the supervisor. Without this option the supervisor checks the association, primary address, default route and group link locally.

   From a computer with a known SSH host on the original WLAN, the supplied runner handles this exchange. For an Android GO, omit `--handoff` and enter the credentials shown on the phone. The owner address comes from the active listener. [SSH runner](../scripts/kindle-group-ssh.py)

   ```powershell
   python scripts/kindle-group-ssh.py $KindleSshHost $GroupOwnerIPv4 --handoff "$state/group.wifi"
   ```

   The SSH runner defaults to `auto`. The secondary supplicant first searches the current uplink channel. After four polling intervals without association, it expands its search for the credentialed group to the eligible PHY frequencies. Once associated, the supervisor checks the actual link frequency throughout the lease. To require a specific frequency, pass e.g. `--group-mhz 2437`. The runner supplies the original SSH heartbeat for automatic discovery and explicit cross-channel operation.

3. **Connect V5.** On the Kindle use `peerctl --profile kindle discover "$GO_IPV4:44195"`. Pipe the host's six-digit V5 invitation into `peerctl --profile kindle pair "$GO_TCP"`, confirm the peer ID and use `peerctl --profile kindle direct "$PEER_ID"` to open a pinned Direct QUIC session on that route. On Windows the reverse direction is also available: issue a Kindle V5 invitation and connect from the Windows group-bound daemon to the Kindle's reported group listener. Use `status` to inspect the path and carrier. End the Kindle run with `peerctl --profile kindle shutdown` or Ctrl-C in the supervisor. Normal teardown releases the owned listener, supplicant, host route, address and secondary role.

The supervisor lock and temporary supplicant files live under `/var/run/peer-connection-kindle-group`. After an abrupt process kill, check for a surviving daemon, supplicant or secondary role before recovering that directory. A later launch refuses to take ownership of a pre-existing role.

## Wireless capability matrix

| Capability | Evidence | Deployment status |
| --- | --- | --- |
| LAN TCP/mTLS and native QUIC over the managed interface | Cross-device discovery, pairing, trust after daemon restart, payload checks and revocation on real hardware | Verified on this firmware and WLAN. |
| Concurrent radio roles | Mode 0 produced a distinct `p2p0` alongside `wlan0`. | With the uplink on 44, duplex bulk transfers passed with Android groups on 44 and 6, and a Windows group on 149. |
| Secondary P2P-client or AP interface | The non-disruptive `NEW_INTERFACE` probe requested interface types `__p2pcl` and `__ap`. The installed `wlan_drv_gen4m` driver returned `-22` (`EINVAL`) for both. | These two creation paths were rejected on this unit. Keep the active SSH uplink intact. |
| Group discovery, ownership and credential-based join | The stock supplicant lacks `p2p_find` and `p2p_group_add`. The trials supplied the external group's credentials to the secondary interface. | Joining as a second station was demonstrated with both owners. Native Kindle peer discovery, provisioning and group ownership remain unverified. |
| BLE/GATT | The device has an ARM ELF32 shared object at `/usr/lib/libace_bt.so.1.0`. The SDK returned `ace_gatt_exports=false` for that file. | `verified=false`. The probe requires four defined dynamic GATT function exports with the expected names, binding and visibility. The result does not locate symbols in another library or establish whether the firmware can perform GATT operations. |
| Power management | The device exposed the LIPC power service and ended the transfer run with no residual inhibit. | Actual suspend/wake during a transfer, endurance and battery impact await device measurements. |
| WP7 default path and packaging | WP6 verified the parent mount and reproduced the old rejection. In WP7, both final ARMv7 variants started in an isolated QEMU test with a fresh `/pdata`. The CLI reached the daemon and shut it down using `--profile kindle` alone. | Physical install, startup on the actual ext3 mount and retain/purge uninstall of the new package are the PM's WP7 on-device checks. |

The findings apply to the tested unit and firmware. An alternate Scribe generation or firmware needs its own measurements.
