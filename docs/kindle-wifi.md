# Kindle Scribe 5.20.3 hardware acceptance

On 2026-12-10 the PM tested a physical Kindle Scribe against a Windows peer on an existing 5 GHz infrastructure WLAN. Both endpoints used the V5 SDK. The Kindle ran the ARMv7 hard-float QUIC build with the compact profile. The following timings and resource readings are observations from that run. The device addresses, network name, peer IDs, invitation, and credentials are omitted.

## Windows ↔ Scribe results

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

## Wireless capability matrix

| Capability | Evidence | Deployment status |
| --- | --- | --- |
| LAN TCP/mTLS and native QUIC over the managed interface | Cross-device discovery, pairing, trust after daemon restart, payload checks and revocation on real hardware | Verified on this firmware and WLAN. |
| Concurrent radio roles | `iw list` advertised managed, AP, P2P-client and P2P-GO. Its combination allowed up to three managed interfaces, one P2P client or GO, three interfaces total and two channels. | Driver advertisement only. |
| Secondary P2P-client or AP interface | The non-disruptive `NEW_INTERFACE` probe requested interface types `__p2pcl` and `__ap`. The installed `wlan_drv_gen4m` driver returned `-22` (`EINVAL`) for both. | These two creation paths were rejected on this unit. Keep the active SSH uplink intact. |
| Native group formation and routerless direct Wi-Fi | The stock supplicant lacks `p2p_find` and `p2p_group_add`. WP6 used an existing WLAN throughout. | No device-verified P2P group, SoftAP or routerless STA workflow. Dedicated-secondary-interface workflows have Linux mock coverage. |
| BLE/GATT | The device has an ARM ELF32 shared object at `/usr/lib/libace_bt.so.1.0`. The SDK returned `ace_gatt_exports=false` for that file. | `verified=false`. The probe requires four defined dynamic GATT function exports with the expected names, binding and visibility. The result does not locate symbols in another library or establish whether the firmware can perform GATT operations. |
| Power management | The device exposed the LIPC power service and ended the transfer run with no residual inhibit. | Actual suspend/wake during a transfer, endurance and battery impact await device measurements. |
| WP7 default path and packaging | WP6 verified the parent mount and reproduced the old rejection. In WP7, both final ARMv7 variants started in an isolated QEMU test with a fresh `/pdata`. The CLI reached the daemon and shut it down using `--profile kindle` alone. | Physical install, startup on the actual ext3 mount and retain/purge uninstall of the new package are the PM's WP7 on-device checks. |

The findings apply to the tested unit and firmware. An alternate Scribe generation or firmware needs its own measurements.
