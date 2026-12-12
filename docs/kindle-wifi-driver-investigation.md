# Kindle Scribe Wi-Fi driver investigation

On Scribe 2024 firmware 5.20.3, driver mode 0 created a second interface for joining an external group with WPA credentials. Android GO on channel 44 and Windows Realtek 8922AE GO on channel 149 each passed a single QUIC Pipe carrying 8 MiB in both directions while the original channel-44 SSH stayed live. The Windows run used periodic passive scans on the Kindle group interface. [Android throughput](#same-channel-tcp-to-quic-upgrade-and-duplex-throughput), [Windows cross-channel result](#supervised-channel-149-transfer)

## Concurrent Android group trial

On December 11, 2026, one SSH connection on `wlan0` carried 785 consecutive numbered challenge/response heartbeats over 709.43 seconds. Each round checked the original BSSID, SSID, frequency, carrier and ifindex. The longest interval between responses was 1.407 seconds.

| Step | Device observation |
| --- | --- |
| Register | One explicit mode-0 enable returned zero. Heartbeat 4 listed only `wlan0` (ifindex 18). Heartbeat 5 also listed `p2p0` (ifindex 19), initially reported as `P2P-client`. |
| Join | Android formed its group at 5220 MHz, the same frequency as the Scribe's original AP. An isolated stock supplicant restricted to `p2p0` and 5220 MHz reached `COMPLETED` with the group's WPA credentials. The joined interface retained ifindex 19 and reported type `managed`. DHCP assigned 192.168.49.25. A route specific to the group owner 192.168.49.1 selected `p2p0`. |
| Transfer | The Kindle V5 client paired with the peer ID displayed by the Android host. The established TCP socket had the group-interface source and the GO listener as its destination. A single authenticated `echo` Pipe returned all 4096 random bytes unchanged (SHA-256 `f864a2f6b1ae72ec6dc9737d3ab8d510d772d20342d2fce24524791291efd8c2`). Android reported one authenticated connection, one completed echo and TCP. |
| Release | Android stopped its group and verified its original Wi-Fi and default network. The temporary credential helper, trial supplicant, client state and host route were removed. After intentional release of the secondary role, heartbeat 785 arrived on the same SSH connection and listed only `wlan0`. Its carrier was 1, it remained associated at 5220 MHz and retained the original default route. |

This first trial covers one same-channel Android GO with a credential-provisioned second station and a TCP Pipe. The follow-up below measured QUIC over the secondary link. Native KS P2P discovery and provisioning and operation with independent original WLANs remain untested.

## Same-channel TCP to QUIC upgrade and duplex throughput

On December 11, 2026, Android formed a fresh 5220 MHz group and the Scribe joined on `p2p0` (ifindex 20). Both ends used temporary native clients built from the repository's V5 runtime. The Android demo supplied the wireless group. Its standard echo service has a 256 KiB limit, so a separate native V5 listener on the group address handled this single large Pipe. The Linux interface lease explicitly bound `p2p0` and its source address using the supported `Lan` classification. A preliminary request for the `DirectWifi` label was rejected locally before pairing.

- The same mutually authenticated session first exchanged 32 bytes each way on TCP. QUIC attachment took 59.5 ms on the Kindle. Both endpoints reported `Quic` for the subsequent business Pipe.
- The Kindle process owned UDP socket `192.168.49.25:57520`. Its route to the Android listener at `192.168.49.1:44645` selected `p2p0`. Android owned the listener address on `p2p-p2p0-5` and the reverse route selected that interface. Kindle interface counters grew by 9,087,253 RX and 9,270,000 TX bytes across the trial.
- Both ends wrote distinct 8,388,608-byte streams concurrently on the same Pipe, half-closed their writers, compared every received byte and checked SHA-256. KS → Android digest: `15c56b4bf6f8f6e9ec42a3611b1b3b7582808a3ee24c8a3fdaf4352f0bff118d`. Android → KS digest: `0967a66104758fcce501a1177bdfe178eafc979da3e822707c83923ba8e50083`. Each remote receiver reported the corresponding sender's digest.
- Payload timing ran from the start of concurrent application I/O through completion of the local send and verified receive. The Kindle measured 6.000856 s and Android 6.134877 s. Using the longer interval gives **10.94 Mbit/s per direction**, or **21.88 Mbit/s aggregate (2.61 MiB/s)** for the 16 MiB of application data. This single run excludes pairing and attachment from the throughput denominator.
- The original `wlan0` SSH connection delivered **377 consecutive heartbeats over 336.008 s**. The maximum response interval was 1.431 s. The final heartbeat after releasing `p2p0` matched the original association, carrier and `wlan0` ifindex 18. Android also confirmed its original Wi-Fi association and default network after group removal.

## Windows group owner with a same-channel requirement

On December 11, 2026, Windows and the Kindle both kept their original stations on 5220 MHz (channel 44). A temporary WinRT autonomous Wi-Fi Direct publisher enabled legacy client access on the Realtek 8922AE. Windows exposed the group at 192.168.137.1 on ifindex 5; its primary station used ifindex 10. On the Kindle a single mode-0 enable produced `p2p0` (ifindex 21) alongside `wlan0` (ifindex 18).

The Kindle restricted association and scanning for the join to 5220 MHz. Its dedicated supplicant remained in scanning until the 45-second deadline. A subsequent observation on `p2p0` matched both the group's fresh SSID and its BSSID at **5745 MHz (channel 149)**. A second independently created group produced the same result. Each group was observed twice. The channel-44-only trial ended before association. The follow-up below allowed the observed channel 149 and reached V5.

The 492 numbered heartbeats on the same original SSH connection spanned 456.938 seconds with a maximum response interval of 1.405 seconds. Both experimental groups were stopped. The final heartbeat matched the original association after releasing the secondary role; Windows also confirmed its original association. The public WinRT advertisement and legacy settings APIs expose no exact operating-channel selector. The Realtek adapter reported multi-channel concurrency enabled. The trial left adapter settings unchanged. [WinRT advertisement](https://learn.microsoft.com/en-us/uwp/api/windows.devices.wifidirect.wifidirectadvertisement), [WinRT legacy settings](https://learn.microsoft.com/en-us/uwp/api/windows.devices.wifidirect.wifidirectlegacysettings)

## Windows group owner on channel 149 with channel-44 uplinks

On December 11, 2026, both infrastructure stations began on 5220 MHz. The Windows group owner used its Wi-Fi Direct virtual adapter (ifindex 5, `192.168.137.1`). The Scribe joined at 5745 MHz using the group's WPA credentials on `p2p0` (ifindex 22, reported as `managed` after association). DHCP assigned `192.168.137.179`. The route to the group owner selected `p2p0` with that source. The Kindle infrastructure interface remained `wlan0` (ifindex 18).

The first V5 attempt from the Scribe to Windows timed out. One subsequent association did not produce a DHCP lease before the trial deadline. On a later join to the same group, Windows initiated V5 TCP to `192.168.137.179:34303`. The Scribe observed an established TCP connection from the group-owner address. Windows verified a duplex 32-byte TCP Pipe, attached QUIC to the same session in 195.7 ms, and opened one QUIC Pipe for 8 MiB in each direction.

The original SSH connection delivered 500 consecutive checked responses. Response 501 missed the three-second deadline during the bulk trial. The secondary association monitor also observed a transition from `COMPLETED` to `ASSOCIATING`. The guard stopped the trial and Windows released its group. The Windows primary association monitor completed 1,141 checks without reporting a change. The last successful Kindle check still showed its original association on channel 44. The heartbeat timeout alone cannot establish whether `wlan0` disassociated. The trial produced no completed bulk digest or throughput measurement. Cross-channel group association, V5 TCP and QUIC attachment succeeded, while uninterrupted bulk transfer remains unverified.

### Repeat with Windows initiating the V5 session

Both original WLANs again used channel 44. The Windows group owner used virtual adapter 5 at `192.168.137.1`; the Kindle associated on channel 149 using `p2p0` (ifindex 24) and obtained `192.168.137.23`. The route in each direction selected the group interface. Two V5 connection attempts timed out on the first association. After the Kindle rejoined the same group, both endpoints verified 32 bytes each way over V5 TCP. Windows attached QUIC in 173.5 ms and both endpoints reported the single bulk Pipe open.

The Windows client then reported `ConnectionLost(LocallyClosed)` before a complete 8 MiB digest was available in either direction. The trace does not establish what initiated the close. This run produced no verified bulk throughput. The same original Kindle SSH connection delivered 304 consecutive heartbeats over 276.570 seconds, with a maximum inter-response interval of 1.492 seconds. Windows recorded 723 successful primary-association samples through group release. After teardown the final Kindle heartbeat showed only the original `wlan0` (ifindex 23). The bulk failure recurred while the SSH heartbeat remained healthy.

### Locating the bulk stall

A loopback regression reproduced a misleading terminal error. After the remote endpoint closed, the local path cleanup called Quinn's explicit close again. A subsequent Pipe read then returned `LocallyClosed`, overwriting the reason already recorded by Quinn. The V5 carrier now skips that second close when the connection already has a terminal reason.

With the corrected builds on Windows and the Scribe, the group again used 5745 MHz and both original associations used 5220 MHz. The Scribe routed the group-owner address over `p2p0` (ifindex 25). Both ends verified the 32-byte duplex TCP exchange. Windows attached QUIC in 27.5 ms. Both ends opened the bulk Pipe. The Scribe received 12,863 verified-prefix bytes in the first two seconds; Windows received zero application bytes. Neither receiver advanced before Windows reported `ConnectionLost(TimedOut)` at 30.01 s. The Kindle group interface's RX byte counter was flat across multiple samples during the stall. Three small ICMP probes sourced from the Windows group interface also received no reply. No 8 MiB digest or bulk throughput was available.

The pacing comparison used 1 KiB writes with a 3 ms delay. A rejoin to the same GO and a join to a freshly created GO both reached WPA `COMPLETED` on 5745 MHz, but neither obtained a group IPv4 address. On the fresh group the DHCP client had exited and the interface had no IPv4 address. The paced transfer therefore never started. This demonstrates an additional failure before V5; the initiating fault in the radio, driver, or group networking remains unresolved. Across these trials the same SSH connection delivered 495 consecutive heartbeats (longest interval 1.225 s), and Windows recorded 1,111 successful primary association checks. Cleanup released the GO and removed the owned secondary role; the final heartbeat saw only the original `wlan0`.

### Supervised channel 149 transfer

On the failing path, the Kindle group-interface packet counter saw DHCP requests and replies, then no inbound TCP during a Windows connect attempt. Windows had selected the correct group interface and its neighbor MAC matched the Kindle. Manually resolving the Kindle's neighbor and pacing both senders still stalled: Windows and Kindle received 111,616 and 125,952 application bytes respectively. A passive scan saw the actual Windows BSSID on 5745 MHz at −41 dBm and the original AP on 5220 MHz. A later secondary disconnect reported reason 6. These observations localize the delivery failure to the group path; they do not identify a particular firmware scheduling algorithm.

The Windows daemon had two independent startup faults. Native `StartAp` unnecessarily required station profile recovery, and the WinRT credential constructor rejected empty resource and username arguments. The concurrent GO now starts on a fresh session and sets the password on a default-constructed credential. The native listener accepts connection requests and retains client devices. [Microsoft legacy GO sample](https://github.com/microsoft/Windows-classic-samples/blob/main/Samples/WiFiDirectLegacyAP/cpp/WlanHostedNetworkWinRT.cpp)

With the native GO alone the duplex transfer still stalled. With short passive scans on the Kindle's `p2p0` at 5745 MHz, the same group completed 8 MiB each way in 22.82 s (5.88 Mbit/s aggregate). The supervisor runs the scan worker on the selected group frequency when it differs from the original WLAN. Each scan has a two-second deadline followed by a 250 ms pause.

In a fresh run, the Windows daemon owned the group on ifindex 5 and the ARMv7 `peer-connectiond kindle-group` supervisor brought up `p2p0` on ifindex 27. The benchmark opened a separate V5 session on that group address, verified a duplex TCP Pipe, then attached QUIC in 109.5 ms. One unpaced QUIC Pipe transferred 8,388,608 bytes per direction in 20.85 s (6.44 Mbit/s aggregate). The Windows→Kindle SHA-256 was `15c56b4bf6f8f6e9ec42a3611b1b3b7582808a3ee24c8a3fdaf4352f0bff118d`; Kindle→Windows was `0967a66104758fcce501a1177bdfe178eafc979da3e822707c83923ba8e50083`. Each receiver checked its own distinct expected bytes and digest. The group interface recorded 9,482,614 RX and 9,385,557 TX bytes. The same original SSH delivered 93 heartbeats, maximum gap 1.712 s. Windows verified its original association 374 times through cleanup. At exit the original Kindle association was intact and the secondary interface and supervisor directory were gone.

The final build repeated the test from a cold start with a new Windows group and Kindle ifindex 28. It attached QUIC in 24.7 ms, reproduced both digests, and completed in 21.26 s (6.31 Mbit/s aggregate). The Kindle recorded 9,465,590 RX and 9,382,144 TX bytes on the group interface. All 109 SSH heartbeats arrived (maximum interval 1.742 s); Windows verified its original association 383 times. After deliberate heartbeat EOF the Kindle reported its original association and clean removal of the role and supervisor directory. The outer Windows test watchdog then observed the intentionally ended heartbeat and shut down its GO.

## Device and module identity

The read-only SSH inventory identified the Scribe 2024 (`com.lab126.eink.pisco.os`, build family `497796`, firmware `5.20.3`). Both modules were live and had matching kernel vermagic (`4.9.77-lab126 SMP preempt mod_unload modversions ARMv7 p2v8`). The collector found managed `wlan0`, its control socket at `/var/run/wpa_supplicant/wlan0`, and the vendor character device `/dev/wmtWifi` (238:0). No secondary Wi-Fi device appeared in the interface listing. PID 1 was `/sbin/init.exe` (Upstart 0.6.6), and `/etc/init` linked to `/etc/upstart`. Service definitions included `wmt.conf` and `wifid.conf`. Both `wifid` and `wpa_supplicant` were running. The supplicant binary reported version 2.11. The narrow live symbol query produced no matches. Module copies were read from `/lib/modules/4.9.77-lab126/extra/` and verified against the on-device SHA-256.

| Module | Live and on-disk srcversion | Dependencies | SHA-256 |
| --- | --- | --- | --- |
| `wmt_chrdev_wifi.ko` | `ED7CC50C45AD8ACC036F7E3` | `wmt_drv` | `0e98f8821c13d3284386d1d2f89742c6142c4daad884bd87fa9534a5324ad62b` |
| `wlan_drv_gen4m.ko` | `533BB7E5866E52F63B9ACCB` | `wmt_drv,wmt_chrdev_wifi` | `03e8fac1ff48af83de2d0a5179b574ecd407792b1b8852e9fd1773f51042abf7` |

## Module analysis

- The char-device module exports `register_set_p2p_mode_handler` with version CRC `020b2ccc`. The WLAN module imports it. At `.text+0x56938`, `wlanProbe` passes `set_p2p_mode_handler` to the registrar. At `.text+0x576b0`, `wlanRemove` passes NULL.
- The installed `WIFI_write` implementation has a concurrent branch that calls the registered callback with enable 1 and mode 3 at `.text+0x10fc`. A nonzero result branches to the mode fallback. The compiled legacy path includes callbacks with enable 1 and mode 0 at `.text+0x119c` or mode 1 at `.text+0x1518`. `set_p2p_mode_handler` dispatches `wlanoidSetP2pMode` and can call `p2pNetRegister`, `reset_p2p_mode` and `p2pNetUnregister`. These are offline call sites. The investigation made no mode transitions and did not establish that the concurrent or fallback paths preserve the managed link.
- The generic nl80211 add-interface callback can delegate to `mtk_p2p_cfg80211_add_iface`. That function checks existing internal role state before role initialization and netdev allocation. Its early return at `.text+0xb6c0c` yields `-EINVAL` if it finds no suitable role slot. This is consistent with the earlier probe. The live probe did not identify the precise branch taken.
- The later hardware trials exercised the explicit mode-0 entry and measured coexistence on the resulting secondary netdev. The WMT mode-3 fallback remains outside the tested path.

The MediaTek reference adaptor documents similar callback and fallback logic. Amazon's source archive index associates the 2024 Scribe's firmware 5.20.3 with build `4977960081`. The findings above came from the installed module copies. [MediaTek reference adaptor](https://github.com/mediatek-opensource/vendor-mediatek-kernel_modules-connectivity-wlan-adaptor/blob/alps-mp-r0.mp1/wmt_cdev_wifi.c), [Amazon Kindle source archives](https://fireos-eink-src.s3.amazonaws.com/sOWZpneAqEhkBzj4AMF7W8OvtS/index.html)

The matching Amazon archive is 370,570,915 bytes, with SHA-256 `3f38cde39c30d13aa57eca39151c4835b32bf35c03980f231a1ad7087e0f384a`. Its 64 outer entries include an empty `gplrelease/modules-out-of-tree` directory. The nested Linux 4.9 tree contains MediaTek built-in connectivity adapters. A scan of source, headers, patches and build files across the nested archives found no references to either installed module name, `register_set_p2p_mode_handler`, `wlanoidSetP2pMode` or `mtk_p2p_cfg80211_add_iface`. The installed ARM modules are therefore our build-specific evidence for the implementation below. [Amazon build 4977960081 source archive](https://fireos-eink-src.s3.amazonaws.com/tn3IOv4MKzVJhuY3giZOseR7er/Kindle_src_5.20.3_4977960081.tar.gz)

## Which WMT role is relevant to a Scribe group client?

The callback's mode argument and the outer WMT state enum use different numbering. In the installed WLAN module, `wlanoidSetP2pMode` calls `p2pSetMode` at `.text+0x214f8` and `p2pLaunch` at `.text+0x21504`. Launch delegates to `glRegisterP2P` at `.text+0xbcc60`. Resolving the ARM string relocations in the mode switch gives the following result.

| Callback mode | Compiled role allocation | Relevance |
| --- | --- | --- |
| 0 | One P2P role, interface name template `p2p%d` (`.text+0xbce0c`) | Produced the separate `p2p0` used for both group-owner trials. |
| 1 | One AP role, `ap%d` (`.text+0xbcde4`) | Corresponds to an AP use case. |
| 3 | Two roles, `p2p%d` and `ap%d` (`.text+0xbcd78` onwards) | Adds an AP role the client experiment does not require. |

Two details change the interpretation of an eventual hardware experiment. If a P2P role is already registered, `set_p2p_mode_handler` can call `reset_p2p_mode` at `.text+0x5488c`. The reset unregisters P2P netdevs; the call alone does not establish what happens to the primary STA. Also, the handler can return zero with the registration flag clear. When it does call `p2pNetRegister` at `.text+0x5485c`, the next instruction replaces the return value. A successful WMT write would therefore be insufficient evidence even of a second netdev. Look for an actual second ifindex and a live original STA connection before attributing any traffic to P2P. Final acceptance requires a duplex V5 transfer bound to that second interface with the original connection continuously alive.

The group-client path also contains executable code. In the installed WLAN module, `p2pRoleStateInit_GC_JOIN` branches to `p2pFuncGCJoin` at `.text+0x126478`. The join-complete handler calls `p2pFuncUpdateBssInfoForJOIN` at `.text+0x123d9c` and `kalP2PGCIndicateConnectionStatus` at `.text+0x123e04`. These call sites support testing this Scribe as a group client once a secondary role is available. They establish neither firmware acceptance nor radio concurrency.

The public reports checked on December 11, 2026 describe an Atheros Voyage running Quick Share over SoftAP, a Paperwhite 12 experiment where discovery was accepted but group creation failed, and a Kobo Libra Colour running a MediaTek AP after disabling ordinary Wi-Fi. None reports a Scribe 2024 on 5.20.3 joining a group while keeping its original STA connection. [Voyage compatibility](https://github.com/unrealJune/kindshare/blob/main/docs/COMPATIBILITY.md), [Paperwhite experiment](https://www.mobileread.com/forums/showthread.php?t=370470), [Kobo implementation and Scribe port assessment](https://github.com/pittix/hotspot.koplugin/blob/other-models/docs/other-ereaders-report.md)

## Mode 0 entry points and failure handling on build 4977960081

Read-only SSH checks on the Scribe showed one Wi-Fi interface and one supplicant control socket, both named `wlan0`. The managed link was associated at 5220 MHz with ifindex 18 and carrier 1. Listing the driver's wireless extensions with `iwpriv wlan0` returned `set_p2p_mode (001C) : set 2 int & get 0`. This is a real interface on the installed firmware. The listing performs no mode change. The WMT module exposed no parameters directory, and the filtered logs did not identify its current internal mode.

| Stage | Evidence from the installed modules |
| --- | --- |
| WMT dispatch | A role request requires the registered WLAN callback and a primary netdev lookup. When the concurrent flag is set, WMT can try mode 3 first at `.text+0x10fc`; a nonzero callback result rejoins the legacy dispatch. With that flag clear, a request for an already recorded STA/P2P mode can return success without reaching the WLAN driver (`.text+0x11c4`). An old AP mode takes a disable callback first (`.text+0x1228`). An actual mode-0 enable calls the driver at `.text+0x119c`; a nonzero result takes the error branch at `.text+0x11a4`. |
| Explicit wireless-extension entry | Entry 0x1c dispatches directly to `__priv_set_int`'s P2P branch (`.text+0x7b8e0` → `.text+0x7bc20`). It passes enable and mode to `wlanoidSetP2pMode`, then calls `p2pNetRegister` only on successful OID enable. This skips WMT mode selection and the existing-role reset in `set_p2p_mode_handler`. Both OID failure and the return from netdev registration converge on a zero ioctl result (`.text+0x7bc84..0x7bc94`, `.text+0x7b9d4`). |
| Preconditions for a visible second interface | For mode 0, `glRegisterP2P` requires an existing `gprP2pRoleWdev[0]` slot (`.text+0xb6240`). Module init can allocate it at `.text+0x57c24`; a working primary interface does not prove that allocation succeeded. The driver allocates a separate netdev, sets up P2P device and role state and binds BSS indices. A role-setup failure frees the new netdev (`.text+0xb63fc`). On the successful path the role-registration flag is set before Linux `register_netdev` runs. A subsequent registration failure can therefore leave internal state without a published interface. |
| Boundary of the uplink evidence | The carrier-off and TX-stop calls immediately preceding `register_netdev` operate on the P2P slot. The later group-client channel request goes through the mailbox; the channel manager calls `wlanSendSetQueryCmd` at `.text+0xe545c`, leaving channel arbitration to firmware on the shared radio. Neither the ioctl nor its failure path provides an atomic check that the original association and its established TCP socket survived. |

The initial read-only phase identified this explicit entry point. The subsequent tests above used it once per role lifetime and checked the distinct ifindex, actual group frequency, service route and continuity of the original SSH connection.

## Initial infrastructure and discovery checks on 2026-12-11

The Scribe was associated on managed `wlan0` at 5220 MHz. The only stock supplicant control socket belonged to that interface. The command list included listen-offload start/stop, with no group creation or peer-discovery command. In the installed driver, the top-level cfg80211 add-interface callback delegates to `mtk_p2p_cfg80211_add_iface` at `.text+0xa8bb4`. Its role-slot checks precede netdev allocation. No separate managed-interface creation branch was found in that dispatcher. Requesting another STA through this API has not been established as a way to keep the original STA while joining a peer.

| Physical client → Kindle | V5 over the existing infrastructure WLAN |
| --- | --- |
| Windows | Targeted UDP discovery matched the host. First pairing and TLS identity confirmation took 1.58 s. A 65,536-byte duplex echo passed on TCP. QUIC attachment took 1.32 s and a second 65,536-byte echo passed on QUIC. Pinned reconnect and echo also passed. |
| Android | An ARM64 V5 client ran directly on the phone. Its route and the Kindle's established TCP socket agreed on the phone's original WLAN source. Pairing verified the expected Kindle identity. Two distinct 4,096-byte payloads were echoed byte-for-byte, one on TCP and one on an attached QUIC pipe. |

Windows also ran its native Wi-Fi Direct discovery on the selected physical WLAN adapter and returned zero AEP candidates. A TCP connection on the original WLAN stayed up during discovery.

Android's Wi-Fi Direct Settings started peer discovery; the handset saw no peer attributable to the Scribe. Android then created a real group with its primary Wi-Fi still active. The Kindle's scan cache initially had no exact match. After the stock supplicant accepted one ordinary STA scan, a fresh cache read matched both the SSID and BSSID of that specific GO at 5220 MHz and −34 dBm. The scan-complete notification was not observed directly. This establishes RF visibility without moving the Kindle's primary station to the group.

Queries to the running Kindle supplicant returned `PONG` for `PING`, `IBSS AP` for `GET_CAPABILITY modes`, `UNKNOWN COMMAND` for `P2P_PEER FIRST`, and only `wlan0` for `INTERFACES`. The original association, address and default route were present after the scan. This discovery-only run ended with the original station intact. The subsequent mode-0 trials at the start of this document measured actual group association and transfer.

## Automatic group frequency and Windows throughput

The Windows Realtek GO chose 5745 MHz after each fresh start. With `auto --heartbeat`, the Scribe searched its 5220 MHz uplink channel first, joined the credentialed group on the secondary interface and resolved the owner's route through `p2p0`. The SDK now allows 128 KiB per QUIC stream within 1 MiB of receive credit and a 1 MiB send window per connection. In cross-channel mode the Scribe samples the secondary interface's RX counter every 250 ms and requests a bounded passive scan at startup or when the counter stops advancing.

The tests used one bidirectional QUIC Pipe with 8 MiB in each direction. Both endpoints verified the two distinct SHA-256 digests. Rates below count 16 MiB of payload divided by the longer endpoint time. Pairing and QUIC attachment are excluded.

| Windows ↔ Scribe path | Aggregate payload rate |
| --- | --- |
| Original 44/149 implementation, two earlier runs | 6.44 and 6.31 Mbit/s |
| 44/149 with original windows, shortening the scan pause to 30 ms | 5.84 Mbit/s |
| 44/149, 128 KiB streams and fixed 250 ms scan pauses | 11.98 Mbit/s |
| 44/149, 128 KiB streams and progress-triggered scans, two fresh V5 sessions on the same group | 12.86 and 13.58 Mbit/s (10.44 and 9.88 s) |
| Infrastructure WLAN before tuning | 26.11 Mbit/s |
| Infrastructure WLAN, final build after group release | 6.16, 6.05 and 5.38 Mbit/s |

The initial 128 KiB comparison binary reached 43.71 Mbit/s on the infrastructure WLAN earlier and 5.62 Mbit/s when rerun after the final tests. The cause of this baseline variation is unresolved. The cross-channel result is reproducibly above 10 Mbit/s aggregate in these two runs; it falls short of the faster infrastructure measurements. A 512 KiB stream window with the same shared budget produced 11.05 Mbit/s; BBR with the earlier 128 KiB configuration produced 12.46 Mbit/s. A separate trial used a 120 ms remain-on-channel request in place of the passive scan and delivered 12.84 Mbit/s. The shipped build retains passive scans and Quinn's default congestion controller.

In the final two direct sessions the Kindle reported a 78 Mbit/s transmit PHY rate. Group RX/TX byte counters increased by 9,289,694 / 9,192,650 bytes and 9,233,712 / 9,196,807 bytes, respectively. The original Wi-Fi SSH completed 127 heartbeats through release, with a maximum interval of 1.713 s. The Windows guard sampled the original association 353 times. At shutdown the Kindle confirmed its original association and released the secondary role and its supervisor directory.

## One-way Wi-Fi Direct payload to the Scribe

Windows and Android each hosted a Wi-Fi Direct group. The Scribe retained its channel-44 infrastructure association and joined the group on `p2p0`. Two fresh V5 sessions per configuration each sent 8,388,608 bytes to the Kindle on one TCP/mTLS Pipe, then another 8,388,608 bytes on one QUIC Pipe after attachment. Each sender timed from the receiver's ready signal through receipt of its verified SHA-256 and FIN. Pairing and attachment were outside the timed interval.

| Group owner → Scribe | Group channel | TCP, runs 1 / 2 (Mbit/s) | QUIC, runs 1 / 2 (Mbit/s) |
| --- | --- | ---: | ---: |
| Windows | 149 | 14.48 / 14.46 | 9.27 / 9.76 |
| Android | 44 | 42.41 / 41.27 | 30.52 / 28.95 |
| Android | 149 | 20.58 / 16.05 | 10.61 / 13.27 |

With the same Android sender, moving the group from channel 44 to 149 more than halved mean payload throughput on both carriers. This comparison includes the change of RF channel, concurrent operation on two channels, and the Scribe supervisor's cross-channel scan behavior. Their individual contributions remain unmeasured. The Windows group selected channel 149; there is no matched Windows channel-44 sample.

The Scribe's route to each owner selected `p2p0`. Its RX counter increased by 17.84–18.07 million bytes per two-carrier session. All twelve timed Pipes verified the same deterministic payload SHA-256, `15c56b4bf6f8f6e9ec42a3611b1b3b7582808a3ee24c8a3fdaf4352f0bff118d`. The original SSH connection completed 491 consecutive heartbeats, with a maximum response time of 605.3 ms. The Windows association guard completed 908 checks. After group release the Scribe reported only `wlan0`, on 5220 MHz, with its original route.

## Infrastructure downlink investigation before the next cross-channel run

The 43.71 and 5.62 Mbit/s historical infrastructure results used one QUIC Pipe on the same Windows and Scribe binaries. Each endpoint verified the other endpoint's 8 MiB SHA-256. The longer endpoint times were 3.071 and 23.873 seconds respectively. In the new trials the Scribe stayed on its original channel-44 association. The rate below counts both directions for duplex tests and one direction for one-way tests.

| Infrastructure experiment | Payload Mbit/s |
| --- | --- |
| Reference V5, original settings, two runs | 6.24, 6.25 aggregate |
| Same V5, Scribe Wi-Fi power saving disabled, then restored | 6.15, 6.17 off / 6.20, 6.17 restored |
| Same V5, Windows WLAN streaming mode enabled | 5.92, 6.04 |
| Same V5, idle Scribe secondary role registered without joining / released | 6.02, 6.24 / 5.94 |
| Raw TCP, Windows → Scribe / Scribe → Windows / simultaneous | 3.02 / 105.25 / 6.85 |
| Independent Android iperf3 sender → Scribe, two runs | 3.38, 3.40 |

An instrumented QUIC run delivered 5.83 Mbit/s. Under load its RTT rose to around 300 ms. The Scribe's own pings to the AP gateway also took 257–319 ms during transfer and fell to about 2 ms afterwards. The Scribe's kernel UDP receive-buffer error count did not increase during the measurement. The strong directionality reproduces over ordinary TCP and with a second sender. This localizes the slow state to the infrastructure path delivering data to the Scribe. No paired fast-state AP or receiver telemetry establishes what triggered the transition. To distinguish AP buffering or retries from receiver-side delays, capture the AP's per-station downlink PHY rate, retries and queue depth alongside receiver timestamps in both speed states.

The next test started a Windows group owner while the Scribe still used its original LAN. After 1,297 successful challenge/response heartbeats, the next challenge exceeded the three-second deadline during the LAN control run. The guard stopped the test before group association. The original SSH master remained reachable afterwards. Windows retained its original association through shutdown, and the Scribe reported only `wlan0` on 5220 MHz with its original route and Wi-Fi power saving restored. No new cross-channel throughput or hash result was obtained in this run.

### One-way controls on the original infrastructure WLAN

The Windows client bound its WLAN address and timed one 8 MiB TCP direction through the receiver's completion acknowledgement. Windows → Scribe delivered 3.49 Mbit/s and Scribe → Windows 80.83 Mbit/s. With the same client and the same server source built for Android, Windows → Android delivered 79.17 Mbit/s and Android → Windows 232.56 and 214.21 Mbit/s. These measurements exclude V5 framing, QUIC and hashing.

During an Android → Scribe TCP run, the Scribe's MediaTek `STAT` query reported `NSS1_MCS0, BW20, SGI, VHT` for the last received rate at all 17 samples ending a payload-active interval. Last RX data RSSI was −28 to −29 dBm. This mode corresponds to a 7.2 Mbit/s PHY rate. It is a sampled last-frame value; the AP's per-frame rate and retry distribution remain unknown. The Android sender's TCP RTT grew from 279 ms to 1.224 s with zero reported TCP retransmissions. This provides a low downlink rate and queueing explanation consistent with the measured goodput. [802.11ac rate table](https://documentation.extremenetworks.com/WiNG/7.3.1/APSRG/GUID-558D4706-EE6A-4C94-9081-640DF65D3854.shtml)

The Scribe receiver recorded 3.38 Mbit/s for 2,664,320 bytes in that instrumented iperf3 run, despite the 8 MiB sender target. The previous two receiver-side runs reached at least 8 MiB at 3.38 and 3.40 Mbit/s. In reverse, the Android receiver recorded exactly 8 MiB at 74.70 Mbit/s. The subsequent 16 Mbit/s offered-load UDP probe triggered the original SSH heartbeat deadline after 229 successful responses. The test stopped, and a fresh TCP connection subsequently received the SSH banner at the original address. This series yielded no UDP goodput or new Wi-Fi Direct result.

## Android group on channel 6

The Android test owner requested 2437 MHz and reported that operating frequency after group creation. The production Scribe supervisor joined on `p2p0` (ifindex 30). A host route selected that interface. Its RX and TX counters increased by 9,072,424 and 9,287,901 bytes during the trial. The original channel-44 Wi-Fi SSH delivered 90 consecutive heartbeats (largest interval 1.436 s). The same session confirmed the original association and secondary-role cleanup on exit.

Both peers verified a 32-byte authenticated TCP exchange in each direction. QUIC attached in 157.4 ms. A single Pipe then carried 8,388,608 bytes in each direction simultaneously in 19.68 s (6.82 Mbit/s aggregate). Each receiver verified its sender's SHA-256.

| Sender | Payload SHA-256 |
| --- | --- |
| Android | `0967a66104758fcce501a1177bdfe178eafc979da3e822707c83923ba8e50083` |
| Kindle | `15c56b4bf6f8f6e9ec42a3611b1b3b7582808a3ee24c8a3fdaf4352f0bff118d` |

The frequency override came from a temporary Android test owner. The standard Android demo requests its original Wi-Fi frequency. Windows group-channel selection remains under the adapter's control.

## Read-only collection

From a shell with authorized SSH access, stream the collector into the device shell. OpenSSH executes the commands below without uploading a script file. The report contains module metadata, netdev names and types, supplicant socket paths and a narrow symbol list with addresses omitted.

```sh
ssh -T root@KINDLE 'sh -s' < scripts/inspect-kindle-wifi.sh > kindle-wifi-inventory.txt
```

Use the reported module paths to copy the two files over the same authenticated session. Compare local and reported SHA-256 values, then run `readelf -h -n -p .modinfo -sW -rW` on each ELF. Use `llvm-objdump -dr` with the offsets above to inspect the registration, teardown and mode callback call sites.
