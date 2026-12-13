use super::{
    JByteArray, JClass, JNIEnv, JObject, JString, Resource, as_u64, bytes, entry, executor,
    invalid, jint, jlong, lookup, message, open_ble, read_byte_range, string, with_ble_progress,
};
use peer_platform::{BleDriver, BleGeneration, LeaseLoss, LocalInterfaceLease, PathKind, Socket};
use peer_runtime::{
    PeerRuntime,
    bootstrap::{
        handoff::LanScope,
        production::{self, Mtu, P2p, Pair, Resume, SpakeInvitation, Verification},
    },
};
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4, TcpListener, UdpSocket};
use std::{
    io,
    path::Path,
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

pub(super) struct LanLease {
    pub(super) source: Ipv4Addr,
    pub(super) index: u32,
    pub(super) network: u64,
    pub(super) loss: LeaseLoss,
}

impl LanLease {
    fn socket(&self, port: u16, kind: crate::sockets::Kind) -> io::Result<Socket> {
        if self.loss.is_lost() {
            return Err(io::ErrorKind::NotConnected.into());
        }
        let socket =
            crate::sockets::bound(self.local_addr(), self.index, self.network, port, kind)?;
        if self.loss.is_lost() {
            return Err(io::ErrorKind::NotConnected.into());
        }
        Ok(socket)
    }
}

impl LocalInterfaceLease for LanLease {
    fn path_kind(&self) -> PathKind {
        PathKind::Lan
    }
    fn local_addr(&self) -> IpAddr {
        self.source.into()
    }
    fn interface_index(&self) -> u32 {
        self.index
    }
    fn lease_id(&self) -> Option<u64> {
        Some(self.network)
    }
    fn loss(&self) -> &LeaseLoss {
        &self.loss
    }
    fn tcp_socket(&self) -> io::Result<Socket> {
        self.socket(0, crate::sockets::Kind::Stream)
    }
    fn tcp_listener(&self, port: u16) -> io::Result<TcpListener> {
        let socket = self.socket(port, crate::sockets::Kind::Listener)?;
        socket.listen(128)?;
        Ok(socket.into())
    }
    fn udp_socket(&self, port: u16) -> io::Result<UdpSocket> {
        self.socket(port, crate::sockets::Kind::Datagram)
            .map(Into::into)
    }
    fn close(&self) -> io::Result<()> {
        self.loss.mark_lost();
        Ok(())
    }
}

jni!(
    Java_com_betterhv_peer_android_BleHandoffBridge_openP2p(
        adapter: JObject<'_>,
        role_flags: jint,
    ) -> jlong,
    0,
    |env| {
        if !matches!(role_flags, 1 | 2 | 8 | 10) {
            return Err(invalid("invalid diagnostic P2P role").into());
        }
        open_ble(env, &adapter, 4 | role_flags, true)
    }
);

jni!(
    Java_com_betterhv_peer_android_BleHandoffBridge_bleHandoffLanLost(handle: jlong) -> (),
    (),
    |_env| {
        if let Ok((_, Resource::Ble(ble))) = lookup(handle) {
            ble.lan_loss.mark_lost();
        }
        Ok(())
    }
);

jni!(
    Java_com_betterhv_peer_android_BleHandoffBridge_bleHandoff(
        handle: jlong,
        generation: jlong,
        directory: JString<'_>,
        input: JByteArray<'_>,
        source: JByteArray<'_>,
        prefix: jint,
        index: jint,
        network: jlong,
        settings: JString<'_>,
        progress: JObject<'_>,
    ) -> (),
    (),
    |env| {
        let Resource::Ble(ble) = lookup(handle)?.1 else {
            return Err(invalid("LAN handoff requires a BLE diagnostic handle").into());
        };
        let _operation = ble
            .diagnostic
            .try_lock()
            .map_err(|_| message("BLE diagnostic already running"))?;
        let generation = u64::try_from(generation)
            .ok()
            .filter(|n| *n > 0)
            .ok_or_else(|| invalid("invalid BLE generation"))?;
        let directory = string(env, &directory)?;
        let settings = Settings::parse(&string(env, &settings)?)?;
        let unavailable = progress.is_null() || ble.lan_loss.is_lost();
        match settings.route {
            HandoffRoute::Lan if network == 0 || index <= 0 || unavailable => {
                return Err(invalid("missing active Android Wi-Fi lease").into());
            }
            HandoffRoute::P2p if unavailable => {
                return Err(invalid("missing active Android P2P handoff context").into());
            }
            HandoffRoute::Lan | HandoffRoute::P2p => {}
        }
        let pairing_code = if matches!(settings.mode, HandoffMode::Pair | HandoffMode::LanPair) {
            let mut code = Zeroizing::new([0; 6]);
            if env.get_array_length(&input).map_err(message)? != 6 {
                return Err(invalid("expected a six-digit pairing code").into());
            }
            read_byte_range(env, &input, 0, &mut code[..]).map_err(message)?;
            if !code.iter().all(u8::is_ascii_digit) {
                return Err(invalid("expected a six-digit pairing code").into());
            }
            Some(code)
        } else {
            None
        };
        let peer = if pairing_code.is_none() {
            Some(
                bytes(env, &input, 32)?
                    .try_into()
                    .map_err(|_| invalid("expected a PeerId"))?,
            )
        } else {
            None
        };
        let runtime = PeerRuntime::open_protected(Path::new(&directory), &*ble.platform)?;
        if settings.route == HandoffRoute::P2p {
            let executor = executor()?;
            return with_ble_progress(env, &progress, |report| {
                let p2p = P2p {
                    driver: Arc::new(ble.platform.wireless()),
                    port: settings.responder.then_some(settings.port),
                    client_mode: None,
                    preferred_frequency_mhz: None,
                    udp_unavailable: settings.no_udp,
                    wrong_credentials: false,
                };
                let timeout = Duration::from_millis(settings.timeout);
                let deadline = Instant::now() + timeout;
                let state = ble.clone();
                let cancelled = Arc::new(move || {
                    state.closed.load(Ordering::Acquire) || state.lan_loss.is_lost()
                });
                let mut progress = |line: &str| report(line.to_owned());
                let bytes = settings.mib * 1024 * 1024;
                let verified = if let Some(code) = pairing_code {
                    let code = std::str::from_utf8(&code[..])
                        .map_err(|_| invalid("invalid private invitation"))?;
                    let invitation = SpakeInvitation::new(code, timeout)
                        .map_err(|_| invalid("invalid private invitation"))?;
                    production::verify_p2p_pair(
                        executor,
                        &runtime,
                        Pair {
                            ble: &*ble.platform,
                            generation: BleGeneration(generation),
                            mtu: settings.mtu,
                            invitation,
                            deadline,
                            cancelled,
                        },
                        &p2p,
                        bytes,
                        &mut progress,
                    )
                } else {
                    production::verify_p2p_resume(
                        executor,
                        &runtime,
                        &Resume {
                            ble: &*ble.platform,
                            generation: BleGeneration(generation),
                            mtu: settings.mtu,
                            peer: peer.ok_or_else(|| invalid("expected a PeerId"))?,
                            deadline,
                            cancelled: &*cancelled,
                        },
                        &p2p,
                        bytes,
                        &mut progress,
                    )
                };
                let verified = match verified {
                    Ok(value) => value,
                    Err(error) => {
                        let reason = match error {
                            peer_runtime::Error::UntrustedPeer => "untrusted_or_revoked",
                            peer_runtime::Error::Timeout => "deadline",
                            peer_runtime::Error::Io(ref e) => match e.kind() {
                                io::ErrorKind::TimedOut => "deadline",
                                io::ErrorKind::PermissionDenied => "authentication_or_policy",
                                io::ErrorKind::NotConnected => "lease_lost_or_cancelled",
                                io::ErrorKind::Unsupported => "wireless_or_frequency_unavailable",
                                _ => "wireless_or_ble",
                            },
                            _ => "route_or_transfer",
                        };
                        report(format!(
                            "result=fail mode=ble-handoff route=p2p reason={reason}"
                        ))?;
                        return Err(message("Wi-Fi Direct handoff stopped"));
                    }
                };
                if settings.mode == HandoffMode::Pair {
                    report(format!(
                        "pair=complete exporter_proof=true pins_confirmed=true local_peer_id={} remote_peer_id={}",
                        peer_hex(runtime.peer_id()),
                        peer_hex(verified.peer_id()),
                    ))?;
                }
                report(verified.to_string())
            });
        }
        let ip: [u8; 4] = bytes(env, &source, 4)?
            .try_into()
            .map_err(|_| invalid("expected LAN IPv4 source"))?;
        let runtime = runtime.on_local_interface(Arc::new(LanLease {
            source: ip.into(),
            index: u32::try_from(index)?,
            network: as_u64(network),
            loss: ble.lan_loss.clone(),
        }))?;
        let lan = LanScope::new(runtime, u8::try_from(prefix)?)?;
        let executor = executor()?;
        with_ble_progress(env, &progress, |report| {
            let cancelled = || ble.closed.load(Ordering::Acquire) || ble.lan_loss.is_lost();
            if let Some(code) = pairing_code {
                if settings.mode == HandoffMode::Pair {
                    let code = std::str::from_utf8(&code[..])
                        .map_err(|_| invalid("expected a six-digit pairing code"))?;
                    let timeout = Duration::from_millis(settings.timeout);
                    let invitation = SpakeInvitation::new(code, timeout)
                        .map_err(|_| invalid("invalid private invitation"))?;
                    let state = ble.clone();
                    let pair = Pair {
                        ble: &*ble.platform,
                        generation: BleGeneration(generation),
                        mtu: settings.mtu,
                        invitation,
                        deadline: Instant::now() + timeout,
                        cancelled: Arc::new(move || {
                            state.closed.load(Ordering::Acquire) || state.lan_loss.is_lost()
                        }),
                    };
                    let Ok(verified) = production::verify_pair(
                        executor,
                        &lan,
                        pair,
                        settings.responder.then_some(settings.port),
                        settings.mib * 1024 * 1024,
                        &mut |line| report(line.to_owned()),
                    ) else {
                        report(
                            "result=fail mode=pair reason=authentication_route_or_storage".into(),
                        )?;
                        return Err(message("first BLE pairing stopped"));
                    };
                    report(format!(
                        "pair=complete exporter_proof=true pins_confirmed=true local_peer_id={} remote_peer_id={}",
                        peer_hex(lan.runtime().peer_id()),
                        peer_hex(verified.peer_id()),
                    ))?;
                    return report(verified.to_string());
                }
                let remote = settings
                    .remote
                    .ok_or_else(|| invalid("LAN pairing requires a host"))?;
                lan.check_destination(remote)
                    .map_err(|_| invalid("pairing host is outside the selected LAN"))?;
                let code = std::str::from_utf8(&code[..])
                    .map_err(|_| invalid("expected a six-digit pairing code"))?;
                let runtime = lan.runtime();
                let client = runtime.client();
                let session = executor
                    .block_on(async {
                        tokio::time::timeout(
                            Duration::from_millis(settings.timeout),
                            client.pair(remote.into(), code),
                        )
                        .await
                    })
                    .map_err(|_| message("LAN pairing timed out"))?
                    .map_err(|_| message("LAN pairing failed"))?;
                let remote_peer = session.peer_id();
                session.close();
                return report(format!(
                    "lan_pair=complete local_peer_id={} remote_peer_id={}",
                    peer_hex(runtime.peer_id()),
                    peer_hex(remote_peer)
                ));
            }
            let peer = peer.ok_or_else(|| invalid("expected a PeerId"))?;
            if settings.mode == HandoffMode::Revoke {
                if cancelled() {
                    return Err(message("LAN revocation cancelled"));
                }
                let changed = executor
                    .block_on(lan.runtime().revoke(peer))
                    .map_err(|_| message("LAN revocation failed"))?;
                return report(format!("revoke=complete changed={changed}"));
            }
            if settings.mode == HandoffMode::Provision {
                let outcome = executor.block_on(async {
                    let operation = async {
                        if let Some(remote) = settings.remote {
                            lan.check_destination(remote)?;
                            lan.runtime().client().provision_ble_psk(remote.into(), peer).await
                        } else {
                            let armed = lan.runtime().arm_ble_provisioning(
                                SocketAddrV4::new(lan.source(), settings.port).into(), peer
                            ).await?;
                            report(format!("provision=armed listening={}", armed.local_addr()?))?;
                            armed.provision().await
                        }
                    };
                    tokio::select! {
                        biased;
                        () = async {
                            while !cancelled() { tokio::time::sleep(Duration::from_millis(25)).await; }
                        } => Err(peer_runtime::Error::Disconnected),
                        result = tokio::time::timeout(Duration::from_millis(settings.timeout), operation) =>
                            result.map_err(|_| peer_runtime::Error::Timeout)?,
                    }
                });
                report(
                    if outcome.is_ok() {
                        "provision=complete"
                    } else {
                        "provision=incomplete retry_both=true"
                    }
                    .into(),
                )?;
                return outcome.map_err(|_| message("BLE PSK provisioning stopped"));
            }
            let resume = Resume {
                ble: &*ble.platform,
                generation: BleGeneration(generation),
                mtu: settings.mtu,
                peer,
                deadline: Instant::now() + Duration::from_millis(settings.timeout),
                cancelled: &cancelled,
            };
            let scenario = if settings.responder {
                Verification::Peripheral {
                    port: settings.port,
                    warm: settings.warm,
                    udp_unavailable: settings.no_udp,
                }
            } else {
                Verification::Central {
                    warm: settings.remote,
                }
            };
            match production::verify(
                executor,
                &lan,
                &resume,
                scenario,
                settings.mib * 1024 * 1024,
                &mut |line| report(line.to_owned()),
            ) {
                Ok(verified) => report(verified.to_string()),
                Err(error) => {
                    let reason = match error {
                        peer_runtime::Error::Io(ref e)
                            if e.kind() == io::ErrorKind::Unsupported
                                && !ble.platform.supports_confirmed_stop() =>
                        {
                            "confirmed_ble_stop_required"
                        }
                        peer_runtime::Error::UntrustedPeer => "untrusted_or_revoked",
                        peer_runtime::Error::Timeout => "deadline",
                        peer_runtime::Error::Io(ref e)
                            if e.kind() == io::ErrorKind::PermissionDenied =>
                        {
                            "authentication_or_policy"
                        }
                        peer_runtime::Error::Io(ref e) if e.kind() == io::ErrorKind::TimedOut => {
                            "deadline"
                        }
                        _ => "ble_route_or_transfer",
                    };
                    report(format!("result=fail mode=ble-handoff reason={reason}"))?;
                    Err(message("LAN handoff verification stopped"))
                }
            }
        })
    }
);

fn peer_hex(peer: [u8; 32]) -> String {
    use std::fmt::Write as _;
    let mut hex = String::with_capacity(64);
    for byte in peer {
        write!(hex, "{byte:02x}").expect("writing to a string");
    }
    hex
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HandoffMode {
    Pair,
    Provision,
    Resume,
    LanPair,
    Revoke,
}

#[derive(PartialEq, Eq)]
enum HandoffRoute {
    Lan,
    P2p,
}

struct Settings {
    mode: HandoffMode,
    responder: bool,
    route: HandoffRoute,
    remote: Option<SocketAddrV4>,
    port: u16,
    warm: bool,
    no_udp: bool,
    mtu: Mtu,
    mib: u64,
    timeout: u64,
}

impl Settings {
    fn parse(input: &str) -> io::Result<Self> {
        let parse = || {
            if input.len() > 128 {
                return None;
            }
            let mut parts = input.split_ascii_whitespace();
            let mode = match parts.next()? {
                "pair" => HandoffMode::Pair,
                "provision" => HandoffMode::Provision,
                "resume" => HandoffMode::Resume,
                "lan_pair" => HandoffMode::LanPair,
                "revoke" => HandoffMode::Revoke,
                _ => return None,
            };
            let responder = match parts.next()? {
                "peripheral" => true,
                "central" => false,
                _ => return None,
            };
            let remote: Option<SocketAddrV4> = match parts.next()? {
                "-" => None,
                value => Some(value.parse().ok()?),
            };
            let port = parts.next()?.parse().ok()?;
            let warm = parts.next()?.parse().ok()?;
            let no_udp = parts.next()?.parse().ok()?;
            let mtu = match parts.next()? {
                "0" => Mtu::Negotiated,
                "23" => Mtu::Force23,
                "247" => Mtu::Cap247,
                _ => return None,
            };
            let mib = parts
                .next()?
                .parse()
                .ok()
                .filter(|n| matches!(n, 8 | 100))?;
            let timeout = parts
                .next()?
                .parse()
                .ok()
                .filter(|n| (100..=120_000).contains(n))?;
            let route = match parts.next() {
                None | Some("lan") => HandoffRoute::Lan,
                Some("p2p") if matches!(mode, HandoffMode::Pair | HandoffMode::Resume) && !warm => {
                    HandoffRoute::P2p
                }
                _ => return None,
            };
            let requires_host = match mode {
                HandoffMode::Provision => !responder,
                HandoffMode::Resume => !responder && warm,
                HandoffMode::LanPair => true,
                HandoffMode::Pair | HandoffMode::Revoke => false,
            };
            if parts.next().is_some()
                || requires_host != remote.is_some()
                || remote.is_some_and(|addr| addr.port() == 0)
                || (mode == HandoffMode::LanPair && responder)
                || (port != 0 && (!responder || mode == HandoffMode::Revoke))
                || (warm && mode != HandoffMode::Resume)
                || (no_udp && (!responder || mode != HandoffMode::Resume))
            {
                return None;
            }
            Some(Self {
                mode,
                responder,
                route,
                remote,
                port,
                warm,
                no_udp,
                mtu,
                mib,
                timeout,
            })
        };
        parse().ok_or_else(|| invalid("invalid BLE handoff settings"))
    }
}

#[cfg(test)]
mod tests {
    use super::Settings;

    #[test]
    fn rejects_unarmed_endpoint_overrides_and_invalid_options() {
        assert!(Settings::parse("resume central - 0 false false 247 100 90000").is_ok());
        assert!(
            Settings::parse("provision central 192.168.1.1:18080 0 false false 0 8 90000").is_ok()
        );
        assert!(
            Settings::parse("resume central 192.168.1.1:18080 0 false false 23 8 90000").is_err()
        );
        assert!(Settings::parse("resume peripheral - 18080 false true 247 8 90000").is_ok());
        assert!(
            Settings::parse("resume peripheral - 0 false false 247 8 90000 unexpected").is_err()
        );
    }

    #[test]
    fn p2p_only_accepts_cold_pair_and_resume() {
        assert!(Settings::parse("pair peripheral - 0 false false 247 8 90000 p2p").is_ok());
        assert!(Settings::parse("resume central - 0 false false 247 100 120000 p2p").is_ok());
        assert!(Settings::parse("revoke central - 0 false false 247 8 90000 p2p").is_err());
        assert!(
            Settings::parse("resume central 192.168.1.20:80 0 true false 247 8 90000 p2p").is_err()
        );
    }

    #[test]
    fn diagnostic_pair_and_revoke_allow_only_their_lan_arguments() {
        assert!(
            Settings::parse("lan_pair central 192.168.1.20:18080 0 false false 0 8 90000").is_ok()
        );
        assert!(Settings::parse("lan_pair central - 0 false false 0 8 90000").is_err());
        assert!(
            Settings::parse("lan_pair peripheral 192.168.1.20:18080 0 false false 0 8 90000")
                .is_err()
        );
        assert!(
            Settings::parse("lan_pair central 192.168.1.20:0 0 false false 0 8 90000").is_err()
        );
        assert!(Settings::parse("revoke central - 0 false false 0 8 90000").is_ok());
        assert!(
            Settings::parse("revoke central 192.168.1.20:18080 0 false false 0 8 90000").is_err()
        );
        assert!(Settings::parse("revoke peripheral - 18080 false false 0 8 90000").is_err());
    }
}
