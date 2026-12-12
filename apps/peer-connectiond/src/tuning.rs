//! Daemon transport overrides for repeatable on-device measurements.
use peer_runtime::{PeerRuntime, SuiteOrder, TlsPolicy};
use std::env;

fn setting(name: &str) -> Result<Option<String>, &'static str> {
    match env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(env::VarError::NotPresent) => Ok(None),
        Err(env::VarError::NotUnicode(_)) => Err("invalid transport setting"),
    }
}

pub(crate) fn configure(runtime: PeerRuntime, compact: bool) -> Result<PeerRuntime, &'static str> {
    let runtime = match setting("PEER_TLS_ORDER")?.as_deref() {
        None => runtime,
        Some(value) => {
            let policy = match value {
                "architecture" => TlsPolicy::default(),
                "baseline" => TlsPolicy {
                    order: SuiteOrder::Baseline,
                    prefer_server: false,
                },
                _ => return Err("PEER_TLS_ORDER must be architecture or baseline"),
            };
            runtime
                .with_tls_policy(policy)
                .map_err(|_| "cannot configure TLS")?
        }
    };
    #[cfg(feature = "quic")]
    {
        use peer_runtime::{QuicConfig, UdpBackend};
        let mut config = QuicConfig::local(compact);
        config.udp_backend = match setting("PEER_QUIC_UDP")?.as_deref() {
            None | Some("auto") => UdpBackend::Auto,
            Some("native") => UdpBackend::Native,
            Some("plain") => UdpBackend::Plain,
            _ => return Err("PEER_QUIC_UDP must be auto, native or plain"),
        };
        if let Some(size) = kib("PEER_QUIC_STREAM_KIB", &[128, 256, 512, 1024])? {
            config.stream_window = size;
        }
        if let Some(size) = kib("PEER_QUIC_RECV_KIB", &[1024, 2048, 4096])? {
            config.receive_window = Some(size);
        }
        if let Some(size) = kib("PEER_QUIC_SEND_KIB", &[1024, 2048, 4096])? {
            config.send_window = Some(size);
        }
        let receive = kib("PEER_UDP_RECV_BUFFER_KIB", &[0, 1024, 2048])?;
        let send = kib("PEER_UDP_SEND_BUFFER_KIB", &[0, 1024, 2048])?;
        let both = if receive.is_none() || send.is_none() {
            kib("PEER_UDP_BUFFER_KIB", &[0, 1024, 2048])?
        } else {
            None
        };
        if let Some(size) = receive.or(both) {
            config.udp_buffers.receive = (size > 0).then_some(size as usize);
        }
        if let Some(size) = send.or(both) {
            config.udp_buffers.send = (size > 0).then_some(size as usize);
        }
        Ok(runtime.with_quic_config(config))
    }
    #[cfg(not(feature = "quic"))]
    {
        let _ = compact;
        Ok(runtime)
    }
}

#[cfg(feature = "quic")]
fn kib(name: &'static str, allowed: &[u32]) -> Result<Option<u32>, &'static str> {
    setting(name)?
        .map(|value| {
            value
                .parse::<u32>()
                .ok()
                .filter(|n| allowed.contains(n))
                .map(|n| n * 1024)
                .ok_or(name)
        })
        .transpose()
}

#[cfg(feature = "quic")]
fn buffer_stats(report: peer_runtime::UdpBufferReport) -> serde_json::Value {
    serde_json::json!({
        "before": report.before,
        "target": report.target,
        "effective": report.effective,
        "force": report.force_attempted,
        "force_errno": report.force_errno,
        "set_errno": report.set_errno,
        "read_errno": report.read_errno,
    })
}

#[cfg(feature = "quic")]
pub(crate) fn stats(peer: &peer_runtime::ConnectedPeer) -> Option<serde_json::Value> {
    let udp = peer.quic_udp_report()?;
    let stats = peer.quic_stats()?;
    let receive = peer.quic_udp_receive_stats()?;
    let path = stats.path;
    Some(serde_json::json!({
        "backend": match udp.backend {
            peer_runtime::UdpBackend::Native => "native",
            peer_runtime::UdpBackend::Plain => "plain",
            peer_runtime::UdpBackend::Auto => "auto",
        },
        "fallback_errno": udp.fallback_errno,
        "inode": udp.inode,
        "receive_buffer": buffer_stats(udp.receive),
        "send_buffer": buffer_stats(udp.send),
        "rx_datagrams": stats.udp_rx.datagrams,
        "rx_bytes": stats.udp_rx.bytes,
        "rx_ios": stats.udp_rx.ios,
        "endpoint_udp_rx_batches": receive.batches,
        "endpoint_udp_rx_entries": receive.entries,
        "endpoint_udp_rx_gro_entries": receive.gro_entries,
        "endpoint_udp_rx_gro_datagrams": receive.gro_datagrams,
        "tx_datagrams": stats.udp_tx.datagrams,
        "tx_bytes": stats.udp_tx.bytes,
        "tx_ios": stats.udp_tx.ios,
        "ios_scope": "quinn_connection",
        "rtt_us": path.rtt.as_micros(),
        "cwnd_bytes": path.cwnd,
        "mtu": path.current_mtu,
        "sent_packets": path.sent_packets,
        "lost_packets": path.lost_packets,
        "congestion_events": path.congestion_events,
    }))
}
