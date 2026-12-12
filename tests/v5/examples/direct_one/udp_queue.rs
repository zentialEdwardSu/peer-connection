use peer_quic::UdpReceiveStats;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct KernelQueue {
    receive_bytes: u64,
    drops: Option<u64>,
}

pub(super) fn sample(inode: Option<u64>) -> Option<KernelQueue> {
    let inode = inode?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    for path in ["/proc/net/udp", "/proc/net/udp6"] {
        if let Some(queue) = std::fs::read_to_string(path)
            .ok()
            .and_then(|table| parse(&table, inode))
        {
            return Some(queue);
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let _ = inode;
    None
}

#[cfg(any(test, target_os = "linux", target_os = "android"))]
fn parse(table: &str, inode: u64) -> Option<KernelQueue> {
    table.lines().find_map(|row| {
        let mut fields = row.split_whitespace();
        let queues = fields.nth(4)?;
        if fields.nth(4)?.parse::<u64>().ok()? != inode {
            return None;
        }
        let receive = queues.split_once(':')?.1;
        Some(KernelQueue {
            receive_bytes: u64::from_str_radix(receive, 16).ok()?,
            drops: fields.nth(2).and_then(|value| value.parse().ok()),
        })
    })
}

fn drop_delta(before: Option<KernelQueue>, after: Option<KernelQueue>) -> Option<u64> {
    after?.drops?.checked_sub(before?.drops?)
}

pub(super) fn report(
    before_queue: Option<KernelQueue>,
    after_queue: Option<KernelQueue>,
    before: Option<UdpReceiveStats>,
    after: Option<UdpReceiveStats>,
) {
    println!(
        "QUIC_ENDPOINT_KERNEL rx_queue_before_bytes={:?} rx_queue_after_bytes={:?} drops_delta={:?}",
        before_queue.map(|queue| queue.receive_bytes),
        after_queue.map(|queue| queue.receive_bytes),
        drop_delta(before_queue, after_queue),
    );
    if let (Some(before), Some(after)) = (before, after) {
        let batches = after.batches.saturating_sub(before.batches);
        let entries = after.entries.saturating_sub(before.entries);
        let entries_per_batch = u32::try_from(entries)
            .ok()
            .zip(u32::try_from(batches).ok().filter(|batches| *batches > 0))
            .map(|(entries, batches)| f64::from(entries) / f64::from(batches));
        println!(
            "QUIC_ENDPOINT_RX batches={batches} entries={entries} entries_per_batch={entries_per_batch:?} gro_entries={} gro_datagrams={}",
            after.gro_entries.saturating_sub(before.gro_entries),
            after.gro_datagrams.saturating_sub(before.gro_datagrams),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socket_queues_are_matched_by_inode_for_both_address_families() {
        let udp = "  sl  local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode ref pointer drops
             12: 0100007F:A63E 00000000:0000 07 00000000:00000300 00:00000000 00000000 1000 0 42 2 0000000000000000 3";
        let udp6 = "  sl  local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode ref pointer drops
             12: 00000000000000000000000001000000:A63E 00000000000000000000000000000000:0000 07 00000000:00000400 00:00000000 00000000 1000 0 42 2 0000000000000000 8";
        let before = parse(udp, 42);
        let after = parse(udp6, 42);
        assert_eq!(before.unwrap().receive_bytes, 768);
        assert_eq!(after.unwrap().receive_bytes, 1024);
        assert_eq!(drop_delta(before, after), Some(5));
        assert_eq!(drop_delta(after, before), None);
        assert_eq!(parse(udp, 43), None);
        assert_eq!(parse(&udp.replace("00000300", "malformed"), 42), None);
        assert_eq!(
            drop_delta(parse(udp.trim_end_matches(" 3"), 42), after),
            None
        );
    }
}
