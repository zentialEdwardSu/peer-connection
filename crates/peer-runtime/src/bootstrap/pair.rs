use std::{io, time::Instant};

use peer_proto::bootstrap::{Record, RecordKind};
use peer_security::bootstrap::{
    BootstrapError, BootstrapHello, BootstrapRole, SpakeConfirmation, SpakeExchange,
};

use super::{
    SecureBootstrap,
    ble::{RecordLink, invalid},
    decode_handshake,
};

#[cfg(test)]
pub(super) fn exchange(
    link: &mut RecordLink<'_, '_>,
    deadline: Instant,
    role: BootstrapRole,
    capabilities: u16,
    start: impl FnOnce(BootstrapHello, BootstrapHello) -> Result<SpakeExchange, BootstrapError>,
) -> io::Result<SecureBootstrap> {
    let (local, remote) = hello(link, deadline, role, capabilities, None)?;
    finish(
        link,
        deadline,
        role,
        start(local, remote).map_err(rejected)?,
        None,
    )
}

pub(super) fn hello(
    link: &mut RecordLink<'_, '_>,
    deadline: Instant,
    role: BootstrapRole,
    capabilities: u16,
    first: Option<Record>,
) -> io::Result<(BootstrapHello, BootstrapHello)> {
    let local = BootstrapHello::generate(capabilities).map_err(rejected)?;
    let initiator = role == BootstrapRole::Initiator;
    if initiator {
        link.send_flight(RecordKind::PairHelloA, &local.encode(), deadline)?;
    }
    let kind = if initiator {
        RecordKind::PairHelloB
    } else {
        RecordKind::PairHelloA
    };
    let payload = if let Some(record) = first {
        decode_handshake(kind, &record)
            .map_err(|_| invalid("unexpected secure BLE handshake flight"))?;
        record.payload
    } else {
        link.receive_flight(kind, deadline)?
    };
    let remote = BootstrapHello::decode(&payload).map_err(rejected)?;
    if remote.capabilities() != capabilities {
        return Err(invalid("unexpected secure BLE pairing capabilities"));
    }
    if !initiator {
        link.send_flight(RecordKind::PairHelloB, &local.encode(), deadline)?;
    }
    Ok((local, remote))
}

pub(super) fn finish(
    link: &mut RecordLink<'_, '_>,
    deadline: Instant,
    role: BootstrapRole,
    spake: SpakeExchange,
    point: Option<Vec<u8>>,
) -> io::Result<SecureBootstrap> {
    let initiator = role == BootstrapRole::Initiator;
    if initiator {
        link.send_flight(
            RecordKind::SpakePointA,
            spake.point().map_err(rejected)?,
            deadline,
        )?;
    }
    let kind = if initiator {
        RecordKind::SpakePointB
    } else {
        RecordKind::SpakePointA
    };
    let point = match point {
        Some(point) => point,
        None => link.receive_flight(kind, deadline)?,
    };
    if !initiator {
        link.send_flight(
            RecordKind::SpakePointB,
            spake.point().map_err(rejected)?,
            deadline,
        )?;
    }
    let channel = match spake.receive(&point).map_err(rejected)? {
        SpakeConfirmation::Initiator(confirmation) => {
            let (tag, waiting) = confirmation.send().map_err(rejected)?;
            link.send_flight(RecordKind::ConfirmA, &tag, deadline)?;
            let remote = link.receive_flight(RecordKind::ConfirmB, deadline)?;
            waiting.receive(&remote).map_err(rejected)?
        }
        SpakeConfirmation::Responder(confirmation) => {
            let remote = link.receive_flight(RecordKind::ConfirmA, deadline)?;
            let (tag, channel) = confirmation.receive(&remote).map_err(rejected)?;
            link.send_flight(RecordKind::ConfirmB, &tag, deadline)?;
            channel
        }
    };
    Ok(SecureBootstrap::new(channel))
}

fn rejected(_: BootstrapError) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "secure BLE pairing authentication failed",
    )
}
