use std::{
    io,
    net::{Ipv4Addr, SocketAddrV4},
};

use socket2::{Domain, Protocol, Socket, Type};

const ECHO_LEN: usize = 16;

/// A nonblocking IPv4 echo probe bound to one interface and its gateway.
///
/// Replies must match the selected ingress interface, source and destination, and the
/// current request's identifier, sequence and random nonce.
pub struct Ipv4GatewayProbe {
    socket: Socket,
    source: Ipv4Addr,
    gateway: Ipv4Addr,
    interface_index: u32,
    id: [u8; 2],
    sequence: u16,
    pending: Option<[u8; ECHO_LEN]>,
}

impl Ipv4GatewayProbe {
    /// Open a raw ICMP socket restricted to the selected interface.
    ///
    /// # Errors
    /// Reports an invalid interface, missing raw socket permission, unavailable randomness,
    /// or a socket error.
    pub fn open(
        interface: &str,
        interface_index: u32,
        source: Ipv4Addr,
        gateway: Ipv4Addr,
    ) -> io::Result<Self> {
        if interface_index == 0
            || interface.is_empty()
            || interface.len() >= libc::IFNAMSIZ
            || interface.as_bytes().contains(&0)
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let socket = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::ICMPV4))?;
        socket.set_nonblocking(true)?;
        socket.bind_device(Some(interface.as_bytes()))?;
        os::enable_packet_info(&socket)?;
        socket.bind(&SocketAddrV4::new(source, 0).into())?;
        let mut id = [0; 2];
        fill_random(&mut id)?;
        Ok(Self {
            socket,
            source,
            gateway,
            interface_index,
            id,
            sequence: 0,
            pending: None,
        })
    }

    /// Send a new echo request to the selected gateway.
    ///
    /// # Errors
    /// Reports unavailable randomness or a failed send.
    pub fn send(&mut self) -> io::Result<()> {
        self.pending = None;
        self.sequence = self.sequence.wrapping_add(1);
        let request = request(self.id, self.sequence)?;
        let target = SocketAddrV4::new(self.gateway, 0);
        if self.socket.send_to(&request, &target.into())? != request.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        self.pending = Some(request);
        Ok(())
    }

    /// Check once for a reply matching the outstanding request.
    ///
    /// # Errors
    /// Reports a socket receive error. A missing, unrelated or incomplete packet yields false.
    pub fn poll_reply(&mut self) -> io::Result<bool> {
        let Some(request) = &self.pending else {
            return Ok(false);
        };
        let matched = os::recv_echo(
            &self.socket,
            self.source,
            self.interface_index,
            self.gateway,
            request,
        )?;
        if matched {
            self.pending = None;
        }
        Ok(matched)
    }
}

fn fill_random(bytes: &mut [u8]) -> io::Result<()> {
    getrandom::fill(bytes).map_err(|_| io::Error::other("echo randomness unavailable"))
}

fn request(id: [u8; 2], sequence: u16) -> io::Result<[u8; ECHO_LEN]> {
    let mut bytes = [0; ECHO_LEN];
    bytes[0] = 8;
    bytes[4..6].copy_from_slice(&id);
    bytes[6..8].copy_from_slice(&sequence.to_be_bytes());
    fill_random(&mut bytes[8..])?;
    let checksum = checksum(&bytes);
    bytes[2..4].copy_from_slice(&checksum.to_be_bytes());
    Ok(bytes)
}

fn checksum(bytes: &[u8; ECHO_LEN]) -> u16 {
    let total = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|word| u32::from(u16::from_be_bytes(*word)))
        .sum::<u32>();
    let folded = (total & 0xffff) + (total >> 16);
    !u16::try_from((folded & 0xffff) + (folded >> 16)).expect("folded checksum")
}

fn valid_echo(packet: &[u8], local: Ipv4Addr, gateway: Ipv4Addr, request: &[u8; ECHO_LEN]) -> bool {
    if packet.len() < 20
        || packet[0] >> 4 != 4
        || packet[9] != 1
        || packet[12..16] != gateway.octets()
        || packet[16..20] != local.octets()
        || usize::from(u16::from_be_bytes([packet[2], packet[3]])) != packet.len()
        || u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff != 0
    {
        return false;
    }
    let header = usize::from(packet[0] & 0x0f) * 4;
    let Some(echo) = (header >= 20)
        .then(|| packet.get(header..))
        .flatten()
        .and_then(|bytes| <&[u8; ECHO_LEN]>::try_from(bytes).ok())
    else {
        return false;
    };
    echo[0] == 0 && echo[1] == 0 && checksum(echo) == 0 && echo[4..] == request[4..]
}

#[allow(unsafe_code)]
mod os {
    use std::{
        io,
        mem::{MaybeUninit, size_of, size_of_val},
        net::Ipv4Addr,
        os::fd::AsRawFd,
    };

    use socket2::Socket;

    use super::{ECHO_LEN, valid_echo};

    pub(super) fn enable_packet_info(socket: &Socket) -> io::Result<()> {
        let value = 1_i32;
        let length = libc::socklen_t::try_from(size_of::<i32>()).expect("small socket option");
        // SAFETY: IP_PKTINFO accepts a pointer to an initialized 32-bit integer.
        let result = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_IP,
                libc::IP_PKTINFO,
                std::ptr::from_ref(&value).cast(),
                length,
            )
        };
        if result == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    pub(super) fn recv_echo(
        socket: &Socket,
        source: Ipv4Addr,
        interface_index: u32,
        gateway: Ipv4Addr,
        request: &[u8; ECHO_LEN],
    ) -> io::Result<bool> {
        let mut bytes = [0_u8; 60 + ECHO_LEN];
        let mut data = libc::iovec {
            iov_base: bytes.as_mut_ptr().cast(),
            iov_len: bytes.len(),
        };
        let mut control = [MaybeUninit::<libc::cmsghdr>::uninit(); 4];
        // SAFETY: Zero initializes the optional pointers, lengths and flags in this C descriptor.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &raw mut data;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = ancillary_capacity(size_of_val(&control));
        // SAFETY: The descriptor points to live, writable packet and aligned ancillary buffers.
        let received = unsafe { libc::recvmsg(socket.as_raw_fd(), &raw mut msg, 0) };
        if received < 0 {
            let error = io::Error::last_os_error();
            return match error.kind() {
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => Ok(false),
                _ => Err(error),
            };
        }
        if msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
            return Ok(false);
        }
        let received = usize::try_from(received).map_err(io::Error::other)?;
        if !bytes
            .get(..received)
            .is_some_and(|packet| valid_echo(packet, source, gateway, request))
        {
            return Ok(false);
        }
        // SAFETY: recvmsg returned without truncation. Walk the kernel's ancillary data
        // with the matching C macros and read only a complete IP_PKTINFO value.
        unsafe {
            let mut header = libc::CMSG_FIRSTHDR(&raw const msg);
            while !header.is_null() {
                if (*header).cmsg_level == libc::IPPROTO_IP
                    && (*header).cmsg_type == libc::IP_PKTINFO
                    && (*header).cmsg_len as u64
                        >= u64::from(libc::CMSG_LEN(
                            u32::try_from(size_of::<libc::in_pktinfo>())
                                .expect("small C structure"),
                        ))
                {
                    let info = libc::CMSG_DATA(header)
                        .cast::<libc::in_pktinfo>()
                        .read_unaligned();
                    return Ok(u32::try_from(info.ipi_ifindex) == Ok(interface_index)
                        && info.ipi_addr.s_addr.to_ne_bytes() == source.octets());
                }
                header = libc::CMSG_NXTHDR(&raw const msg, header);
            }
        }
        Ok(false)
    }

    fn ancillary_capacity<T: TryFrom<usize>>(len: usize) -> T {
        T::try_from(len).ok().expect("small ancillary buffer")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn echoes_bind_route_header_id_sequence_and_nonce() {
        let local = Ipv4Addr::new(192, 168, 1, 7);
        let gateway = Ipv4Addr::new(192, 168, 1, 1);
        let request = request([71, 90], 111).unwrap();
        let mut echo = request;
        echo[0..4].fill(0);
        let crc = checksum(&echo);
        echo[2..4].copy_from_slice(&crc.to_be_bytes());
        let mut packet = [0_u8; 36];
        packet[0] = 0x45;
        packet[3] = 36;
        packet[9] = 1;
        packet[12..16].copy_from_slice(&gateway.octets());
        packet[16..20].copy_from_slice(&local.octets());
        packet[20..].copy_from_slice(&echo);
        assert!(valid_echo(&packet, local, gateway, &request));
        assert!(!valid_echo(&packet, gateway, local, &request));
        assert!(!valid_echo(&packet[..35], local, gateway, &request));
        for position in [4, 6, 8] {
            let mut wrong = echo;
            wrong[position] ^= 1;
            wrong[2..4].fill(0);
            let crc = checksum(&wrong);
            wrong[2..4].copy_from_slice(&crc.to_be_bytes());
            packet[20..].copy_from_slice(&wrong);
            assert!(!valid_echo(&packet, local, gateway, &request));
        }
    }
}
