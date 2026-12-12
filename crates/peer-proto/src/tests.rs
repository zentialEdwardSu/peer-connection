use super::*;

const REQUEST_ID: u64 = 0x0102_0304_0506_0708;
const PING: [u8; 19] = [
    0x00, 0x00, 0x00, 0x0F, 0x05, 0x00, 0x00, 0x01, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    0xCA, 0xFE, 0x42,
];
const PONG: [u8; 19] = [
    0x00, 0x00, 0x00, 0x0F, 0x05, 0x00, 0x00, 0x02, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    0xCA, 0xFE, 0x42,
];

fn vector_frame(message_type: MessageType) -> Frame {
    Frame::new(message_type, REQUEST_ID, vec![0xCA, 0xFE, 0x42]).unwrap()
}

#[test]
fn encodes_and_decodes_complete_hex_vectors() {
    for (message_type, wire) in [(MessageType::Ping, PING), (MessageType::Pong, PONG)] {
        let frame = vector_frame(message_type);
        assert_eq!(frame.encode(), wire);

        let mut decoder = Decoder::new();
        let mut input = wire.as_slice();
        assert_eq!(decoder.decode(&mut input), Ok(Some(frame)));
        assert_eq!(input, []);
        assert_eq!(decoder.finish(), Ok(()));
    }
}

#[test]
fn decodes_one_byte_at_a_time() {
    let mut decoder = Decoder::new();
    for byte in &PING[..PING.len() - 1] {
        let mut input = std::slice::from_ref(byte);
        assert_eq!(decoder.decode(&mut input), Ok(None));
        assert_eq!(input, []);
    }
    let mut input = &PING[PING.len() - 1..];
    assert_eq!(
        decoder.decode(&mut input),
        Ok(Some(vector_frame(MessageType::Ping)))
    );
    assert_eq!(input, []);
    assert_eq!(decoder.finish(), Ok(()));
}

#[test]
fn decodes_coalesced_frames_in_order() {
    let wire = [PING, PONG].concat();
    let mut input = wire.as_slice();
    let mut decoder = Decoder::new();
    assert_eq!(
        decoder.decode(&mut input),
        Ok(Some(vector_frame(MessageType::Ping)))
    );
    assert_eq!(input, PONG);
    assert_eq!(
        decoder.decode(&mut input),
        Ok(Some(vector_frame(MessageType::Pong)))
    );
    assert_eq!(input, []);
    assert_eq!(decoder.finish(), Ok(()));
}

#[test]
fn eof_rejects_every_partial_prefix_header_and_payload() {
    assert_eq!(Decoder::new().finish(), Ok(()));
    for end in 1..PING.len() {
        let mut input = &PING[..end];
        let mut decoder = Decoder::new();
        assert_eq!(decoder.decode(&mut input), Ok(None), "length {end}");
        assert_eq!(input, []);
        assert_eq!(
            decoder.finish(),
            Err(FrameError::TruncatedFrame),
            "length {end}"
        );
    }
}

#[test]
fn rejects_invalid_headers_without_consuming_payload() {
    for (offset, value, error) in [
        (4, 4, FrameError::UnsupportedVersion(4)),
        (5, 1, FrameError::NonzeroReserved(0x0100)),
        (6, 1, FrameError::NonzeroReserved(0x0001)),
        (7, 0xFF, FrameError::UnknownMessageType(0xFF)),
    ] {
        let mut wire = PING;
        wire[offset] = value;
        let mut input = wire.as_slice();
        let mut decoder = Decoder::new();
        assert_eq!(decoder.decode(&mut input), Err(error));
        assert_eq!(input, &wire[HEADER_LEN..]);
        assert_eq!(decoder.finish(), Err(error));
    }
}

#[test]
fn rejects_invalid_lengths_at_the_prefix() {
    for (length, error) in [
        (11_u32, FrameError::FrameTooShort(11)),
        (65_533, FrameError::FrameTooLong(65_533)),
        (u32::MAX, FrameError::FrameTooLong(u32::MAX)),
    ] {
        let prefix = length.to_be_bytes();
        let mut decoder = Decoder::new();
        let mut input = prefix.as_slice();
        assert_eq!(decoder.decode(&mut input), Err(error));
        assert_eq!(input, []);

        let mut next = PING.as_slice();
        assert_eq!(decoder.decode(&mut next), Err(error));
        assert_eq!(next, PING);
        assert_eq!(decoder.finish(), Err(error));
    }
}

#[test]
fn enforces_payload_bounds() {
    for payload_len in [0, MAX_PAYLOAD_LEN] {
        let frame = Frame::new(MessageType::Ping, 0, vec![0xA5; payload_len]).unwrap();
        let wire = frame.encode();
        assert_eq!(wire.len(), HEADER_LEN + payload_len);
        let mut decoder = Decoder::new();
        let mut input = wire.as_slice();
        assert_eq!(decoder.decode(&mut input), Ok(Some(frame)));
        assert_eq!(input, []);
        assert_eq!(decoder.finish(), Ok(()));
    }
    let oversized = MAX_PAYLOAD_LEN + 1;
    assert_eq!(
        Frame::new(MessageType::Ping, 0, vec![0; oversized]),
        Err(FrameError::PayloadTooLarge(oversized))
    );
}

// Independent fixtures for every WP1 type. The length and ID are constructed
// here from the protocol table, without consulting the production encoder.
#[test]
fn wp1_wire_fixtures() {
    use MessageType::{
        Call, Error, Notify, Pair, PipeAccept, PipeCredit, PipeData, PipeFin, PipeOpen, PipeReject,
        PipeReset, Reply,
    };
    for (kind, byte, id, payload) in [
        (Call, 3, 1_u64, &[42][..]),
        (Reply, 4, 1, &[43]),
        (Notify, 5, 0, &[10]),
        (PipeOpen, 16, 3, b"echo"),
        (PipeAccept, 17, 3, &[]),
        (PipeReject, 18, 3, &[0, 1]),
        (PipeData, 19, 3, b"a"),
        (PipeCredit, 20, 3, &[0, 0, 0, 1]),
        (PipeFin, 21, 3, &[]),
        (PipeReset, 22, 3, &[0, 2, b'x']),
        (Pair, 32, 0, &[7]),
        (Error, 33, 1, &[0, 1]),
    ] {
        let mut wire = vec![
            0,
            0,
            0,
            u8::try_from(12 + payload.len()).unwrap(),
            5,
            0,
            0,
            byte,
        ];
        wire.extend_from_slice(&id.to_be_bytes());
        wire.extend_from_slice(payload);
        let frame = Frame::new(kind, id, payload.to_vec()).unwrap();
        assert_eq!(frame.encode(), wire);
        assert_eq!(Decoder::new().decode(&mut wire.as_slice()), Ok(Some(frame)));
    }
}

#[test]
fn typed_fields_are_checked_on_both_paths() {
    use MessageType::{Error, Notify, Pair, PipeCredit, PipeData, PipeFin, PipeOpen};
    for (kind, id, payload) in [
        (Notify, 3, &[][..]),
        (PipeCredit, 1, &[0; 4]),
        (PipeCredit, 1, &[1]),
        (PipeData, 1, &[]),
        (PipeFin, 1, &[1]),
        (PipeOpen, 0, b"x"),
        (PipeOpen, 1, &[0xff]),
        (Pair, 0, &[1]),
        (Error, 1, &[0, 0]),
        (Error, 1, &[0, 1, 0xff]),
    ] {
        let error = FrameError::InvalidFields(kind);
        assert_eq!(Frame::new(kind, id, payload.to_vec()), Err(error));
        let mut wire = Frame::new(MessageType::Ping, id, payload.to_vec())
            .unwrap()
            .encode();
        wire[7] = kind as u8;
        let mut decoder = Decoder::new();
        assert_eq!(decoder.decode(&mut wire.as_slice()), Err(error));
        assert_eq!(decoder.finish(), Err(error));
    }
}

#[test]
fn discovery_exact_datagram_vectors() {
    let nonce = std::array::from_fn(|i| u8::try_from(i).unwrap());
    for (kind, port, packet) in [
        (1, [0, 0], Discovery::Probe { nonce }),
        (
            2,
            [0x12, 0x34],
            Discovery::Announce {
                nonce,
                port: std::num::NonZeroU16::new(0x1234).unwrap(),
            },
        ),
    ] {
        let mut bytes = vec![0x50, 0x43, 0x44, 0x35, kind, 0, port[0], port[1]];
        bytes.extend(0..16);
        assert_eq!(bytes, packet.encode());
        assert_eq!(Discovery::decode(&bytes), Ok(packet));
        for end in 0..Discovery::LEN {
            assert!(Discovery::decode(&bytes[..end]).is_err());
        }
        bytes.push(0);
        assert!(Discovery::decode(&bytes).is_err());
        bytes.pop();
        bytes[5] = 1;
        assert!(Discovery::decode(&bytes).is_err());
        bytes[5] = 0;
        bytes[6] = u8::from(kind == 1);
        bytes[7] = 0;
        assert!(Discovery::decode(&bytes).is_err());
    }
}

#[test]
fn quic_prefaces_keep_retired_discriminants_reserved() {
    for (kind, stream) in [(1, QuicStream::Control), (3, QuicStream::Pipe)] {
        assert_eq!(stream.encode(), [kind]);
        assert_eq!(QuicStream::encoded_len(kind), Ok(1));
        assert_eq!(QuicStream::decode(&[kind]), Ok(stream));
        assert_eq!(
            QuicStream::decode(&[kind, 0]),
            Err(QuicStreamError::InvalidLength)
        );
    }
    assert_eq!(QuicStream::decode(&[]), Err(QuicStreamError::InvalidLength));
    assert_eq!(
        QuicStream::decode(&[2]),
        Err(QuicStreamError::UnknownKind(2))
    );
    assert_eq!(
        MessageType::try_from(0x22),
        Err(FrameError::UnknownMessageType(0x22))
    );
}
