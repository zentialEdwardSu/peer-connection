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
        (16_381, FrameError::FrameTooLong(16_381)),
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
