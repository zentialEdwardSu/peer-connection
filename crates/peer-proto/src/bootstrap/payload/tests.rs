use super::*;

#[test]
fn classic_service_offer_is_not_an_ip_endpoint() {
    let request = BootstrapMessage::Request(BootstrapRequest {
        capabilities: BootstrapCapabilities::RFCOMM,
        mode: BootstrapMode::Rfcomm,
        peer_id: None,
    });
    assert_eq!(encoded(&request), [0, 8, 3, 0]);
    for peer_id in [None, Some([0x31; 32])] {
        let offer = BootstrapMessage::RfcommOffer(RfcommOffer {
            handoff_id: HandoffId::new([0x41; 16]).unwrap(),
            ttl_seconds: 60,
            address: [4, 3, 2, 1, 0, 7],
            service: [0x21; 16],
            peer_id,
        });
        let bytes = encoded(&offer);
        let kind = offer.record_kind();
        assert_eq!(bytes.len(), if peer_id.is_some() { 75 } else { 43 });
        assert_eq!(&bytes[16..20], &[0, 60, 4, 3]);
        assert_eq!(&bytes[20..26], &[4, 3, 2, 1, 0, 7]);
        assert_eq!(BootstrapMessage::decode(kind, &bytes), Ok(offer));
        for len in 0..bytes.len() {
            assert!(BootstrapMessage::decode(kind, &bytes[..len]).is_err());
        }
        for field in [16..18, 18..19, 19..20, 20..26, 26..42] {
            let mut invalid = bytes.clone();
            invalid[field].fill(0);
            assert!(BootstrapMessage::decode(kind, &invalid).is_err());
        }
        let mut placeholder = bytes.clone();
        placeholder[20..26].copy_from_slice(&[2, 0, 0, 0, 0, 0]);
        assert!(BootstrapMessage::decode(kind, &placeholder).is_err());
        let mut padded = bytes;
        padded.push(0);
        assert!(BootstrapMessage::decode(kind, &padded).is_err());
    }
}

fn p2p_offer() -> BootstrapOffer<'static> {
    BootstrapOffer {
        handoff_id: HandoffId::new([0x42; 16]).unwrap(),
        ttl_seconds: 120,
        role: BootstrapRole::GroupOwner,
        mode: BootstrapMode::P2p,
        band: WifiBand::Ghz5,
        channel: 149,
        address: Ipv4Addr::new(192, 168, 49, 1),
        port: 7405,
        ssid: b"\xff\0",
        passphrase: b"test-key",
        peer_id: Some([0x19; 32]),
    }
}

fn encoded(message: &BootstrapMessage<'_>) -> Vec<u8> {
    let mut bytes = vec![0; message.encoded_len().unwrap()];
    message.encode_into(&mut bytes).unwrap();
    bytes
}

#[test]
fn exact_request_accept_and_abort_bytes() {
    let mut request = BootstrapRequest {
        capabilities: BootstrapCapabilities::LAN.union(BootstrapCapabilities::WIFI_DIRECT),
        mode: BootstrapMode::Lan,
        peer_id: None,
    };
    let id = HandoffId::new([0x42; 16]).unwrap();
    let accept_bytes = [[0x42; 16].as_slice(), &[1]].concat();
    let mut first_request = vec![0, 3, 1, 1];
    first_request.extend_from_slice(&[0xab; 32]);
    let resume = BootstrapMessage::Request(request);
    request.peer_id = Some([0xab; 32]);
    for (message, bytes) in [
        (resume, &[0, 3, 1, 0][..]),
        (BootstrapMessage::Request(request), &first_request),
        (
            BootstrapMessage::Accept(BootstrapAccept { handoff_id: id }),
            &accept_bytes,
        ),
        (BootstrapMessage::Abort(BootstrapAbort::Declined), &[2]),
    ] {
        assert_eq!(encoded(&message), bytes);
        assert_eq!(
            BootstrapMessage::decode(message.record_kind(), bytes),
            Ok(message)
        );
    }
}

#[test]
fn exact_offer_bytes_and_borrowed_credentials() {
    let mut explicit = vec![0x42; 16];
    explicit.extend_from_slice(&[
        0, 120, 2, 2, 2, 0, 149, 192, 168, 49, 1, 0x1c, 0xed, 2, 8, 1,
    ]);
    explicit.extend_from_slice(b"\xff\0test-key");
    explicit.extend_from_slice(&[0x19; 32]);
    let message = BootstrapMessage::Offer(p2p_offer());
    assert_eq!(encoded(&message), explicit);
    let decoded = BootstrapMessage::decode(RecordKind::EncryptedOffer, &explicit).unwrap();
    assert_eq!(decoded, message);
    assert!(!format!("{decoded:?}").contains("test-key"));
    let BootstrapMessage::Offer(decoded) = decoded else {
        panic!("expected offer")
    };
    assert!(std::ptr::eq(decoded.ssid, &raw const explicit[32..34]));
    assert!(std::ptr::eq(
        decoded.passphrase,
        &raw const explicit[34..42]
    ));
}

#[test]
fn rejects_truncated_padded_and_overlong_offers() {
    let offer = p2p_offer();
    let message = BootstrapMessage::Offer(offer);
    let mut bytes = encoded(&message);
    let kind = message.record_kind();
    for length in 0..bytes.len() {
        assert_eq!(
            BootstrapMessage::decode(kind, &bytes[..length]),
            Err(Error::Malformed)
        );
    }
    bytes.push(0);
    assert_eq!(
        BootstrapMessage::decode(kind, &bytes),
        Err(Error::Malformed)
    );
    for (ssid, passphrase) in [
        (&[0; 33][..], &[0; 8][..]),
        (&[0; 32][..], &[0; 64][..]),
        (&[][..], &[0; 8][..]),
        (&[0; 32][..], &[0; 7][..]),
    ] {
        let invalid = BootstrapMessage::Offer(BootstrapOffer {
            ssid,
            passphrase,
            ..p2p_offer()
        });
        let mut output = [0xff; MAX_OFFER];
        assert_eq!(invalid.encode_into(&mut output), Err(Error::Malformed));
        assert_eq!(output, [0xff; MAX_OFFER]);
    }
    let maximum = BootstrapMessage::Offer(BootstrapOffer {
        ssid: &[0xff; 32],
        passphrase: &[0; 63],
        ..p2p_offer()
    });
    let bytes = encoded(&maximum);
    assert_eq!(bytes.len(), 159);
    assert_eq!(BootstrapMessage::decode(kind, &bytes), Ok(maximum));
}

#[test]
fn rejects_invalid_offer_fields() {
    let message = BootstrapMessage::Offer(p2p_offer());
    let bytes = encoded(&message);
    for (index, value) in [
        (17, 0),
        (17, 121),
        (18, 0),
        (18, 1),
        (19, 1),
        (20, 0),
        (20, 4),
        (22, 0),
        (29, 33),
        (30, 64),
        (31, 0),
        (31, 2),
    ] {
        let mut invalid = bytes.clone();
        invalid[index] = value;
        assert_eq!(
            BootstrapMessage::decode(message.record_kind(), &invalid),
            Err(Error::Malformed)
        );
    }
    for (range, invalid_value) in [
        (0..16, &[0; 16][..]),
        (23..27, &[0; 4][..]),
        (23..27, &[239, 1, 1, 1][..]),
        (23..27, &[255; 4][..]),
        (23..27, &[127, 0, 0, 1][..]),
        (27..29, &[0; 2][..]),
    ] {
        let mut invalid = bytes.clone();
        invalid[range].copy_from_slice(invalid_value);
        assert_eq!(
            BootstrapMessage::decode(message.record_kind(), &invalid),
            Err(Error::Malformed)
        );
    }
}

#[test]
fn lan_offer_has_no_credentials_and_role_must_match_request_capability() {
    let lan = BootstrapOffer {
        mode: BootstrapMode::Lan,
        role: BootstrapRole::LanHost,
        band: WifiBand::Unspecified,
        channel: 0,
        ssid: &[],
        passphrase: &[],
        peer_id: None,
        ..p2p_offer()
    };
    let lan_request = BootstrapRequest {
        capabilities: BootstrapCapabilities::LAN,
        mode: BootstrapMode::Lan,
        peer_id: None,
    };
    assert_eq!(lan.validate_against(&lan_request), Ok(()));
    assert_eq!(
        p2p_offer().validate_against(&lan_request),
        Err(Error::Malformed)
    );
    let ap_request = BootstrapRequest {
        capabilities: BootstrapCapabilities::SOFT_AP,
        mode: BootstrapMode::P2p,
        peer_id: None,
    };
    assert_eq!(
        p2p_offer().validate_against(&ap_request),
        Err(Error::Malformed)
    );
    let ap = BootstrapOffer {
        role: BootstrapRole::SoftAp,
        ..p2p_offer()
    };
    assert_eq!(ap.validate_against(&ap_request), Ok(()));
    let invalid = BootstrapMessage::Offer(BootstrapOffer {
        passphrase: b"test-key",
        ..lan
    });
    assert_eq!(invalid.encoded_len(), Err(Error::Malformed));
    let lan = BootstrapMessage::Offer(lan);
    let bytes = encoded(&lan);
    assert_eq!(bytes.len(), 32);
    assert_eq!(BootstrapMessage::decode(lan.record_kind(), &bytes), Ok(lan));
}

#[test]
fn rejects_noncanonical_request_accept_abort_and_output_length() {
    for invalid in [
        &[0, 1, 1][..],
        &[0, 1, 1, 0, 0],
        &[0, 1, 1, 1],
        &[0, 1, 1, 2],
        &[0, 1, 2, 0],
        &[0, 8, 1, 0],
        &[0, 1, 0, 0],
    ] {
        assert_eq!(
            BootstrapMessage::decode(RecordKind::EncryptedRequest, invalid),
            Err(Error::Malformed)
        );
    }
    for invalid in [
        &[0; 17][..],
        &[1; 16],
        &[1; 18],
        &[[1; 16].as_slice(), &[0]].concat(),
    ] {
        assert_eq!(
            BootstrapMessage::decode(RecordKind::EncryptedAccept, invalid),
            Err(Error::Malformed)
        );
    }
    for invalid in [&[][..], &[0], &[5], &[1, 2]] {
        assert_eq!(
            BootstrapMessage::decode(RecordKind::EncryptedAbort, invalid),
            Err(Error::Malformed)
        );
    }
    assert_eq!(
        BootstrapMessage::decode(RecordKind::PairHelloA, &[1]),
        Err(Error::WrongMode)
    );
    let mut output = [7; 2];
    assert_eq!(
        BootstrapMessage::Abort(BootstrapAbort::Declined).encode_into(&mut output),
        Err(Error::OutputLength)
    );
    assert_eq!(output, [7; 2]);
}

#[test]
fn frequency_conversion_is_exact_in_both_directions() {
    for (mhz, band, channel) in [
        (2412, WifiBand::Ghz2_4, 1),
        (2484, WifiBand::Ghz2_4, 14),
        (5220, WifiBand::Ghz5, 44),
        (5745, WifiBand::Ghz5, 149),
        (5935, WifiBand::Ghz6, 2),
        (5955, WifiBand::Ghz6, 1),
    ] {
        assert_eq!(WifiBand::from_frequency_mhz(mhz), Some((band, channel)));
        assert_eq!(band.frequency_mhz(channel), Some(mhz));
    }
    assert!(WifiBand::valid_channel(3, 2));
    for (band, channel) in [(0, 0), (2, 37), (2, 80), (3, 3), (3, 232)] {
        assert!(!WifiBand::valid_channel(band, channel));
    }
    for mhz in [0, 2413, 5185, 5221, 5960, 7000, u32::MAX] {
        assert_eq!(WifiBand::from_frequency_mhz(mhz), None);
    }
}
