//! Transfer prefix persistence, integrity, and offset tests.

use peer_core::{ResumeError, StreamCheckpoint, TransferId, TransferVerifier};

const TRANSFER: TransferId = TransferId([42; 16]);
const ABC_SHA256: [u8; 32] = [
    0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
    0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
];

#[test]
fn resumes_verified_prefix_and_matches_known_sha256() {
    let mut initial = TransferVerifier::new(TRANSFER);
    initial.append(0, b"ab").unwrap();
    let record = initial.checkpoint().encode();
    let saved = StreamCheckpoint::decode(&record).unwrap();
    assert_eq!(saved.transfer_id(), TRANSFER);
    assert_eq!(saved.offset(), 2);

    let mut resumed = TransferVerifier::new(TRANSFER);
    // Prefix reconstruction can stream the durable bytes in different chunks.
    resumed.append(0, b"a").unwrap();
    resumed.append(1, b"b").unwrap();
    resumed.verify_checkpoint(saved).unwrap();
    for offset in [0, 3] {
        assert_eq!(
            resumed.append(offset, b"X"),
            Err(ResumeError::OffsetMismatch {
                expected: 2,
                actual: offset
            }),
        );
        assert_eq!(resumed.checkpoint(), saved);
    }
    resumed.append(saved.offset(), b"c").unwrap();
    resumed.verify_complete(3, ABC_SHA256).unwrap();
    assert_eq!(resumed.checkpoint().digest(), ABC_SHA256);
}

#[test]
fn rejects_wrong_transfer_incomplete_prefix_and_corrupt_bytes() {
    let mut initial = TransferVerifier::new(TRANSFER);
    initial.append(0, b"ab").unwrap();
    let saved = initial.checkpoint();
    let mut wrong = TransferVerifier::new(TransferId([12; 16]));
    wrong.append(0, b"ab").unwrap();
    assert_eq!(
        wrong.verify_checkpoint(saved),
        Err(ResumeError::TransferMismatch)
    );

    let mut corrupted = TransferVerifier::new(TRANSFER);
    corrupted.append(0, b"a").unwrap();
    assert_eq!(
        corrupted.verify_checkpoint(saved),
        Err(ResumeError::OffsetMismatch {
            expected: 2,
            actual: 1
        }),
    );
    corrupted.append(1, b"x").unwrap();
    assert_eq!(
        corrupted.verify_checkpoint(saved),
        Err(ResumeError::DigestMismatch)
    );

    let mut record = saved.encode();
    assert_eq!(
        StreamCheckpoint::decode(&record[..59]),
        Err(ResumeError::InvalidCheckpoint)
    );
    record[3] = b'9';
    assert_eq!(
        StreamCheckpoint::decode(&record),
        Err(ResumeError::InvalidCheckpoint)
    );
}
