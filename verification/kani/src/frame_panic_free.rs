//! PK-02. Check every prefix of a symbolic 64-byte input.

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(36)]
pub fn ring_record_header_panic_free() {
    let buf: [u8; 64] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 64);
    let r = csl_ffi_kani::frame_codec::parse_ring_record_header(&buf[..len]);
    kani::cover!(r.is_ok(), "valid ring record header reachable");
    kani::cover!(r.is_err(), "invalid ring record header reachable");
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(12)]
pub fn frame_codec_decode_panic_free() {
    let buf: [u8; 64] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 64);
    let slice = &buf[..len];
    let ok = if slice.starts_with(b"CSLLEAS1") {
        csl_ffi_kani::frame_codec::LeaseControl::decode(slice).is_ok()
    } else if slice.starts_with(b"CSLIPC01") {
        csl_ffi_kani::frame_codec::IpcHeader::decode(slice).is_ok()
    } else if slice.starts_with(b"CSLRING2") {
        csl_ffi_kani::frame_codec::RingControl::decode(slice).is_ok()
    } else {
        csl_ffi_kani::frame_codec::parse_ring_record_header(slice).is_ok()
    };
    // The shortest header is a record. A ring control needs 256 bytes.
    if ok {
        assert!(len >= csl_ffi_kani::RECORD_LEN && !slice.starts_with(b"CSLRING2"));
    }
    kani::cover!(ok && slice.starts_with(b"CSLLEAS1"), "valid lease header reachable");
    kani::cover!(ok && slice.starts_with(b"CSLIPC01"), "valid ipc header reachable");
    kani::cover!(!ok && slice.starts_with(b"CSLRING2"), "short ring control rejected");
    kani::cover!(
        ok && !slice.starts_with(b"CSLLEAS1") && !slice.starts_with(b"CSLIPC01"),
        "valid record header reachable"
    );
    kani::cover!(!ok, "invalid frame rejected");
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(9)]
pub fn frame_codec_dispatch_decode_panic_free() {
    use csl_ffi_kani::frame_codec::decode;

    let is_lease: bool = kani::any();
    let len: usize = kani::any();
    kani::assume((8..=64).contains(&len));
    let mut buf: [u8; 64] = kani::any();
    buf[..8].copy_from_slice(if is_lease { b"CSLLEAS1" } else { b"CSLRING2" });
    let ok = decode(&buf[..len]).is_ok();
    if ok {
        assert!(is_lease && len == 64);
    }
    kani::cover!(ok, "complete lease accepted");
    kani::cover!(!ok, "invalid control rejected");
    kani::cover!(!is_lease && !ok, "short ring control rejected");
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(9)]
pub fn frame_codec_dispatch_ipc_raw_panic_free() {
    use csl_ffi_kani::frame_codec::decode;

    // Stop before a complete IPC or record header can trigger payload validation.
    let is_ipc: bool = kani::any();
    let len: usize = kani::any();
    if is_ipc {
        let mut ipc_buf: [u8; 39] = kani::any();
        ipc_buf[..8].copy_from_slice(b"CSLIPC01");
        kani::assume((8..=39).contains(&len));
        let r = decode(&ipc_buf[..len]);
        assert!(r.is_err());
        kani::cover!(is_ipc && r.is_err(), "short IPC image rejected");
    } else {
        let raw_buf: [u8; 31] = kani::any();
        kani::assume(raw_buf[0] != b'C');
        kani::assume(len <= 31);
        let r = decode(&raw_buf[..len]);
        assert!(r.is_err());
        kani::cover!(!is_ipc && r.is_err(), "short record rejected");
    }
}

#[cfg(test)]
pub(crate) fn empty_control_record() -> [u8; 32] {
    // CSLRING2, no payload or tag, sequence zero, epoch one.
    let mut record = [0u8; 32];
    record[4] = 2;
    record[16] = 1;
    let crc = csl_ffi_kani::frame_codec::crc32c_masked_pure(&record[..24]);
    record[24..28].copy_from_slice(&crc.to_le_bytes());
    record
}

#[cfg(test)]
#[test]
fn ring_header_rejects_truncation() {
    use csl_ffi_kani::frame_codec::parse_ring_record_header;

    let record = empty_control_record();
    for len in 0..record.len() {
        assert!(parse_ring_record_header(&record[..len]).is_err());
    }
    assert!(parse_ring_record_header(&record).is_ok());
}

#[cfg(test)]
#[test]
fn decode_empty_record_and_reject_bad_crc() {
    use csl_ffi_kani::frame_codec::decode;

    let mut record = empty_control_record();
    assert!(decode(&[]).is_err());
    assert!(decode(&record).is_ok());
    record[24] ^= 1;
    assert!(decode(&record).is_err());
}

#[cfg(test)]
#[test]
fn decode_complete_ipc_image() {
    use csl_ffi_kani::frame_codec::decode;

    // The empty queue still needs a 24-byte slot header and 16 bytes of capacity.
    let mut image = [0u8; 40 + 24 + 16];
    image[..8].copy_from_slice(b"CSLIPC01");
    image[8] = 1;
    image[32] = 1;
    image[36] = 16;
    assert!(decode(&image).is_ok());
    assert!(decode(&image[..7]).is_err());
    assert!(decode(&image[..image.len() - 1]).is_err());
}

#[cfg(test)]
#[test]
fn decode_all_formats_up_to_4096_bytes() {
    use csl_ffi_kani::frame_codec::{
        crc32_ieee, decode, CodecError, DecodedFrame, IpcHeader, LeaseControl, RingControl,
        RingRecordHeader,
    };
    use csl_ffi_kani::{IPC_HEADER_LEN, RECORD_LEN, SLOT_HEADER_LEN};

    let mut buf = [0u8; 4096];
    let ring = RingControl {
        flags: 6,
        data_len: 1 << 22,
        ring_id: 7,
        epoch_base: 1,
        producer: [64, 1, 1, 0],
        consumer: [0, 0, 1, 0],
        retire_epoch: 0,
        pins_live: 0,
        pins_prev: 0,
        run_state: 0,
    };
    let control = ring.encode().expect("valid ring control");
    buf[..control.len()].copy_from_slice(&control);
    assert_eq!(decode(&buf[..control.len() - 1]), Err(CodecError::Short));
    assert_eq!(decode(&buf), Ok(DecodedFrame::Ring(ring)));

    // Two occupied slots fill the image through its last byte.
    buf.fill(0);
    let stride = (buf.len() - IPC_HEADER_LEN) / 2;
    let cap = (stride - SLOT_HEADER_LEN) as u32;
    buf[..8].copy_from_slice(b"CSLIPC01");
    buf[8] = 1;
    buf[16] = 2;
    buf[32] = 2;
    buf[36..40].copy_from_slice(&cap.to_le_bytes());
    for (seq, slot) in buf[IPC_HEADER_LEN..].chunks_exact_mut(stride).enumerate() {
        slot[0] = 1;
        slot[8] = seq as u8;
        slot[16..20].copy_from_slice(&cap.to_le_bytes());
        slot[SLOT_HEADER_LEN..].fill(b'A' + seq as u8);
        let crc = crc32_ieee(&slot[SLOT_HEADER_LEN..]);
        slot[20..24].copy_from_slice(&crc.to_le_bytes());
    }
    let ipc = IpcHeader {
        epoch: 1,
        write: 2,
        read: 0,
        slots: 2,
        cap,
    };
    assert_eq!(decode(&buf), Ok(DecodedFrame::Ipc(ipc, &buf)));
    assert_eq!(decode(&buf[..4095]), Err(CodecError::Short));
    buf[4095] ^= 1;
    assert_eq!(decode(&buf), Err(CodecError::Crc));

    buf.fill(0);
    buf[..8].copy_from_slice(b"CSLLEAS1");
    buf[16] = 1;
    assert_eq!(decode(&buf[..63]), Err(CodecError::Short));
    assert!(matches!(
        decode(&buf),
        Ok(DecodedFrame::Lease(LeaseControl { attached: 1, .. }))
    ));

    buf.fill(0);
    buf[..RECORD_LEN].copy_from_slice(&empty_control_record());
    assert!(matches!(
        decode(&buf),
        Ok(DecodedFrame::Record(RingRecordHeader { kind: 2, epoch: 1, .. }, body))
            if body.is_empty()
    ));
}
