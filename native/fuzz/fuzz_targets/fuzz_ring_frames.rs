#![no_main]

use csl_crypto_jcs::{compute_record_tag, crc32c_raw, verify_record_integrity, verify_record_tag};
use csl_ffi_kani::{crc32_ieee, crc_ok, decode, validate, DecodedFrame, RingControl};
use csl_ring_verus::{
    crc32c, decode_header, parse_record, serialize_record, RingError, RingState, WireRecord,
    MAX_FRAME_BYTES, MIN_CAPACITY,
};
use libfuzzer_sys::fuzz_target;

fn queue(data: &[u8]) {
    let cap = data.len().max(1);
    let mut image = vec![0; 64 + cap];
    image[..8].copy_from_slice(b"CSLIPC01");
    image[8] = 1;
    image[16] = 1;
    image[32] = 1;
    image[36..40].copy_from_slice(&(cap as u32).to_le_bytes());
    image[40] = 1;
    image[56..60].copy_from_slice(&(data.len() as u32).to_le_bytes());
    image[60..64].copy_from_slice(&crc32_ieee(data).to_le_bytes());
    image[64..64 + data.len()].copy_from_slice(data);
    assert!(decode_header(&image).is_ok());
    assert!(matches!(decode(&image), Ok(DecodedFrame::Ipc(_, _))));
    image[60] ^= 1;
    assert!(decode(&image).is_err());
}

fn cycle(data: &[u8], tagged: bool) -> Result<(), RingError> {
    let mut state = RingState::new(MIN_CAPACITY, 1)?;
    let cursor = MIN_CAPACITY - 64;
    state.recover(cursor, cursor / 64, 1)?;
    let plan = state.push(data.len(), tagged)?.ok_or(RingError::Corrupt)?;
    if let Some((seq, size)) = plan.pad_record()? {
        assert_eq!(
            csl_ring_verus::record_size(size, tagged)? as u64,
            plan.pad_bytes
        );
        state.pop(plan.pad_bytes, seq, 1)?;
    }
    let ticket = state.pop_lease(plan.total_bytes, plan.seq, 1)?;
    assert!(state.ring_inv());
    state.advance_cons_epoch()?;
    assert!(state.retire(1).is_err());
    state.release(ticket.epoch, ticket.end_cursor, ticket.seq + 1)?;
    state.advance_prod_epoch()?;
    state.retire(1)?;
    assert_eq!(state.counters().head(), state.counters().tail());
    assert!(state.ring_inv());
    Ok(())
}

fuzz_target!(|data: &[u8]| {
    let _ = decode(data);
    let _ = decode_header(data);
    assert_eq!(crc_ok(data), validate(data).is_ok());
    if let Ok(ctrl) = RingControl::decode(data) {
        assert_eq!(
            ctrl.encode().as_ref().map(|b| b.as_slice()),
            Ok(&data[..256])
        );
    }
    if let Ok((record, used)) = parse_record(data) {
        assert!(crc_ok(data));
        assert_eq!(serialize_record(&record).as_deref(), Ok(&data[..used]));
    }
    if data.len() > MAX_FRAME_BYTES {
        return;
    }
    assert_eq!(crc32c(data), crc32c_raw(data));
    queue(data);
    let tagged = data.first().is_some_and(|b| b & 1 != 0);
    assert!(cycle(data, tagged).is_ok());
    let mut record = WireRecord {
        kind: 2,
        seq: 0,
        epoch: 1,
        payload: data.to_vec(),
        tag: tagged.then_some([0; 32]),
    };
    let key = [7; 32];
    if tagged {
        if let Ok(wire) = serialize_record(&record) {
            record.tag = compute_record_tag(&key, 3, &wire[..24], data).ok();
            assert!(record.tag.is_some());
        }
    }
    let result = serialize_record(&record);
    assert!(result.is_ok());
    if let Ok(mut wire) = result {
        assert!(crc_ok(&wire));
        let mac_key = tagged.then_some(key.as_slice());
        let tag_bytes = record.tag.as_ref().map(|v| v.as_slice());
        if let Ok(h) = validate(&wire) {
            assert_eq!(
                verify_record_integrity(mac_key, 3, &wire[..24], data, tag_bytes, h.crc),
                Ok(true)
            );
        }
        if let Some(tag) = record.tag {
            assert_eq!(
                verify_record_tag(&key, 3, &wire[..24], data, &tag),
                Ok(true)
            );
        }
        assert_eq!(parse_record(&wire), Ok((record, wire.len())));
        wire[24] ^= 1;
        assert!(!crc_ok(&wire));
        assert!(parse_record(&wire).is_err());
    }
});
