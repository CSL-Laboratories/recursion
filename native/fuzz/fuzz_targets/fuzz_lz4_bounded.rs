#![no_main]

use csl_ffi_kani::lz4_bounded::{
    compress_bounded, decompress, decompress_into, Lz4Error, MAX_EXPANSION_RATIO, MAX_FRAME_BYTES,
    RATIO_SLACK,
};
use libfuzzer_sys::fuzz_target;

fn arbitrary_block(data: &[u8], expected: usize, cap: usize) {
    let decoded = decompress(data, expected, cap);
    if expected > cap || cap > MAX_FRAME_BYTES {
        assert_eq!(decoded, Err(Lz4Error::Bound));
        return;
    }
    let budget = data.len() as u128 * MAX_EXPANSION_RATIO as u128 + RATIO_SLACK as u128;
    if expected as u128 > budget {
        assert_eq!(decoded, Err(Lz4Error::Ratio));
        return;
    }
    let mut dest = vec![0xa5; expected + 8];
    let streamed = decompress_into(data, &mut dest, expected, cap);
    assert_eq!(streamed, decoded.as_ref().map(Vec::len).map_err(|e| *e));
    assert_eq!(&dest[expected..], &[0xa5; 8]);
    if let Ok(plain) = decoded {
        assert_eq!(plain.len(), expected);
        assert_eq!(plain, dest[..expected]);
    }
    if expected > 0 {
        let too_small = &mut dest[..expected - 1];
        assert_eq!(
            decompress_into(data, too_small, expected, cap),
            Err(Lz4Error::Bound)
        );
    }
}

fn round_trip(data: &[u8], cap: usize) {
    let encoded = compress_bounded(data, cap);
    if data.len() > MAX_FRAME_BYTES || cap > MAX_FRAME_BYTES || cap == 0 {
        assert_eq!(encoded, Err(Lz4Error::Bound));
        return;
    }
    if cap >= data.len() * 11 / 10 + 20 {
        assert!(encoded.is_ok());
    }
    match encoded {
        Ok(block) => {
            assert!(block.len() <= cap);
            assert_eq!(
                decompress(&block, data.len(), data.len()).as_deref(),
                Ok(data)
            );
            if !data.is_empty() {
                assert_eq!(
                    decompress(&block, data.len(), data.len() - 1),
                    Err(Lz4Error::Bound)
                );
            }
            let mut corrupt = block;
            if let Some(last) = corrupt.last_mut() {
                *last ^= 1;
            }
            arbitrary_block(&corrupt, data.len(), data.len());
        }
        Err(e) => assert_eq!(e, Lz4Error::Bound),
    }
}

fuzz_target!(|data: &[u8]| {
    round_trip(data, MAX_FRAME_BYTES);
    round_trip(data, data.len());
    round_trip(data, MAX_FRAME_BYTES + 1);
    if let Some((header, body)) = data.split_at_checked(8) {
        let expected = u32::from_le_bytes([header[0], header[1], header[2], header[3]]) as usize;
        let cap = u32::from_le_bytes([header[4], header[5], header[6], header[7]]) as usize;
        arbitrary_block(body, expected, cap);
        arbitrary_block(body, expected % (MAX_FRAME_BYTES + 1), MAX_FRAME_BYTES);
        round_trip(body, cap % (MAX_FRAME_BYTES + 1));
    }
    arbitrary_block(data, data.len().min(MAX_FRAME_BYTES), MAX_FRAME_BYTES);
    if let Some(&byte) = data.first() {
        let run = vec![byte; 16 + usize::from(byte) * 257];
        let limit = run.len() / 255 + 16;
        assert!(compress_bounded(&run, limit).is_ok());
        round_trip(&run, limit);
    }
});
