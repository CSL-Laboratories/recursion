use std::hint::black_box;

use csl_crypto_jcs::jcs::{canonicalize_value, parse_strict, JcsProfile};
use csl_crypto_jcs::{blake3_hash, crc32c_masked, verify_ed25519_strict};
use csl_ffi_kani::{
    compress_bounded, decompress, encode_ring_record_header,
    parse_ring_record_header as decode_ring_record_header, RingRecordHeader,
};
use csl_ring_verus::ring_state::{RingState, MIN_CAPACITY};
use csl_hotpath_gungraun::{sample_effect_card_bytes, sample_ring_payload};
use gungraun::{library_benchmark, library_benchmark_group, main};

static DATA: [u8; 65536] = [0x5a; 65536];

// RFC 8032 section 7.1, test 1 (empty message).
const KEY: [u8; 32] = [
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
    0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
];
const SIG: [u8; 64] = [
    0xe5, 0x56, 0x43, 0x00, 0xc3, 0x60, 0xac, 0x72, 0x90, 0x86, 0xe2, 0xcc, 0x80, 0x6e, 0x82, 0x8a,
    0x84, 0x87, 0x7f, 0x1e, 0xb8, 0xe5, 0xd9, 0x74, 0xd8, 0x73, 0xe0, 0x65, 0x22, 0x49, 0x01, 0x55,
    0x5f, 0xb8, 0x82, 0x15, 0x90, 0xa3, 0x3b, 0xac, 0xc6, 0x1e, 0x39, 0x70, 0x1c, 0xf9, 0xb4, 0x6b,
    0xd2, 0x5b, 0xf5, 0xf0, 0x59, 0x5b, 0xbe, 0x24, 0x65, 0x51, 0x41, 0x43, 0x8e, 0x7a, 0x10, 0x0b,
];

// An early refusal must never look like a faster successful operation.
fn checked<T, E: std::fmt::Debug>(result: Result<T, E>) -> T {
    match result {
        Ok(value) => black_box(value),
        Err(error) => {
            eprintln!("Invalid benchmark fixture: {error:?}");
            std::process::exit(1)
        }
    }
}

fn canonical_card() -> Vec<u8> {
    let profile = JcsProfile::Rfc8785V1;
    let value = checked(parse_strict(black_box(sample_effect_card_bytes()), profile, 262144, 64));
    checked(canonicalize_value(&value, profile, 64, 262144))
}

#[library_benchmark]
fn jcs_parse_and_canonicalize() -> Vec<u8> {
    canonical_card()
}

#[library_benchmark]
fn jcs_verify_and_hash() -> Vec<u8> {
    checked(blake3_hash(&canonical_card(), None, None, 32))
}

#[library_benchmark]
fn ed25519_strict_verify() {
    if !checked(verify_ed25519_strict(black_box(&KEY), black_box(b""), black_box(&SIG))) {
        std::process::exit(1);
    }
}

#[library_benchmark]
fn blake3_64k() -> Vec<u8> {
    checked(blake3_hash(black_box(&DATA), None, None, 32))
}

#[library_benchmark]
fn crc32c_64k() -> u32 {
    black_box(crc32c_masked(black_box(&DATA)))
}

#[library_benchmark]
#[bench::payload(sample_ring_payload())]
fn lz4_roundtrip_4k(payload: Vec<u8>) -> Vec<u8> {
    let compressed = checked(compress_bounded(black_box(&payload), 8192));
    let restored = checked(decompress(&compressed, payload.len(), 4096));
    if restored != payload {
        std::process::exit(1);
    }
    restored
}

#[library_benchmark]
fn ring_frame_header_roundtrip() -> RingRecordHeader {
    let header = black_box(RingRecordHeader {
        payload_len: 4096,
        kind: 1,
        rflags: 0,
        seq: 42,
        epoch: 1,
        crc: 0x10203040,
        reserved: 0,
    });
    let bytes = black_box(encode_ring_record_header(&header));
    let decoded = checked(decode_ring_record_header(&bytes));
    if decoded != header {
        std::process::exit(1);
    }
    decoded
}

// Tier 1a covers pure-Rust leaf crates (csl-crypto-jcs, csl-ffi-kani, csl-ring-verus);
// cdylib-only csl-recursion-native PyO3 wrappers are benchmarked by Tier 1b pytest-codspeed.
#[library_benchmark]
fn ring_state_reserve_commit_pop() -> u64 {
    let mut state = checked(RingState::new(MIN_CAPACITY, 1));
    let Some(plan) = checked(state.reserve(black_box(4096), false)) else {
        std::process::exit(1)
    };
    let next_seq = checked(state.commit(plan));
    let rec = checked(state.pop(plan.total_bytes, plan.seq, 1));
    if rec.end_cursor == 0 {
        std::process::exit(1);
    }
    black_box(next_seq)
}

library_benchmark_group!(
    name = hotpath,
    benchmarks = [
        jcs_parse_and_canonicalize,
        jcs_verify_and_hash,
        ed25519_strict_verify,
        blake3_64k,
        crc32c_64k,
        lz4_roundtrip_4k,
        ring_frame_header_roundtrip,
        ring_state_reserve_commit_pop
    ]
);
main!(library_benchmark_groups = hotpath);
