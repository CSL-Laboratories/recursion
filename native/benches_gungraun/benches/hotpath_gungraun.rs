use std::hint::black_box;

use csl_crypto_jcs::bao_iblt::{bao_create_outboard, iblt_decode, iblt_encode, merkle_root_keys};
use csl_crypto_jcs::dsse_multisig::dsse_p256_verify;
use csl_crypto_jcs::ed25519_strict::seal_dsse_jsonl;
use csl_crypto_jcs::jcs::{canonicalize_value, parse_strict, JcsProfile};
use csl_crypto_jcs::{blake3_hash, crc32c_masked, verify_ed25519_strict};
use csl_ffi_kani::{
    compress_bounded, decompress, encode_ring_record_header,
    parse_ring_record_header as decode_ring_record_header, RingRecordHeader,
};
use csl_ring_verus::ring_state::{RingState, MIN_CAPACITY};
use csl_ring_verus::rsl_fence::{rsl_entry_digest, rsl_verify_chain, RslDigest, RslEntry};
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

#[library_benchmark]
fn bao_create_outboard_64k() -> Vec<u8> {
    let (_, outboard) = checked(bao_create_outboard(black_box(&DATA)));
    assert!(!outboard.is_empty());
    outboard
}

fn sorted_keys(first: u32) -> Vec<[u8; 32]> {
    (first..first + 512)
        .map(|i| {
            let mut key = [0; 32];
            key[..4].copy_from_slice(&i.to_be_bytes());
            key
        })
        .collect()
}

#[library_benchmark]
#[bench::keys(sorted_keys(1), sorted_keys(3))]
fn iblt_encode_decode_512(local: Vec<[u8; 32]>, peer: Vec<[u8; 32]>) {
    let a = checked(iblt_encode(black_box(&local), 64));
    let b = checked(iblt_encode(black_box(&peer), 64));
    let diff = checked(iblt_decode(&a, &b));
    assert_eq!(diff.local_only, local[..2]);
    assert_eq!(diff.peer_only, peer[510..]);
}

#[library_benchmark]
#[bench::keys(sorted_keys(1))]
fn merkle_root_keys_512(keys: Vec<[u8; 32]>) -> [u8; 32] {
    black_box(merkle_root_keys(black_box(&keys)))
}

fn chain_fixture() -> (Vec<RslEntry>, RslDigest) {
    let mut entries = Vec::with_capacity(64);
    let mut prev_digest = [0; 32];
    for seq in 1..=64 {
        let entry = RslEntry {
            seq,
            epoch: 1,
            ref_name_hash: [0x42; 32],
            target_oid: [seq as u8; 32],
            prev_digest,
        };
        prev_digest = rsl_entry_digest(&entry);
        entries.push(entry);
    }
    (entries, prev_digest)
}

#[library_benchmark]
#[bench::chain(chain_fixture())]
fn rsl_verify_chain_64(chain: (Vec<RslEntry>, RslDigest)) {
    assert_eq!(checked(rsl_verify_chain(black_box(&chain.0))), chain.1);
}

#[library_benchmark]
fn dsse_p256_verify_golden() {
    // dsse_multisig::golden_pae_and_assertions: authenticator data || SHA-256(CLIENT).
    const PUBKEY: &[u8] = &[
        0x02, 0x5b, 0x36, 0x89, 0x0d, 0xac, 0xbd, 0x7c, 0x9a, 0x96, 0xbb, 0x74, 0xa1, 0xee, 0x28, 0xb3,
        0xd2, 0xd7, 0x5b, 0x72, 0xe0, 0x9a, 0x20, 0xef, 0x25, 0xcf, 0x8e, 0x6f, 0xd8, 0xa9, 0xf0, 0x35,
        0x0d,
    ];
    const MESSAGE: &[u8] = &[
        0x42, 0x77, 0xca, 0x2f, 0x97, 0x7b, 0x73, 0x75, 0x6a, 0xe5, 0x57, 0xd4, 0x55, 0xa1, 0xa3, 0xf1,
        0xb0, 0xb8, 0xee, 0xca, 0x81, 0x3a, 0x32, 0x2f, 0x63, 0xfc, 0x51, 0xa0, 0x47, 0x4b, 0x35, 0x9b,
        0x05, 0x00, 0x00, 0x00, 0x01, 0x33, 0x4e, 0x8a, 0xb0, 0x0d, 0x96, 0x57, 0x95, 0x5b, 0x18, 0xe6,
        0xcc, 0x0c, 0x2d, 0xd8, 0x2a, 0x55, 0x0c, 0x4f, 0x2f, 0x8e, 0xee, 0x3a, 0x79, 0x71, 0x2b, 0xc8,
        0x03, 0x74, 0x86, 0xf7, 0x5c,
    ];
    const DER: &[u8] = &[
        0x30, 0x45, 0x02, 0x21, 0x00, 0xb1, 0xbf, 0x0a, 0xc5, 0x63, 0x4c, 0x73, 0xd2, 0x30, 0xbb, 0x4f,
        0x60, 0xbc, 0x15, 0x04, 0xc4, 0x8a, 0x0c, 0xd0, 0x9e, 0xd7, 0x5b, 0xc0, 0x34, 0x79, 0x2d, 0xcc,
        0x74, 0xc9, 0xf9, 0xa1, 0xd6, 0x02, 0x20, 0x67, 0xf8, 0x67, 0xed, 0x8a, 0x98, 0xfd, 0x06, 0x42,
        0x80, 0xf7, 0x3e, 0x4e, 0x53, 0x41, 0xf7, 0x1c, 0x9c, 0x9b, 0x2e, 0xfa, 0x59, 0x83, 0x9a, 0x4f,
        0x26, 0x61, 0xd5, 0x35, 0xf8, 0x59, 0x8c,
    ];
    assert!(checked(dsse_p256_verify(
        black_box(PUBKEY),
        black_box(MESSAGE),
        black_box(DER),
        false,
    )));
}

fn stream_fixture() -> Vec<u8> {
    let line = b"{\"payload\":\"e30=\",\"payloadType\":\"application/vnd.in-toto+json\",\"signatures\":[]}\n";
    line.repeat(100)
}

#[library_benchmark]
#[bench::stream(stream_fixture())]
fn seal_dsse_jsonl_100(stream: Vec<u8>) {
    let seal = checked(seal_dsse_jsonl(black_box(&stream)));
    assert!(matches!(seal, Some((100, Some(_), Some(_), _))));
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
        ring_state_reserve_commit_pop,
        bao_create_outboard_64k,
        iblt_encode_decode_512,
        merkle_root_keys_512,
        rsl_verify_chain_64,
        dsse_p256_verify_golden,
        seal_dsse_jsonl_100
    ]
);
main!(library_benchmark_groups = hotpath);
